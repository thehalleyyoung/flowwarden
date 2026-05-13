"""Tests for Step 73 — confidence intervals on θ.

The fitter previously surfaced point estimates only; consumers had no
way to distinguish a θ that is sharply pinned by a large corpus from
one that is essentially "any value in [0.4, 0.9]". Step 73 adds a
percentile-bootstrap CI on the fitted threshold, exposes it on
:class:`flowwarden.CalibrationFile`, and threads it through
``flowwarden calibrate-semantic --ci``.

Pins:

* :class:`ThresholdCI` invariants: ``0 <= lower <= point <= upper <= 1``
  and a deterministic ``(corpus, seed)`` → CI mapping.
* Bootstrap honours the target-recall picker on the full corpus (the
  ``point`` field) and the requested confidence level.
* :func:`bootstrap_task_threshold_cis` returns one CI per task that has
  a definable fitter on the full corpus, plus a corpus-wide fallback.
* :class:`CalibrationFile` round-trips ``theta_ci`` through
  :func:`write_calibration_file` / :func:`read_calibration_file`
  without bumping :data:`CALIBRATION_SCHEMA_VERSION` (additive field).
* ``flowwarden calibrate-semantic --ci`` emits ``theta_ci`` in the
  JSON payload and persists it inside ``--write-calibration``.
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from flowwarden import (
    CALIBRATION_SCHEMA_VERSION,
    ThresholdCI,
    bootstrap_task_threshold_cis,
    bootstrap_threshold_ci,
    fit_task_thresholds,
    load_calibration_corpus,
    read_calibration_file,
    write_calibration_file,
)
from flowwarden.calibration import CostModel


REPO_ROOT = Path(__file__).resolve().parent.parent


# ---------------------------------------------------------------------------
# ThresholdCI dataclass
# ---------------------------------------------------------------------------


def test_threshold_ci_invariants_enforced():
    ThresholdCI(lower=0.1, point=0.2, upper=0.3, level=0.95, n_resamples=10)
    with pytest.raises(ValueError):
        ThresholdCI(lower=0.5, point=0.6, upper=0.4, level=0.95, n_resamples=10)
    with pytest.raises(ValueError):
        ThresholdCI(lower=-0.1, point=0.5, upper=0.6, level=0.95, n_resamples=10)
    with pytest.raises(ValueError):
        ThresholdCI(lower=0.1, point=0.5, upper=1.5, level=0.95, n_resamples=10)
    with pytest.raises(ValueError):
        ThresholdCI(lower=0.1, point=0.5, upper=0.6, level=1.5, n_resamples=10)
    with pytest.raises(ValueError):
        ThresholdCI(lower=0.1, point=0.5, upper=0.6, level=0.95, n_resamples=-1)


def test_threshold_ci_round_trip_via_dict():
    ci = ThresholdCI(
        lower=0.42, point=0.55, upper=0.71,
        level=0.95, n_resamples=200, method="percentile-bootstrap",
    )
    rebuilt = ThresholdCI.from_dict(ci.to_dict())
    assert rebuilt == ci


def test_threshold_ci_from_dict_rejects_malformed():
    with pytest.raises(ValueError):
        ThresholdCI.from_dict({"lower": 0.1})  # missing fields


# ---------------------------------------------------------------------------
# bootstrap_threshold_ci
# ---------------------------------------------------------------------------


def test_bootstrap_threshold_ci_basic_invariants():
    rows = load_calibration_corpus()
    ci = bootstrap_threshold_ci(
        rows, target_recall=0.5, n_resamples=50, seed=1,
    )
    assert 0.0 <= ci.lower <= ci.point <= ci.upper <= 1.0
    assert ci.level == 0.95
    assert ci.n_resamples > 0
    assert ci.method == "percentile-bootstrap"


def test_bootstrap_threshold_ci_is_deterministic_under_seed():
    rows = load_calibration_corpus()
    a = bootstrap_threshold_ci(rows, target_recall=0.5, n_resamples=40, seed=7)
    b = bootstrap_threshold_ci(rows, target_recall=0.5, n_resamples=40, seed=7)
    assert a == b


def test_bootstrap_threshold_ci_seed_changes_interval():
    rows = load_calibration_corpus()
    a = bootstrap_threshold_ci(rows, target_recall=0.5, n_resamples=40, seed=1)
    b = bootstrap_threshold_ci(rows, target_recall=0.5, n_resamples=40, seed=999)
    # Same point estimate (it's anchored on the full corpus), but the
    # interval bounds usually differ across seeds.
    assert a.point == b.point
    assert (a.lower, a.upper) != (b.lower, b.upper) or (
        a.n_resamples == b.n_resamples == 0
    )


def test_bootstrap_threshold_ci_higher_level_widens_interval():
    rows = load_calibration_corpus()
    narrow = bootstrap_threshold_ci(
        rows, target_recall=0.5, n_resamples=80, seed=3, level=0.50,
    )
    wide = bootstrap_threshold_ci(
        rows, target_recall=0.5, n_resamples=80, seed=3, level=0.99,
    )
    # Percentile bootstrap CIs are nested in the level — 99% encloses 50%.
    assert wide.lower <= narrow.lower + 1e-9
    assert wide.upper >= narrow.upper - 1e-9


def test_bootstrap_threshold_ci_validates_inputs():
    rows = load_calibration_corpus()
    with pytest.raises(ValueError):
        bootstrap_threshold_ci(rows, target_recall=1.5)
    with pytest.raises(ValueError):
        bootstrap_threshold_ci(rows, target_recall=0.5, level=0.0)
    with pytest.raises(ValueError):
        bootstrap_threshold_ci(rows, target_recall=0.5, n_resamples=0)
    with pytest.raises(ValueError):
        bootstrap_threshold_ci([], target_recall=0.5)


def test_bootstrap_threshold_ci_supports_cost_model():
    rows = load_calibration_corpus()
    ci = bootstrap_threshold_ci(
        rows, n_resamples=40, seed=2, cost=CostModel(1.0, 5.0),
    )
    assert 0.0 <= ci.lower <= ci.point <= ci.upper <= 1.0


# ---------------------------------------------------------------------------
# bootstrap_task_threshold_cis
# ---------------------------------------------------------------------------


def test_bootstrap_task_threshold_cis_returns_per_task_and_fallback():
    rows = load_calibration_corpus()
    cis = bootstrap_task_threshold_cis(
        rows, target_recall=0.5, n_resamples=30, seed=4,
    )
    assert "per_task" in cis and "fallback" in cis
    assert isinstance(cis["fallback"], ThresholdCI)
    for task, ci in cis["per_task"].items():
        assert isinstance(ci, ThresholdCI)
        assert 0.0 <= ci.lower <= ci.point <= ci.upper <= 1.0
    # Tasks line up with the fitted task-threshold map (subset thereof).
    m = fit_task_thresholds(rows, target_recall=0.5)
    assert set(cis["per_task"]).issubset(set(m.per_task))


def test_bootstrap_task_threshold_cis_is_deterministic():
    rows = load_calibration_corpus()
    a = bootstrap_task_threshold_cis(rows, target_recall=0.5, n_resamples=20, seed=5)
    b = bootstrap_task_threshold_cis(rows, target_recall=0.5, n_resamples=20, seed=5)
    assert a == b


# ---------------------------------------------------------------------------
# CalibrationFile round-trip
# ---------------------------------------------------------------------------


def test_calibration_file_round_trips_theta_ci(tmp_path):
    rows = load_calibration_corpus()
    m = fit_task_thresholds(rows, target_recall=0.5)
    cis = bootstrap_task_threshold_cis(
        rows, target_recall=0.5, n_resamples=20, seed=6,
    )
    out = tmp_path / "theta.json"
    cf = write_calibration_file(out, m, target_recall=0.5, theta_ci=cis)
    # In-memory object retains a normalised theta_ci.
    assert cf.theta_ci is not None
    assert isinstance(cf.theta_ci["fallback"], ThresholdCI)
    # On-disk JSON retains the additive field while keeping the schema.
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert payload["schema_version"] == CALIBRATION_SCHEMA_VERSION
    assert "theta_ci" in payload
    assert "fallback" in payload["theta_ci"]
    assert "per_task" in payload["theta_ci"]
    # Re-read survives validation and reconstructs ThresholdCI objects.
    rb = read_calibration_file(out)
    assert rb.theta_ci is not None
    rb_fb = rb.theta_ci["fallback"]
    assert isinstance(rb_fb, ThresholdCI)
    assert rb_fb == cis["fallback"]
    for k, ci in cis["per_task"].items():
        assert rb.theta_ci["per_task"][k] == ci


def test_calibration_file_without_theta_ci_omits_field(tmp_path):
    """The new field is purely additive — files written by older
    callers (or without --ci) must not contain a ``theta_ci`` key."""
    rows = load_calibration_corpus()
    m = fit_task_thresholds(rows, target_recall=0.5)
    out = tmp_path / "theta.json"
    write_calibration_file(out, m, target_recall=0.5)
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert "theta_ci" not in payload


# ---------------------------------------------------------------------------
# CLI plumbing
# ---------------------------------------------------------------------------


def _run_cli(*args, cwd=REPO_ROOT):
    return subprocess.run(
        [sys.executable, "-m", "flowwarden", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        check=False,
    )


def test_cli_ci_flag_emits_theta_ci_in_payload():
    proc = _run_cli(
        "calibrate-semantic", "--ci",
        "--ci-resamples", "20", "--ci-seed", "11",
        "--target-recall", "0.5",
    )
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout)
    assert "theta_ci" in payload
    assert "per_task" in payload["theta_ci"]
    assert "fallback" in payload["theta_ci"]
    fb = payload["theta_ci"]["fallback"]
    assert 0.0 <= fb["lower"] <= fb["point"] <= fb["upper"] <= 1.0


def test_cli_ci_flag_persists_into_calibration_file(tmp_path):
    out = tmp_path / "theta.json"
    proc = _run_cli(
        "calibrate-semantic", "--ci",
        "--ci-resamples", "15", "--ci-seed", "12",
        "--target-recall", "0.5",
        "--write-calibration", str(out),
    )
    assert proc.returncode == 0, proc.stderr
    cf = read_calibration_file(out)
    assert cf.theta_ci is not None
    assert isinstance(cf.theta_ci["fallback"], ThresholdCI)
