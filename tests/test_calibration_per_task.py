"""Tests for Step 70 — per-task θ calibration written to a versioned
calibration file.

Pins:

* :class:`TaskThresholdMap` and :func:`fit_task_thresholds` produce a
  per-task table whose tasks come from the row's ``task`` field
  (falling back to ``kind`` for legacy corpora).
* :func:`write_calibration_file` emits JSON tagged with the
  :data:`CALIBRATION_SCHEMA_VERSION` constant, includes a corpus
  ``sha256``, and survives a round-trip via
  :func:`read_calibration_file`.
* Forward/backward incompatibility surfaces as
  :class:`CalibrationFileVersionError`.
* The ``flowwarden calibrate-semantic`` CLI gains
  ``--per-task`` and ``--write-calibration`` flags that emit a
  schema-valid file.
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from flowwarden import (
    CALIBRATION_SCHEMA_VERSION,
    CalibrationFile,
    CalibrationFileVersionError,
    CostModel,
    TaskThresholdMap,
    fit_task_thresholds,
    load_calibration_corpus,
    read_calibration_file,
    write_calibration_file,
)


REPO_ROOT = Path(__file__).resolve().parent.parent


# ---------------------------------------------------------------------------
# TaskThresholdMap
# ---------------------------------------------------------------------------


def test_task_threshold_map_unknown_falls_back():
    m = TaskThresholdMap(per_task={"customer-support": 0.78}, fallback=0.5)
    assert m.threshold_for("customer-support") == 0.78
    assert m.threshold_for("nonexistent") == 0.5
    assert m.threshold_for(None) == 0.5


def test_task_threshold_map_to_dict_is_sorted_and_rounded():
    m = TaskThresholdMap(
        per_task={"zeta": 0.123456789, "alpha": 0.5}, fallback=0.6
    )
    d = m.to_dict()
    assert list(d["per_task"].keys()) == ["alpha", "zeta"]
    assert d["per_task"]["zeta"] == round(0.123456789, 6)
    assert d["fallback"] == 0.6


def test_task_threshold_map_from_dict_validates_range():
    with pytest.raises(ValueError, match=r"outside \[0,1\]"):
        TaskThresholdMap.from_dict({"per_task": {"x": 1.5}, "fallback": 0.5})
    with pytest.raises(ValueError, match=r"outside \[0,1\]"):
        TaskThresholdMap.from_dict({"per_task": {}, "fallback": -0.1})


def test_task_threshold_map_from_dict_round_trips():
    src = TaskThresholdMap(
        per_task={"summarise": 0.4, "triage": 0.7}, fallback=0.55
    )
    rebuilt = TaskThresholdMap.from_dict(src.to_dict())
    assert rebuilt == src


# ---------------------------------------------------------------------------
# fit_task_thresholds
# ---------------------------------------------------------------------------


def test_fit_task_thresholds_uses_kind_fallback_when_task_absent():
    """Bundled corpus has no ``task`` field; the fitter must fall back
    to ``kind`` so legacy corpora still produce a useful per-task map.
    """
    rows = load_calibration_corpus()
    m = fit_task_thresholds(rows, target_recall=0.5)
    # Bundled corpus uses 'paraphrase', 'summarize', etc. as kinds.
    assert "paraphrase" in m.per_task
    # All-negative kind should be omitted from the per-task table.
    assert "unrelated" not in m.per_task
    assert 0.0 <= m.fallback <= 1.0
    for thr in m.per_task.values():
        assert 0.0 <= thr <= 1.0


def test_fit_task_thresholds_honours_explicit_task_field():
    """When rows carry a ``task`` field it takes priority over ``kind``."""
    rows = load_calibration_corpus()
    # Rebrand all rows under two synthetic tasks so we can pin the keys.
    tagged = []
    for i, r in enumerate(rows):
        r2 = dict(r)
        r2["task"] = "alpha-task" if i % 2 == 0 else "beta-task"
        tagged.append(r2)
    m = fit_task_thresholds(tagged, target_recall=0.5)
    assert set(m.per_task) <= {"alpha-task", "beta-task"}
    # At least one of the explicit tasks must survive (each half has
    # positives in the bundled corpus).
    assert m.per_task, "expected at least one explicit task threshold"
    # Original kinds must NOT leak through when 'task' is explicit.
    assert "paraphrase" not in m.per_task
    assert "summarize" not in m.per_task


def test_fit_task_thresholds_validates_target_recall():
    rows = load_calibration_corpus()
    with pytest.raises(ValueError):
        fit_task_thresholds(rows, target_recall=1.5)


def test_fit_task_thresholds_cost_high_fn_picks_no_higher_thresholds():
    rows = load_calibration_corpus()
    default = fit_task_thresholds(rows, target_recall=0.92)
    cost_fit = fit_task_thresholds(rows, cost=CostModel(1.0, 1000.0))
    for k, default_thr in default.per_task.items():
        if k in cost_fit.per_task:
            assert cost_fit.per_task[k] <= default_thr + 1e-9


# ---------------------------------------------------------------------------
# Versioned calibration file
# ---------------------------------------------------------------------------


def _sample_map() -> TaskThresholdMap:
    return TaskThresholdMap(
        per_task={"customer-support": 0.78, "triage": 0.62}, fallback=0.55
    )


def test_write_calibration_file_emits_schema_version(tmp_path):
    out = tmp_path / "theta.json"
    cf = write_calibration_file(
        out,
        _sample_map(),
        backend="hashed-ngram",
        target_recall=0.92,
    )
    assert isinstance(cf, CalibrationFile)
    assert cf.schema_version == CALIBRATION_SCHEMA_VERSION
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert payload["schema_version"] == CALIBRATION_SCHEMA_VERSION
    assert payload["thresholds"]["per_task"]["customer-support"] == 0.78
    assert payload["target_recall"] == 0.92
    # Timestamp uses Zulu suffix.
    assert payload["created_at"].endswith("Z")
    # JSON is deterministic (sort_keys=True) so the file is diff-friendly.
    assert payload == dict(sorted(payload.items()))


def test_write_calibration_file_records_corpus_sha256(tmp_path):
    corpus = tmp_path / "corp.jsonl"
    corpus.write_text(
        '{"id":"r1","kind":"paraphrase","tool_output":"x","label":"pii",'
        '"rewrite":"y","should_recover":true}\n',
        encoding="utf-8",
    )
    out = tmp_path / "theta.json"
    cf = write_calibration_file(
        out,
        _sample_map(),
        corpus_path=corpus,
        target_recall=0.9,
    )
    assert cf.corpus_sha256 is not None and len(cf.corpus_sha256) == 64
    assert cf.corpus_n_rows == 1


def test_write_calibration_file_round_trip_via_read(tmp_path):
    out = tmp_path / "theta.json"
    write_calibration_file(
        out,
        _sample_map(),
        target_recall=0.92,
        cost_model=CostModel(1.0, 5.0),
        notes="round-trip",
    )
    cf = read_calibration_file(out)
    assert cf.schema_version == CALIBRATION_SCHEMA_VERSION
    assert cf.thresholds == _sample_map()
    assert cf.target_recall == 0.92
    assert cf.cost_model == {"fp_cost": 1.0, "fn_cost": 5.0}
    assert cf.notes == "round-trip"


def test_read_calibration_file_rejects_unknown_schema(tmp_path):
    bad = tmp_path / "theta.json"
    bad.write_text(
        json.dumps(
            {
                "schema_version": "fw.calibration/v999",
                "thresholds": {"per_task": {}, "fallback": 0.5},
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(CalibrationFileVersionError):
        read_calibration_file(bad)


def test_read_calibration_file_rejects_malformed_thresholds(tmp_path):
    bad = tmp_path / "theta.json"
    bad.write_text(
        json.dumps(
            {
                "schema_version": CALIBRATION_SCHEMA_VERSION,
                "thresholds": "not-an-object",
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError):
        read_calibration_file(bad)


def test_read_calibration_file_missing_path(tmp_path):
    with pytest.raises(FileNotFoundError):
        read_calibration_file(tmp_path / "nope.json")


def test_write_is_atomic_no_tmp_left_behind(tmp_path):
    out = tmp_path / "theta.json"
    write_calibration_file(out, _sample_map())
    # No "*.tmp" siblings should remain after a successful write.
    leftovers = list(tmp_path.glob("*.tmp"))
    assert leftovers == []
    assert out.exists()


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


def test_cli_per_task_flag_emits_task_thresholds():
    proc = _run_cli("calibrate-semantic", "--per-task", "--target-recall", "0.5")
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout)
    assert "task_thresholds" in payload
    assert "per_task" in payload["task_thresholds"]
    assert "fallback" in payload["task_thresholds"]


def test_cli_write_calibration_writes_versioned_file(tmp_path):
    out = tmp_path / "theta.json"
    proc = _run_cli(
        "calibrate-semantic",
        "--target-recall", "0.5",
        "--write-calibration", str(out),
    )
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert payload["schema_version"] == CALIBRATION_SCHEMA_VERSION
    # The CLI must have re-loaded the file successfully.
    cf = read_calibration_file(out)
    assert isinstance(cf.thresholds, TaskThresholdMap)
    # The stdout payload reports the file's path & schema version.
    stdout_payload = json.loads(proc.stdout)
    assert stdout_payload["calibration_file"]["path"] == str(out)
    assert stdout_payload["calibration_file"]["schema_version"] == (
        CALIBRATION_SCHEMA_VERSION
    )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def test_top_level_exports_present():
    import flowwarden

    for name in (
        "TaskThresholdMap",
        "fit_task_thresholds",
        "CalibrationFile",
        "CALIBRATION_SCHEMA_VERSION",
        "CalibrationFileVersionError",
        "write_calibration_file",
        "read_calibration_file",
    ):
        assert hasattr(flowwarden, name), f"missing top-level export: {name}"
