"""Tests for Step 149 — recalibrate(task, corpus) with k-fold cross-validation.

Pins:

* :func:`recalibrate` produces a :class:`RecalibrateResult` with ``theta``
  in [0,1], a ``theta_ci`` with valid bounds, and ``folds`` matching the
  requested number of folds.
* Fold results have sane recall / precision values.
* With ``calibration_path`` provided, the file is written atomically and
  can be round-tripped via :func:`read_calibration_file`.
* Recalibrating a second time updates the ``per_task`` table and preserves
  existing entries for other tasks.
* Corpus filtering by ``task`` and ``kind`` (legacy) both work.
* Error cases: folds < 2, target_recall out of [0,1], unknown task, too few
  positives for the requested fold count.
* Corpus supplied as a :class:`~pathlib.Path` (JSONL file) works identically.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from flowwarden import (
    CALIBRATION_SCHEMA_VERSION,
    CalibrationFile,
    CalibrationFileVersionError,
    CrossValFold,
    RecalibrateResult,
    TaskThresholdMap,
    recalibrate,
    read_calibration_file,
    write_calibration_file,
)


# ---------------------------------------------------------------------------
# Offline corpus fixture
# ---------------------------------------------------------------------------

_TASKS = ("paraphrase", "summarise", "translate")
_N_PER_TASK = 30  # enough positives for 5 folds


def _make_corpus_row(
    idx: int,
    task: str,
    *,
    use_kind_field: bool = False,
) -> dict:
    """Return one synthetic corpus row.

    Every even row is a positive example (should_recover=True); odd rows are
    negatives.  The body text is designed so the HashedNGramBackend returns a
    high similarity for positives (same text) and zero for negatives
    (completely different text).
    """
    body = f"sensitive value {task} {idx}"
    if idx % 2 == 0:
        rewrite = body  # identical → high cosine
        should_recover = True
    else:
        rewrite = f"unrelated sentence {idx * 997} xyz qrs"
        should_recover = False
    row: dict = {
        "id": f"{task}-{idx}",
        "tool_output": body,
        "label": "pii",
        "rewrite": rewrite,
        "should_recover": should_recover,
    }
    if use_kind_field:
        row["kind"] = task
    else:
        row["task"] = task
    return row


def _offline_corpus(
    tasks: tuple[str, ...] = _TASKS,
    n_per_task: int = _N_PER_TASK,
    *,
    use_kind_field: bool = False,
) -> list[dict]:
    rows = []
    for task in tasks:
        for i in range(n_per_task):
            rows.append(_make_corpus_row(i, task, use_kind_field=use_kind_field))
    return rows


@pytest.fixture()
def corpus() -> list[dict]:
    return _offline_corpus()


@pytest.fixture()
def corpus_path(tmp_path: Path) -> Path:
    rows = _offline_corpus()
    p = tmp_path / "corpus.jsonl"
    p.write_text("\n".join(json.dumps(r) for r in rows), encoding="utf-8")
    return p


# ---------------------------------------------------------------------------
# Basic shape of RecalibrateResult
# ---------------------------------------------------------------------------


def test_recalibrate_returns_result_type(corpus):
    result = recalibrate("paraphrase", corpus, folds=3, target_recall=0.5)
    assert isinstance(result, RecalibrateResult)


def test_recalibrate_theta_in_unit_interval(corpus):
    result = recalibrate("paraphrase", corpus, folds=3, target_recall=0.5)
    assert 0.0 <= result.theta <= 1.0


def test_recalibrate_task_name_preserved(corpus):
    result = recalibrate("summarise", corpus, folds=3, target_recall=0.5)
    assert result.task == "summarise"


def test_recalibrate_folds_count_matches_requested(corpus):
    result = recalibrate("translate", corpus, folds=5, target_recall=0.5)
    assert result.folds == 5


def test_recalibrate_fold_results_all_crossvalfold(corpus):
    result = recalibrate("paraphrase", corpus, folds=3, target_recall=0.5)
    assert len(result.fold_results) == 3
    for f in result.fold_results:
        assert isinstance(f, CrossValFold)


def test_recalibrate_fold_metrics_valid_range(corpus):
    result = recalibrate("paraphrase", corpus, folds=3, target_recall=0.5)
    for f in result.fold_results:
        assert 0.0 <= f.recall <= 1.0
        assert 0.0 <= f.precision <= 1.0
        assert 0.0 <= f.f1 <= 1.0
        assert 0.0 <= f.threshold <= 1.0
        assert f.n_train > 0
        assert f.n_test > 0


def test_recalibrate_theta_ci_valid(corpus):
    result = recalibrate("paraphrase", corpus, folds=3, target_recall=0.5)
    ci = result.theta_ci
    assert 0.0 <= ci.lower <= ci.point <= ci.upper <= 1.0


def test_recalibrate_no_calibration_file_without_path(corpus):
    result = recalibrate("paraphrase", corpus, folds=3, target_recall=0.5)
    assert result.calibration_file is None


# ---------------------------------------------------------------------------
# Corpus supplied as a Path (JSONL file)
# ---------------------------------------------------------------------------


def test_recalibrate_accepts_corpus_path(corpus_path):
    result = recalibrate("paraphrase", corpus_path, folds=3, target_recall=0.5)
    assert isinstance(result, RecalibrateResult)
    assert 0.0 <= result.theta <= 1.0


# ---------------------------------------------------------------------------
# Legacy ``kind`` field fallback
# ---------------------------------------------------------------------------


def test_recalibrate_kind_field_fallback():
    """Corpus rows that carry ``kind`` but no ``task`` must still be matched."""
    corpus = _offline_corpus(use_kind_field=True)
    result = recalibrate("paraphrase", corpus, folds=3, target_recall=0.5)
    assert result.task == "paraphrase"
    assert isinstance(result, RecalibrateResult)


# ---------------------------------------------------------------------------
# Persist to calibration file
# ---------------------------------------------------------------------------


def test_recalibrate_writes_calibration_file(corpus, tmp_path):
    out = tmp_path / "theta.json"
    result = recalibrate("paraphrase", corpus, folds=3, calibration_path=out)
    assert result.calibration_file is not None
    assert isinstance(result.calibration_file, CalibrationFile)
    assert out.exists()


def test_recalibrate_file_schema_version(corpus, tmp_path):
    out = tmp_path / "theta.json"
    recalibrate("paraphrase", corpus, folds=3, calibration_path=out)
    cf = read_calibration_file(out)
    assert cf.schema_version == CALIBRATION_SCHEMA_VERSION


def test_recalibrate_file_contains_task_threshold(corpus, tmp_path):
    out = tmp_path / "theta.json"
    result = recalibrate("paraphrase", corpus, folds=3, calibration_path=out)
    cf = read_calibration_file(out)
    assert "paraphrase" in cf.thresholds.per_task
    assert cf.thresholds.per_task["paraphrase"] == result.theta


def test_recalibrate_file_roundtrip(corpus, tmp_path):
    out = tmp_path / "theta.json"
    result = recalibrate("summarise", corpus, folds=3, calibration_path=out)
    cf = read_calibration_file(out)
    assert cf.thresholds.per_task["summarise"] == result.theta


def test_recalibrate_preserves_existing_tasks(corpus, tmp_path):
    """Calling recalibrate for task A then task B must keep A's entry."""
    out = tmp_path / "theta.json"
    r_a = recalibrate("paraphrase", corpus, folds=3, calibration_path=out)
    r_b = recalibrate("summarise", corpus, folds=3, calibration_path=out)
    cf = read_calibration_file(out)
    assert cf.thresholds.per_task["paraphrase"] == r_a.theta
    assert cf.thresholds.per_task["summarise"] == r_b.theta


def test_recalibrate_updates_existing_entry(corpus, tmp_path):
    """A second recalibrate call for the same task overwrites the old θ."""
    out = tmp_path / "theta.json"
    recalibrate("paraphrase", corpus, folds=3, target_recall=0.5, calibration_path=out)
    r2 = recalibrate("paraphrase", corpus, folds=3, target_recall=0.1, calibration_path=out)
    cf = read_calibration_file(out)
    assert cf.thresholds.per_task["paraphrase"] == r2.theta


def test_recalibrate_notes_written_to_file(corpus, tmp_path):
    out = tmp_path / "theta.json"
    recalibrate("paraphrase", corpus, folds=3, calibration_path=out, notes="test-run")
    cf = read_calibration_file(out)
    assert cf.notes == "test-run"


def test_recalibrate_no_tmp_file_left_behind(corpus, tmp_path):
    out = tmp_path / "theta.json"
    recalibrate("paraphrase", corpus, folds=3, calibration_path=out)
    leftovers = list(tmp_path.glob("*.tmp"))
    assert leftovers == []


# ---------------------------------------------------------------------------
# Error handling
# ---------------------------------------------------------------------------


def test_recalibrate_raises_for_folds_less_than_2(corpus):
    with pytest.raises(ValueError, match=r"folds must be"):
        recalibrate("paraphrase", corpus, folds=1)


def test_recalibrate_raises_for_invalid_target_recall(corpus):
    with pytest.raises(ValueError, match="target_recall"):
        recalibrate("paraphrase", corpus, target_recall=1.5)
    with pytest.raises(ValueError, match="target_recall"):
        recalibrate("paraphrase", corpus, target_recall=-0.1)


def test_recalibrate_raises_for_unknown_task(corpus):
    with pytest.raises(ValueError, match="no corpus rows found"):
        recalibrate("nonexistent-task-xyz", corpus, folds=3)


def test_recalibrate_raises_when_too_few_positives(corpus):
    """Only 1 positive example cannot be split into 5 folds."""
    tiny = [
        {"id": "a", "task": "tiny-task", "tool_output": "x", "label": "pii",
         "rewrite": "x", "should_recover": True},
        {"id": "b", "task": "tiny-task", "tool_output": "y", "label": "pii",
         "rewrite": "z", "should_recover": False},
    ]
    with pytest.raises(ValueError, match="positive"):
        recalibrate("tiny-task", tiny, folds=5)


# ---------------------------------------------------------------------------
# to_dict serialisation
# ---------------------------------------------------------------------------


def test_recalibrate_result_to_dict_has_expected_keys(corpus):
    result = recalibrate("paraphrase", corpus, folds=3, target_recall=0.5)
    d = result.to_dict()
    assert d["task"] == "paraphrase"
    assert "theta" in d
    assert "theta_ci" in d
    assert "folds" in d
    assert "fold_results" in d
    assert isinstance(d["fold_results"], list)
    assert len(d["fold_results"]) == 3


def test_crossvalfold_to_dict_has_expected_keys(corpus):
    result = recalibrate("paraphrase", corpus, folds=3, target_recall=0.5)
    fd = result.fold_results[0].to_dict()
    for key in ("fold_index", "n_train", "n_test", "threshold", "recall",
                "precision", "f1"):
        assert key in fd


# ---------------------------------------------------------------------------
# Integration with top-level exports
# ---------------------------------------------------------------------------


def test_top_level_exports_present():
    import flowwarden
    for name in (
        "recalibrate",
        "RecalibrateResult",
        "CrossValFold",
        "TaskThresholdMap",
        "CalibrationFile",
        "CALIBRATION_SCHEMA_VERSION",
        "CalibrationFileVersionError",
        "write_calibration_file",
        "read_calibration_file",
        "fit_task_thresholds",
    ):
        assert hasattr(flowwarden, name), f"missing top-level export: {name}"
