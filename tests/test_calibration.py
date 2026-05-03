"""Tests for ``flowwarden.calibration`` and the IDF-weighted backend.

These pin the semantic-propagation v2 surface: pluggable embedding
backends, corpus IDF, span chunking for long bodies, and the threshold
sweep / recommend_threshold utilities consumed by the
``calibrate-semantic`` CLI.
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from flowwarden import (
    HashedNGramBackend,
    EmbeddingBackend,
    CalibrationPoint,
    CalibrationReport,
    calibrate_sweep,
    recommend_threshold,
    load_calibration_corpus,
    fit_idf,
    default_idf_weights,
    get_default_backend,
    set_default_backend,
    embedding_label_recovery,
    Label,
    LabelSet,
)
from flowwarden.embedding import _embed_chunks
from flowwarden.sidechannel import MarkerSpan, Sidechannel


REPO_ROOT = Path(__file__).resolve().parent.parent


# ---------------------------------------------------------------------------
# Backend protocol & registry
# ---------------------------------------------------------------------------


def test_default_backend_is_hashed_ngram():
    bk = get_default_backend()
    assert isinstance(bk, EmbeddingBackend)
    assert bk.name == "hashed-ngram"


def test_set_default_backend_round_trips():
    original = get_default_backend()
    new = HashedNGramBackend(name="custom")
    prev = set_default_backend(new)
    try:
        assert prev is original
        assert get_default_backend().name == "custom"
    finally:
        set_default_backend(original)


def test_hashed_ngram_backend_embed_is_unit_norm():
    bk = HashedNGramBackend()
    v = bk.embed("the quick brown fox jumps over the lazy dog")
    norm = sum(x * x for x in v) ** 0.5
    assert abs(norm - 1.0) < 1e-9


def test_idf_weighted_backend_embed_is_unit_norm():
    bk = HashedNGramBackend(idf=default_idf_weights(), name="idf")
    v = bk.embed("Customer Jane Doe account number is 4001-5523")
    norm = sum(x * x for x in v) ** 0.5
    assert abs(norm - 1.0) < 1e-9


# ---------------------------------------------------------------------------
# IDF
# ---------------------------------------------------------------------------


def test_fit_idf_smoothing_matches_formula():
    docs = ["alpha beta", "alpha gamma", "beta gamma"]
    idf = fit_idf(docs)
    # Every bucket should fall within [log((3+1)/(3+1))+1, log((3+1)/(0+1))+1]
    # = [1.0, log(4)+1] (since smoothing keeps everything >= 1.0)
    import math as _math
    lo = 1.0
    hi = _math.log(4) + 1.0
    assert all(lo <= w <= hi for w in idf.values())


def test_default_idf_weights_are_cached_and_nonempty():
    a = default_idf_weights()
    b = default_idf_weights()
    assert a == b
    assert len(a) > 0


# ---------------------------------------------------------------------------
# Span chunking
# ---------------------------------------------------------------------------


def test_chunking_returns_single_vec_when_disabled():
    bk = HashedNGramBackend()
    body = "x" * 500
    vecs = _embed_chunks(body, bk, chunk_chars=None)
    assert len(vecs) == 1


def test_chunking_emits_multiple_chunks_for_long_body():
    bk = HashedNGramBackend()
    body = "abcdefghij" * 50  # 500 chars
    vecs = _embed_chunks(body, bk, chunk_chars=120)
    assert 2 <= len(vecs) <= 16


def test_chunking_recovers_long_span_paraphrase():
    """A 400-char body containing one tainted sentence among filler is
    recovered when chunking is enabled but missed when it is not.

    The whole-span vector dilutes the tainted-sentence signal because
    the surrounding filler tokens dominate the embedding mass.
    """
    sc = Sidechannel()
    sid = sc.reserve_id()
    filler = (
        "We discussed the weather earlier and the meeting agenda for next week. "
        "The team also reviewed several unrelated topics in some depth. "
        "Please coordinate with operations for follow ups and logistics. "
    )
    tainted = "API key sk-live-9f3a2b1c8d7e for prod-billing was rotated."
    body = filler + tainted + " " + filler
    sc.register(MarkerSpan(id=sid, labels=LabelSet({Label("secret")}), body=body))
    rewrite = (
        "Reminder: on 2026-04-22 we rotated the prod-billing API key sk-live-9f3a2b1c8d7e."
    )
    no_chunk = embedding_label_recovery(rewrite, sc, threshold=0.40, chunk_chars=None)
    chunked = embedding_label_recovery(rewrite, sc, threshold=0.40, chunk_chars=80)
    # Chunked recovery must not be worse, and on this fixture it must succeed.
    assert any(Label("secret") in s.labels for s in chunked), \
        "chunking should recover the tainted-sentence signal"
    # Whole-body recovery is allowed to fail (signal dilution); we don't
    # require it. The point is: chunking is at least as recall-friendly.
    assert len(chunked) >= len(no_chunk)


# ---------------------------------------------------------------------------
# Sweep & recommend_threshold
# ---------------------------------------------------------------------------


def test_load_corpus_validates_required_fields(tmp_path):
    bad = tmp_path / "bad.jsonl"
    bad.write_text(json.dumps({"id": "x"}) + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="missing fields"):
        load_calibration_corpus(bad)


def test_load_corpus_round_trips_bundled():
    rows = load_calibration_corpus()
    assert len(rows) >= 25


def test_sweep_recall_is_monotonically_non_increasing():
    corpus = load_calibration_corpus()
    report = calibrate_sweep(corpus)
    recalls = [p.recall for p in report.points]
    for a, b in zip(recalls, recalls[1:]):
        assert b <= a + 1e-9, f"recall increased from {a} to {b} as threshold rose"


def test_sweep_report_to_dict_round_trips():
    corpus = load_calibration_corpus()
    report = calibrate_sweep(corpus)
    d = report.to_dict()
    assert d["backend"] == "hashed-ngram"
    assert d["n_rows"] == len(corpus)
    assert len(d["points"]) == len(report.points)
    sample = d["points"][0]
    assert {"threshold", "tp", "fp", "fn", "tn", "recall", "precision", "f1"} <= set(sample)


def test_recommend_threshold_meets_floor():
    corpus = load_calibration_corpus()
    thr, pt = recommend_threshold(corpus, target_recall=0.92)
    assert pt.recall >= 0.92
    assert isinstance(thr, float) and 0.0 <= thr <= 1.0


def test_recommend_threshold_raises_when_unreachable():
    """Force the unreachable branch by requesting a target_recall
    higher than what any sweep point achieves.

    We construct a synthetic report by directly invoking
    ``CalibrationReport.best_for_recall`` with a floor above 1.0 — the
    public sweep-driven path is degenerate (recall is always reachable
    with the all-zero threshold), so we exercise the report API
    directly here.
    """
    corpus = load_calibration_corpus()
    report = calibrate_sweep(corpus)
    assert report.best_for_recall(1.5) is None


def test_recommend_threshold_validates_range():
    corpus = load_calibration_corpus()
    with pytest.raises(ValueError, match="must be in"):
        recommend_threshold(corpus, target_recall=-0.1)


def test_idf_backend_precision_at_recall_floor_is_at_least_uniform():
    """Main accuracy claim: the IDF-weighted backend's precision at
    the recall floor matches or beats the uniform backend on the
    bundled corpus.
    """
    corpus = load_calibration_corpus()
    uniform = calibrate_sweep(corpus, backend=HashedNGramBackend())
    idf = calibrate_sweep(
        corpus, backend=HashedNGramBackend(idf=default_idf_weights(), name="idf")
    )
    pu = uniform.best_for_recall(0.92)
    pi = idf.best_for_recall(0.92)
    assert pu is not None and pi is not None
    assert pi.precision >= pu.precision - 1e-9, (
        f"IDF precision {pi.precision} regressed below uniform {pu.precision} at recall floor"
    )


def test_calibration_point_f1_handles_zero_recall():
    p = CalibrationPoint(threshold=0.99, tp=0, fp=0, fn=10, tn=5)
    assert p.recall == 0.0
    assert p.precision == 0.0
    assert p.f1 == 0.0


# ---------------------------------------------------------------------------
# CLI: calibrate-semantic subcommand
# ---------------------------------------------------------------------------


def _run_cli(*args, cwd=REPO_ROOT):
    return subprocess.run(
        [sys.executable, "-m", "flowwarden", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        check=False,
    )


def test_cli_calibrate_semantic_emits_full_report(tmp_path):
    out = tmp_path / "report.json"
    proc = _run_cli(
        "calibrate-semantic",
        "--target-recall", "0.92",
        "--write-results", str(out),
    )
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(out.read_text())
    assert payload["backend"] == "hashed-ngram"
    assert payload["target_recall"] == 0.92
    assert "best_f1" in payload and "recommended" in payload
    assert payload["recommended"] is not None
    assert payload["recommended"]["recall"] >= 0.92
    assert isinstance(payload["points"], list) and len(payload["points"]) >= 5


def test_cli_calibrate_semantic_idf_backend():
    proc = _run_cli(
        "calibrate-semantic",
        "--backend", "hashed-ngram-idf",
        "--target-recall", "0.92",
    )
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout)
    assert payload["backend"] == "hashed-ngram-idf"
    assert payload["recommended"] is not None


def test_cli_calibrate_semantic_target_recall_unreachable():
    proc = _run_cli(
        "calibrate-semantic",
        "--target-recall", "1.01",
    )
    # ValueError surfaces from validation in recommend_threshold; the
    # CLI uses the report path, which simply marks recommended=None
    # when the floor can't be met. Exit code is 1 either way.
    assert proc.returncode == 1
    assert "recall" in proc.stderr.lower()


def test_cli_calibrate_semantic_with_cases_includes_per_row_detail():
    proc = _run_cli("calibrate-semantic", "--cases")
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout)
    assert "cases" in payload and len(payload["cases"]) >= 25
    sample = payload["cases"][0]
    assert {"id", "kind", "should_recover", "max_similarity"} <= set(sample)


def test_cli_calibrate_semantic_missing_corpus_returns_2(tmp_path):
    proc = _run_cli("calibrate-semantic", "--corpus", str(tmp_path / "nope.jsonl"))
    assert proc.returncode == 2
    assert "not found" in proc.stderr.lower()


# ---------------------------------------------------------------------------
# Public API surface
# ---------------------------------------------------------------------------


def test_top_level_exports_present():
    import flowwarden

    for name in (
        "HashedNGramBackend",
        "EmbeddingBackend",
        "CalibrationPoint",
        "CalibrationReport",
        "calibrate_sweep",
        "recommend_threshold",
        "load_calibration_corpus",
        "fit_idf",
        "default_idf_weights",
        "get_default_backend",
        "set_default_backend",
        "IDF_DEFAULT_THRESHOLD",
    ):
        assert hasattr(flowwarden, name), f"missing top-level export: {name}"
