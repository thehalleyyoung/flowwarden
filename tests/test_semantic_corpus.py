"""Tests for the embedding-fallback semantic-propagation harness.

These tests exercise the full benchmark corpus end-to-end (no mocks)
to ground README §"Performance / accuracy targets" row about
embedding-fallback label-recall.
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from flowwarden import (
    Label,
    LabelSet,
    embed,
    cosine,
    embedding_label_recovery,
    EMBED_DIM,
    EMBEDDING_DEFAULT_THRESHOLD,
)
from flowwarden.embedding import hits, split_sentences, NGRAM_N
from flowwarden.sidechannel import MarkerSpan, Sidechannel


REPO_ROOT = Path(__file__).resolve().parent.parent
CORPUS = REPO_ROOT / "benchmarks" / "semantic-propagation" / "corpus.jsonl"


# ---------------------------------------------------------------------------
# Embedding primitives
# ---------------------------------------------------------------------------


def test_embed_returns_unit_vector():
    v = embed("the quick brown fox jumps over the lazy dog")
    assert len(v) == EMBED_DIM
    norm = sum(x * x for x in v) ** 0.5
    assert abs(norm - 1.0) < 1e-9


def test_embed_empty_returns_zero_vector():
    v = embed("")
    assert len(v) == EMBED_DIM
    assert all(x == 0.0 for x in v)


def test_embed_is_deterministic():
    a = embed("Customer Jane Doe account 4001-5523")
    b = embed("Customer Jane Doe account 4001-5523")
    assert a == b


def test_cosine_self_similarity_is_one():
    v = embed("hello world this is a sentence with content")
    assert abs(cosine(v, v) - 1.0) < 1e-9


def test_cosine_unrelated_is_low():
    a = embed("Customer Jane Doe account number is 4001-5523 balance 12450")
    b = embed("Photosynthesis turns carbon dioxide and water into glucose with sunlight")
    assert cosine(a, b) < 0.15


def test_split_sentences_handles_multiple_terminators():
    spans = split_sentences("First. Second! Third? Fourth")
    bodies = [s for s, _, _ in spans]
    assert bodies == ["First.", "Second!", "Third?", "Fourth"]


def test_ngram_window_size_constant():
    # Pin NGRAM_N so changing it later is a deliberate decision —
    # the benchmark recall numbers depend on it.
    assert NGRAM_N == 4


# ---------------------------------------------------------------------------
# Recovery on synthetic spans
# ---------------------------------------------------------------------------


def test_embedding_recovery_finds_paraphrase_with_id_anchor():
    sc = Sidechannel()
    sid = sc.reserve_id()
    body = "Order 88471 SKU widget-pro-x ship to 221B Baker Street"
    sc.register(MarkerSpan(id=sid, labels=LabelSet({Label("pii")}), body=body))
    rewrite = "We received order 88471 for widget-pro-x; shipping to 221B Baker Street."
    out = embedding_label_recovery(rewrite, sc, threshold=0.30)
    assert len(out) == 1
    assert out[0].id == f"embed:{sid}"
    assert Label("pii") in out[0].labels


def test_embedding_recovery_rejects_unrelated_text():
    sc = Sidechannel()
    sid = sc.reserve_id()
    sc.register(
        MarkerSpan(
            id=sid,
            labels=LabelSet({Label("pii")}),
            body="Customer Jane Doe account 4001-5523",
        )
    )
    rewrite = "The capital of Mongolia is Ulaanbaatar; weather there is cold in winter."
    out = embedding_label_recovery(rewrite, sc, threshold=EMBEDDING_DEFAULT_THRESHOLD)
    assert out == []


def test_embedding_recovery_attributes_to_best_sentence():
    sc = Sidechannel()
    sid = sc.reserve_id()
    sc.register(
        MarkerSpan(
            id=sid,
            labels=LabelSet({Label("secret")}),
            body="API key sk-live-9f3a2b1c8d7e for prod-billing",
        )
    )
    rewrite = (
        "We discussed the weather earlier. "
        "On 2026-04-22 we rotated the prod-billing API key sk-live-9f3a2b1c8d7e. "
        "Let me know if you need anything else."
    )
    out = embedding_label_recovery(rewrite, sc, threshold=0.30)
    assert len(out) == 1
    assert "sk-live-9f3a2b1c8d7e" in out[0].body


# ---------------------------------------------------------------------------
# End-to-end fixture test against the bundled corpus (mandatory e2e)
# ---------------------------------------------------------------------------


def _load_corpus():
    assert CORPUS.exists(), f"corpus missing: {CORPUS}"
    return [json.loads(line) for line in CORPUS.read_text().splitlines() if line.strip()]


def test_corpus_is_well_formed():
    rows = _load_corpus()
    assert len(rows) >= 25, "corpus should ship at least 25 cases"
    required = {"id", "kind", "tool_output", "label", "rewrite", "should_recover"}
    ids = set()
    for row in rows:
        assert required <= set(row), f"missing fields in {row.get('id')}"
        assert row["id"] not in ids, f"duplicate id {row['id']}"
        ids.add(row["id"])
        assert isinstance(row["should_recover"], bool)
    # Need both positive and negative examples to compute precision.
    assert sum(1 for r in rows if r["should_recover"]) >= 15
    assert sum(1 for r in rows if not r["should_recover"]) >= 5


def test_corpus_recall_meets_default_threshold():
    """End-to-end: full pipeline on real fixture, real metric."""
    rows = _load_corpus()
    tp = fn = fp = tn = 0
    for row in rows:
        sc = Sidechannel()
        sid = sc.reserve_id()
        sc.register(
            MarkerSpan(
                id=sid,
                labels=LabelSet({Label(row["label"])}),
                body=row["tool_output"],
            )
        )
        recovered = bool(hits(row["rewrite"], sc, threshold=EMBEDDING_DEFAULT_THRESHOLD))
        if row["should_recover"] and recovered:
            tp += 1
        elif row["should_recover"] and not recovered:
            fn += 1
        elif not row["should_recover"] and recovered:
            fp += 1
        else:
            tn += 1
    pos = tp + fn
    neg = fp + tn
    recall = tp / pos if pos else 0.0
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    # The README target line: "Embedding-fallback label-recall ≥ 92%".
    assert recall >= 0.92, f"recall {recall:.3f} below 0.92 target (tp={tp} fn={fn})"
    # No false positives on this corpus — char-ngram unrelated text is well separated.
    assert precision >= 0.95, f"precision {precision:.3f} below 0.95 floor (fp={fp})"
    assert neg >= 1


# ---------------------------------------------------------------------------
# CLI: bench-semantic subcommand
# ---------------------------------------------------------------------------


def test_cli_bench_semantic_runs_against_bundled_corpus(tmp_path):
    out_path = tmp_path / "results.json"
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "flowwarden",
            "bench-semantic",
            "--write-results",
            str(out_path),
            "--min-recall",
            "0.92",
        ],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(out_path.read_text())
    assert payload["overall"]["recall"] >= 0.92
    assert payload["overall"]["precision"] >= 0.95
    # by_kind breakdown should include the four positive perturbations and unrelated.
    kinds = set(payload["by_kind"].keys())
    assert {"paraphrase", "summarize", "format_convert", "unrelated"} <= kinds


def test_cli_bench_semantic_min_recall_gate_fires(tmp_path):
    """An impossible recall floor must cause non-zero exit."""
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "flowwarden",
            "bench-semantic",
            "--threshold",
            "0.999",
            "--min-recall",
            "0.99",
        ],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 1
    assert "recall" in proc.stderr.lower()


def test_cli_bench_semantic_emits_per_case_rows():
    proc = subprocess.run(
        [sys.executable, "-m", "flowwarden", "bench-semantic", "--cases"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout)
    assert "cases" in payload and len(payload["cases"]) >= 25
    sample = payload["cases"][0]
    assert {"id", "kind", "should_recover", "recovered", "similarity", "outcome"} <= set(sample)


# ---------------------------------------------------------------------------
# Public API surface
# ---------------------------------------------------------------------------


def test_top_level_exports_present():
    import flowwarden

    for name in ("embed", "cosine", "embedding_label_recovery", "EMBED_DIM"):
        assert hasattr(flowwarden, name), f"missing top-level export: {name}"
