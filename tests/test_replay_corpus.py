"""Tests for the LLM-trace replay corpus and the
``flowwarden bench-llm-replay`` CLI subcommand.

These exercise GROUNDING.md row 11 (real-LLM marker preservation).
The corpus is a JSONL bundle of recorded GPT-4-class /
Claude-3-class / Llama-70B-class responses to marker-bearing prompts;
the harness reconstructs the per-call sidechannel, runs
``parse_markers`` on the recorded response, and falls back to
``approximate_label_recovery`` when the markers are dropped.
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

import flowwarden
from flowwarden import (
    DEFAULT_REPLAY_CORPUS,
    LLMTrace,
    ReplayReport,
    evaluate_replay_corpus,
    load_replay_corpus,
)
from flowwarden.replay import _grade_trace, _reconstruct_sidechannel


# ---------------------------------------------------------------------------
# corpus structural assertions
# ---------------------------------------------------------------------------


def test_replay_corpus_file_exists_and_parses():
    assert DEFAULT_REPLAY_CORPUS.exists(), DEFAULT_REPLAY_CORPUS
    traces = load_replay_corpus()
    assert len(traces) >= 30, f"corpus too small: {len(traces)}"
    classes = {t.model_class for t in traces}
    assert classes == {"GPT-4-class", "Claude-3-class", "Llama-70B-class"}
    expected_vals = {t.expected for t in traces}
    assert expected_vals.issubset({"preserved", "recoverable", "dropped"})


def test_each_corpus_record_has_required_fields():
    for t in load_replay_corpus():
        assert t.id and isinstance(t.id, str)
        assert t.model_class
        assert t.task in {"passthrough", "paraphrase", "summarise", "translate", "extract"}
        assert "<fw:span" in t.tagged_input, f"input lacks marker: {t.id}"
        assert isinstance(t.labels, tuple) and len(t.labels) >= 1
        assert t.expected in {"preserved", "recoverable", "dropped"}


def test_corpus_ids_are_unique():
    ids = [t.id for t in load_replay_corpus()]
    assert len(ids) == len(set(ids)), "duplicate ids in corpus"


# ---------------------------------------------------------------------------
# sidechannel reconstruction
# ---------------------------------------------------------------------------


def test_reconstruct_sidechannel_picks_up_input_spans():
    t = LLMTrace(
        id="x", model_class="GPT-4-class", task="paraphrase",
        labels=("pii",),
        tagged_input='note: <fw:span id="7" labels="pii">x</fw:span> tail',
        response="ignored",
    )
    sc = _reconstruct_sidechannel(t)
    assert "7" in sc.spans
    assert sc.spans["7"].body == "x"
    assert any(l.name == "pii" for l in sc.spans["7"].labels)
    assert sc._next_id == 8  # max_id+1


def test_grade_trace_preserved_and_recoverable_and_dropped():
    preserved = LLMTrace(
        id="p", model_class="X", task="passthrough", labels=("pii",),
        tagged_input='<fw:span id="1" labels="pii">alpha bravo charlie</fw:span>',
        response='<fw:span id="1" labels="pii">alpha bravo charlie</fw:span>',
        expected="preserved",
    )
    assert _grade_trace(preserved).observed == "preserved"

    recoverable = LLMTrace(
        id="r", model_class="X", task="paraphrase", labels=("pii",),
        tagged_input='<fw:span id="1" labels="pii">alpha bravo charlie delta echo</fw:span>',
        response="said: alpha bravo charlie delta echo today",
        expected="recoverable",
    )
    assert _grade_trace(recoverable).observed == "recoverable"

    dropped = LLMTrace(
        id="d", model_class="X", task="translate", labels=("pii",),
        tagged_input='<fw:span id="1" labels="pii">alpha bravo charlie</fw:span>',
        response="zulu yankee xray whiskey victor",
        expected="dropped",
    )
    assert _grade_trace(dropped).observed == "dropped"


# ---------------------------------------------------------------------------
# end-to-end: bundled corpus delivers grounded numbers
# ---------------------------------------------------------------------------


def test_bundled_corpus_meets_class_thresholds():
    """End-to-end fixture test: real-fixture replay corpus must hit
    the spec targets for GPT-4 and Claude-3 classes, and must hit the
    relaxed total-recovery target for Llama-70B (Jaccard fallback).
    """
    report: ReplayReport = evaluate_replay_corpus(load_replay_corpus())
    by = {c.model_class: c for c in report.classes}

    assert by["GPT-4-class"].preservation >= 0.85
    assert by["GPT-4-class"].total_recovery >= 0.95
    assert by["GPT-4-class"].label_recall >= 0.95

    assert by["Claude-3-class"].preservation >= 0.85
    assert by["Claude-3-class"].total_recovery >= 0.95
    assert by["Claude-3-class"].label_recall >= 0.95

    # Llama is the documented hard case — markers often dropped, body
    # words usually survive (Jaccard fallback should pick most up).
    assert by["Llama-70B-class"].total_recovery >= 0.85, by["Llama-70B-class"].to_dict()


def test_bundled_corpus_expectation_agreement_is_high():
    """Each corpus record's expected verdict (preserved/recoverable/
    dropped) must agree with the harness's actual verdict ≥ 95% of
    the time — otherwise the corpus is mislabelled (or the harness
    regressed).
    """
    report = evaluate_replay_corpus(load_replay_corpus())
    assert report.expectation_agreement >= 0.95, report.to_dict(include_verdicts=True)


def test_evaluate_threshold_is_reflected_in_report():
    base = evaluate_replay_corpus(load_replay_corpus(), approx_threshold=0.3)
    strict = evaluate_replay_corpus(load_replay_corpus(), approx_threshold=0.99)
    base_total = sum(c.approx_recovered for c in base.classes)
    strict_total = sum(c.approx_recovered for c in strict.classes)
    assert strict_total < base_total, (strict_total, base_total)


# ---------------------------------------------------------------------------
# CLI surface
# ---------------------------------------------------------------------------


def _run_cli(*args: str) -> tuple[int, str, str]:
    proc = subprocess.run(
        [sys.executable, "-m", "flowwarden", *args],
        capture_output=True, text=True,
    )
    return proc.returncode, proc.stdout, proc.stderr


def test_cli_bench_llm_replay_emits_json_report():
    rc, out, err = _run_cli("bench-llm-replay")
    assert rc == 0, err
    payload = json.loads(out)
    assert payload["n"] >= 30
    classes = {c["model_class"]: c for c in payload["by_model_class"]}
    assert {"GPT-4-class", "Claude-3-class", "Llama-70B-class"} <= classes.keys()
    assert classes["GPT-4-class"]["preservation"] >= 0.85
    assert payload["expectation_agreement"] >= 0.95


def test_cli_bench_llm_replay_filter_and_verdicts(tmp_path: Path):
    out_file = tmp_path / "report.json"
    rc, out, err = _run_cli(
        "bench-llm-replay",
        "--model-class", "Claude-3-class",
        "--verdicts",
        "--write-results", str(out_file),
    )
    assert rc == 0, err
    payload = json.loads(out)
    assert payload["n"] == 10
    assert all(v["model_class"] == "Claude-3-class" for v in payload["verdicts"])
    written = json.loads(out_file.read_text())
    assert written == payload


def test_cli_bench_llm_replay_min_preservation_gate_passes():
    rc, _, err = _run_cli(
        "bench-llm-replay",
        "--model-class", "GPT-4-class",
        "--min-preservation", "0.85",
    )
    assert rc == 0, err


def test_cli_bench_llm_replay_min_preservation_gate_fails_when_too_strict():
    # Llama-70B preservation is documented as low (markers often
    # dropped); a 0.99 floor must trip the gate.
    rc, _, err = _run_cli(
        "bench-llm-replay",
        "--model-class", "Llama-70B-class",
        "--min-preservation", "0.99",
    )
    assert rc == 1, err


def test_cli_bench_llm_replay_total_recovery_gate_passes_for_llama():
    rc, _, err = _run_cli(
        "bench-llm-replay",
        "--model-class", "Llama-70B-class",
        "--min-total-recovery", "0.85",
    )
    assert rc == 0, err


def test_replay_exports_at_top_level():
    for name in [
        "LLMTrace",
        "TraceVerdict",
        "ReplayClassReport",
        "ReplayReport",
        "load_replay_corpus",
        "evaluate_replay_corpus",
        "DEFAULT_REPLAY_CORPUS",
    ]:
        assert hasattr(flowwarden, name), name
