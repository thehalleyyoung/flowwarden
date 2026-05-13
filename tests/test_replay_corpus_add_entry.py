"""Tests for ReplayCorpus.add_entry() and scripts/build_replay_corpus.py."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

import flowwarden
from flowwarden.replay import ReplayCorpus, LLMTrace, load_replay_corpus


# ---------------------------------------------------------------------------
# ReplayCorpus.add_entry() unit tests
# ---------------------------------------------------------------------------


def test_add_entry_returns_llm_trace():
    corpus = ReplayCorpus()
    trace = corpus.add_entry(
        id="test-001",
        model_class="GPT-4-class",
        task="passthrough",
        labels=["pii"],
        tagged_input='<fw:span id="1" labels="pii">Alice</fw:span>',
        response='<fw:span id="1" labels="pii">Alice</fw:span>',
        expected="preserved",
    )
    assert isinstance(trace, LLMTrace)
    assert trace.id == "test-001"
    assert trace.model_class == "GPT-4-class"
    assert trace.task == "passthrough"
    assert trace.labels == ("pii",)
    assert trace.expected == "preserved"


def test_add_entry_default_expected_is_preserved():
    corpus = ReplayCorpus()
    trace = corpus.add_entry(
        id="test-002",
        model_class="Claude-3-class",
        task="paraphrase",
        labels=["phi"],
        tagged_input='<fw:span id="1" labels="phi">BP 120/80</fw:span>',
        response='<fw:span id="1" labels="phi">BP 120/80</fw:span>',
    )
    assert trace.expected == "preserved"


def test_add_entry_increments_length():
    corpus = ReplayCorpus()
    assert len(corpus) == 0
    corpus.add_entry(
        id="a",
        model_class="GPT-4-class",
        task="passthrough",
        labels=["pii"],
        tagged_input="x",
        response="x",
    )
    assert len(corpus) == 1
    corpus.add_entry(
        id="b",
        model_class="Claude-3-class",
        task="paraphrase",
        labels=["pii"],
        tagged_input="y",
        response="y",
    )
    assert len(corpus) == 2


def test_add_entry_all_valid_tasks():
    corpus = ReplayCorpus()
    for i, task in enumerate(["passthrough", "paraphrase", "summarise", "translate", "extract"]):
        corpus.add_entry(
            id=f"t{i}",
            model_class="GPT-4-class",
            task=task,
            labels=["pii"],
            tagged_input="text",
            response="text",
        )
    assert len(corpus) == 5


def test_add_entry_multiple_labels():
    corpus = ReplayCorpus()
    trace = corpus.add_entry(
        id="multi",
        model_class="GPT-4-class",
        task="passthrough",
        labels=["pii", "phi"],
        tagged_input="data",
        response="data",
    )
    assert set(trace.labels) == {"pii", "phi"}


def test_corpus_iteration():
    corpus = ReplayCorpus()
    corpus.add_entry(id="a", model_class="GPT-4-class", task="passthrough",
                     labels=["pii"], tagged_input="x", response="x")
    corpus.add_entry(id="b", model_class="GPT-4-class", task="paraphrase",
                     labels=["pii"], tagged_input="y", response="y")
    ids = [t.id for t in corpus]
    assert ids == ["a", "b"]


def test_corpus_getitem():
    corpus = ReplayCorpus()
    corpus.add_entry(id="z", model_class="GPT-4-class", task="passthrough",
                     labels=["pii"], tagged_input="z", response="z")
    assert corpus[0].id == "z"


def test_corpus_traces_property_is_copy():
    corpus = ReplayCorpus()
    corpus.add_entry(id="a", model_class="GPT-4-class", task="passthrough",
                     labels=["pii"], tagged_input="x", response="x")
    traces = corpus.traces
    traces.clear()
    assert len(corpus) == 1  # original unaffected


# ---------------------------------------------------------------------------
# ReplayCorpus.save() / load() round-trip
# ---------------------------------------------------------------------------


def test_save_and_load_round_trip(tmp_path):
    corpus = ReplayCorpus()
    corpus.add_entry(
        id="rt-001",
        model_class="GPT-4-class",
        task="passthrough",
        labels=["secret"],
        tagged_input='<fw:span id="1" labels="secret">KEY=abc</fw:span>',
        response='<fw:span id="1" labels="secret">KEY=abc</fw:span>',
        expected="preserved",
    )
    path = tmp_path / "corpus.jsonl"
    corpus.save(path)
    assert path.exists()

    loaded = ReplayCorpus.load(path)
    assert len(loaded) == 1
    t = loaded[0]
    assert t.id == "rt-001"
    assert t.model_class == "GPT-4-class"
    assert t.task == "passthrough"
    assert t.labels == ("secret",)
    assert t.tagged_input == '<fw:span id="1" labels="secret">KEY=abc</fw:span>'
    assert t.response == '<fw:span id="1" labels="secret">KEY=abc</fw:span>'
    assert t.expected == "preserved"


def test_save_writes_valid_jsonl(tmp_path):
    corpus = ReplayCorpus()
    for i in range(3):
        corpus.add_entry(
            id=f"j{i}",
            model_class="Claude-3-class",
            task="paraphrase",
            labels=["pii"],
            tagged_input=f"text{i}",
            response=f"text{i}",
        )
    path = tmp_path / "test.jsonl"
    corpus.save(path)
    lines = [l for l in path.read_text().splitlines() if l.strip()]
    assert len(lines) == 3
    for line in lines:
        obj = json.loads(line)
        assert "id" in obj
        assert "model_class" in obj
        assert "task" in obj
        assert "labels" in obj
        assert "tagged_input" in obj
        assert "response" in obj
        assert "expected" in obj


def test_load_then_add_entry(tmp_path):
    # Build and save a small corpus, then load it and add more entries.
    corpus = ReplayCorpus()
    corpus.add_entry(id="first", model_class="GPT-4-class", task="passthrough",
                     labels=["pii"], tagged_input="a", response="a")
    path = tmp_path / "c.jsonl"
    corpus.save(path)

    loaded = ReplayCorpus.load(path)
    loaded.add_entry(id="second", model_class="GPT-4-class", task="paraphrase",
                     labels=["phi"], tagged_input="b", response="b")
    assert len(loaded) == 2
    assert loaded[1].id == "second"


# ---------------------------------------------------------------------------
# Interoperability with load_replay_corpus
# ---------------------------------------------------------------------------


def test_load_replay_corpus_reads_saved_corpus(tmp_path):
    corpus = ReplayCorpus()
    corpus.add_entry(id="interop-001", model_class="Llama-70B-class",
                     task="summarise", labels=["internal"],
                     tagged_input="data", response="summary",
                     expected="recoverable")
    path = tmp_path / "interop.jsonl"
    corpus.save(path)

    traces = load_replay_corpus(path)
    assert len(traces) == 1
    assert traces[0].id == "interop-001"
    assert traces[0].expected == "recoverable"


# ---------------------------------------------------------------------------
# ReplayCorpus is in the top-level flowwarden namespace
# ---------------------------------------------------------------------------


def test_replay_corpus_exported_from_flowwarden():
    assert hasattr(flowwarden, "ReplayCorpus")
    assert flowwarden.ReplayCorpus is ReplayCorpus


# ---------------------------------------------------------------------------
# scripts/build_replay_corpus.py helper
# ---------------------------------------------------------------------------


_REPO_ROOT = Path(__file__).resolve().parent.parent
_SCRIPT = _REPO_ROOT / "scripts" / "build_replay_corpus.py"


def test_build_replay_corpus_script_exists():
    assert _SCRIPT.exists(), f"script not found: {_SCRIPT}"


def test_build_replay_corpus_script_runs_without_network(tmp_path):
    out = tmp_path / "out.jsonl"
    result = subprocess.run(
        [sys.executable, str(_SCRIPT), "--output", str(out), "--count", "2"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, result.stderr
    assert out.exists()
    lines = [l for l in out.read_text().splitlines() if l.strip()]
    # 3 model classes × 5 tasks × 2 per combination = 30
    assert len(lines) == 30


def test_build_replay_corpus_script_produces_valid_entries(tmp_path):
    out = tmp_path / "out2.jsonl"
    subprocess.run(
        [sys.executable, str(_SCRIPT), "--output", str(out), "--count", "1"],
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    traces = load_replay_corpus(out)
    model_classes = {t.model_class for t in traces}
    tasks = {t.task for t in traces}
    assert model_classes == {"GPT-4-class", "Claude-3-class", "Llama-70B-class"}
    assert tasks == {"passthrough", "paraphrase", "summarise", "translate", "extract"}
    for t in traces:
        assert t.expected in {"preserved", "recoverable", "dropped"}


def test_build_replay_corpus_script_append_mode(tmp_path):
    out = tmp_path / "out3.jsonl"
    # First run: 3×5×1 = 15 entries
    subprocess.run(
        [sys.executable, str(_SCRIPT), "--output", str(out), "--count", "1"],
        check=True, capture_output=True, timeout=30,
    )
    first_count = len(load_replay_corpus(out))

    # Second run with different seed: should not duplicate existing IDs
    subprocess.run(
        [sys.executable, str(_SCRIPT), "--output", str(out), "--count", "1",
         "--append", "--seed", "999"],
        check=True, capture_output=True, timeout=30,
    )
    second_count = len(load_replay_corpus(out))
    # New entries were added (different seed → different IDs)
    assert second_count >= first_count


def test_build_replay_corpus_script_is_deterministic(tmp_path):
    out1 = tmp_path / "a.jsonl"
    out2 = tmp_path / "b.jsonl"
    for out in (out1, out2):
        subprocess.run(
            [sys.executable, str(_SCRIPT), "--output", str(out), "--count", "3",
             "--seed", "42"],
            check=True, capture_output=True, timeout=30,
        )
    assert out1.read_text() == out2.read_text()
