"""Tests for replay determinism (step §86 of 100_STEPS.md).

Verifies: same trace + same policy + same sidechannel calibration
→ byte-identical attestation.
"""
from __future__ import annotations

import json
import copy
from pathlib import Path

import pytest

from flowwarden.provenance.graph import ProvenanceGraph, ProvenanceNode, ProvenanceEdge
from flowwarden.labels import Label, LabelSet
from flowwarden.provenance.attestation import (
    ProvenanceAttestation,
    attestation_from_json,
    sign_attestation,
)
from flowwarden.provenance.replay_det import (
    ReplayTrace,
    replay_attestation,
    canonical_attestation_bytes,
    save_replay_corpus,
    load_replay_corpus_file,
)


FIXTURE_DIR = Path(__file__).parent / "fixtures" / "replay_corpus"
CORPUS_PATH = FIXTURE_DIR / "corpus.jsonl"
GOLDEN_PATH = FIXTURE_DIR / "golden_attestations.json"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _simple_trace(run_id: str = "run-test") -> ReplayTrace:
    """Build a minimal, reproducible replay trace."""
    g = ProvenanceGraph(run_id=run_id)
    g.add_node(ProvenanceNode(
        id="n0", kind="input", name="q",
        labels_out=LabelSet([Label("public")]),
    ))
    g.add_node(ProvenanceNode(
        id="n1", kind="tool_call", name="lookup",
        labels_in=LabelSet([Label("public")]),
        labels_out=LabelSet([Label("pii")]),
        byte_range=(0, 50),
    ))
    g.add_edge(ProvenanceEdge(src="n0", dst="n1", labels=LabelSet([Label("public")])))
    g.label_inheritance.append({
        "node": "n1", "output_bytes": [0, 50], "labels": ["pii"], "from": ["n0"],
    })
    return ReplayTrace(
        run_id=run_id,
        graph=g,
        response_text="John Doe account: 4111-1111",
        policy_version="sha256:" + "f" * 64,
        policy_decisions=[{"rule": "forbid-pii", "node": "n1", "outcome": "forbid"}],
        sidechannel_calibration={"backend": "deterministic-hash", "theta": 0.78},
        signer="did:key:flowwarden-test",
        signer_secret_hex="deadbeef" * 8,
    )


# ---------------------------------------------------------------------------
# Core determinism
# ---------------------------------------------------------------------------


def test_replay_same_inputs_byte_identical():
    """Calling replay_attestation twice on the same trace → identical bytes."""
    t = _simple_trace()
    b1 = replay_attestation(t)
    b2 = replay_attestation(t)
    assert b1 == b2, "replay_attestation is not deterministic"


def test_replay_independent_copies_byte_identical():
    """Two independently-constructed equal traces → identical bytes."""
    t1 = _simple_trace("run-x")
    t2 = _simple_trace("run-x")
    assert replay_attestation(t1) == replay_attestation(t2)


def test_replay_is_valid_json():
    b = replay_attestation(_simple_trace())
    doc = json.loads(b)
    assert doc["schema"] == "cyclonedx-ai/1.0-flowwarden"
    assert doc["run_id"] == "run-test"
    assert doc["sig"].startswith("hmac-sha256:")


def test_replay_includes_sidechannel_calibration_in_signed_body():
    t = _simple_trace()
    b = replay_attestation(t)
    doc = json.loads(b)
    assert doc["sidechannel_calibration"]["backend"] == "deterministic-hash"
    assert doc["sidechannel_calibration"]["theta"] == 0.78


# ---------------------------------------------------------------------------
# Graph order independence
# ---------------------------------------------------------------------------


def test_replay_graph_node_insertion_order_independent():
    """Same semantic graph with different node insertion order → same bytes."""
    def _build(swap: bool) -> ReplayTrace:
        g = ProvenanceGraph(run_id="run-order")
        n0 = ProvenanceNode(id="n0", kind="input", name="q",
                            labels_out=LabelSet([Label("public")]))
        n1 = ProvenanceNode(id="n1", kind="tool_call", name="lookup",
                            labels_in=LabelSet([Label("public")]),
                            labels_out=LabelSet([Label("pii")]))
        if swap:
            g.nodes.append(n1)
            g.nodes.append(n0)
        else:
            g.nodes.append(n0)
            g.nodes.append(n1)
        g.add_edge(ProvenanceEdge(src="n0", dst="n1", labels=LabelSet([Label("public")])))
        return ReplayTrace(
            run_id="run-order", graph=g,
            response_text="data",
            policy_version="v1",
            policy_decisions=[],
            sidechannel_calibration={"backend": "test"},
            signer="did:key:flowwarden-test",
            signer_secret_hex="ab" * 32,
        )

    b_normal = replay_attestation(_build(swap=False))
    b_swapped = replay_attestation(_build(swap=True))
    assert b_normal == b_swapped, "insertion order changed the attestation"


def test_replay_graph_edge_insertion_order_independent():
    """Same edges in different order → same attestation bytes."""
    def _build(reversed_edges: bool) -> ReplayTrace:
        g = ProvenanceGraph(run_id="run-edges")
        g.add_node(ProvenanceNode(id="n0", kind="input", name="in",
                                  labels_out=LabelSet([Label("public")])))
        g.add_node(ProvenanceNode(id="n1", kind="tool_call", name="t1",
                                  labels_out=LabelSet([Label("pii")])))
        g.add_node(ProvenanceNode(id="n2", kind="tool_call", name="t2",
                                  labels_out=LabelSet([Label("internal")])))
        edges = [
            ProvenanceEdge(src="n0", dst="n1", channel="a"),
            ProvenanceEdge(src="n0", dst="n2", channel="b"),
        ]
        if reversed_edges:
            edges = list(reversed(edges))
        for e in edges:
            g.edges.append(e)
        return ReplayTrace(
            run_id="run-edges", graph=g,
            response_text="x",
            policy_version="v1",
            policy_decisions=[],
            sidechannel_calibration={},
            signer="did:key:flowwarden-test",
            signer_secret_hex="cc" * 32,
        )

    assert replay_attestation(_build(False)) == replay_attestation(_build(True))


# ---------------------------------------------------------------------------
# Input sensitivity
# ---------------------------------------------------------------------------


def test_different_response_text_different_attestation():
    t1 = _simple_trace()
    t2 = copy.copy(t1)
    t2 = ReplayTrace(
        run_id=t1.run_id, graph=t1.graph,
        response_text="DIFFERENT RESPONSE",
        policy_version=t1.policy_version,
        policy_decisions=t1.policy_decisions,
        sidechannel_calibration=t1.sidechannel_calibration,
        signer=t1.signer,
        signer_secret_hex=t1.signer_secret_hex,
    )
    assert replay_attestation(t1) != replay_attestation(t2)


def test_different_policy_version_different_attestation():
    t1 = _simple_trace()
    t2 = ReplayTrace(
        run_id=t1.run_id, graph=t1.graph,
        response_text=t1.response_text,
        policy_version="sha256:" + "0" * 64,
        policy_decisions=t1.policy_decisions,
        sidechannel_calibration=t1.sidechannel_calibration,
        signer=t1.signer,
        signer_secret_hex=t1.signer_secret_hex,
    )
    assert replay_attestation(t1) != replay_attestation(t2)


def test_different_calibration_different_attestation():
    t1 = _simple_trace()
    t2 = ReplayTrace(
        run_id=t1.run_id, graph=t1.graph,
        response_text=t1.response_text,
        policy_version=t1.policy_version,
        policy_decisions=t1.policy_decisions,
        sidechannel_calibration={"backend": "sentence-transformers", "theta": 0.90},
        signer=t1.signer,
        signer_secret_hex=t1.signer_secret_hex,
    )
    assert replay_attestation(t1) != replay_attestation(t2)


def test_different_signer_secret_different_attestation():
    t1 = _simple_trace()
    t2 = ReplayTrace(
        run_id=t1.run_id, graph=t1.graph,
        response_text=t1.response_text,
        policy_version=t1.policy_version,
        policy_decisions=t1.policy_decisions,
        sidechannel_calibration=t1.sidechannel_calibration,
        signer=t1.signer,
        signer_secret_hex="ff" * 32,
    )
    assert replay_attestation(t1) != replay_attestation(t2)


def test_policy_decision_order_normalised():
    """Policy decisions in different order → same attestation bytes."""
    g = ProvenanceGraph(run_id="run-dec")
    g.add_node(ProvenanceNode(id="n0", kind="input", name="q",
                              labels_out=LabelSet()))

    decisions_a = [
        {"rule": "allow-internal", "node": "n0", "outcome": "allow"},
        {"rule": "forbid-pii", "node": "n0", "outcome": "forbid"},
    ]
    decisions_b = list(reversed(decisions_a))

    def _make(decisions):
        return ReplayTrace(
            run_id="run-dec", graph=g,
            response_text="x",
            policy_version="v1",
            policy_decisions=decisions,
            sidechannel_calibration={},
            signer="did:key:flowwarden-test",
            signer_secret_hex="00" * 32,
        )

    assert replay_attestation(_make(decisions_a)) == replay_attestation(_make(decisions_b))


# ---------------------------------------------------------------------------
# Round-trip serialisation
# ---------------------------------------------------------------------------


def test_replay_trace_round_trips_through_dict():
    t = _simple_trace()
    t2 = ReplayTrace.from_dict(t.to_dict())
    assert replay_attestation(t) == replay_attestation(t2)


def test_replay_corpus_round_trips_through_jsonl(tmp_path):
    traces = [_simple_trace(f"run-{i}") for i in range(3)]
    corpus_path = tmp_path / "corpus.jsonl"
    save_replay_corpus(traces, corpus_path)
    loaded = load_replay_corpus_file(corpus_path)
    assert len(loaded) == 3
    for orig, loaded_t in zip(traces, loaded):
        assert replay_attestation(orig) == replay_attestation(loaded_t)


# ---------------------------------------------------------------------------
# Attestation from_run wires calibration
# ---------------------------------------------------------------------------


def test_attestation_from_run_includes_calibration():
    g = ProvenanceGraph(run_id="r")
    g.add_node(ProvenanceNode(id="n0", kind="input", name="q", labels_out=LabelSet()))
    calibration = {"backend": "hashed-ngram", "theta": 0.5}
    att = ProvenanceAttestation.from_run(
        graph=g,
        response_text="hi",
        policy_version="v1",
        policy_decisions=[],
        sidechannel_calibration=calibration,
    )
    assert att.sidechannel_calibration == calibration
    # calibration must be in the signed body
    body = att.body()
    assert body["sidechannel_calibration"]["backend"] == "hashed-ngram"


def test_attestation_round_trips_calibration_through_json():
    g = ProvenanceGraph(run_id="r")
    g.add_node(ProvenanceNode(id="n0", kind="input", name="q", labels_out=LabelSet()))
    att = ProvenanceAttestation.from_run(
        graph=g, response_text="hi", policy_version="v1", policy_decisions=[],
        sidechannel_calibration={"backend": "test", "theta": 0.78},
    )
    sign_attestation(att, b"\x00" * 32)
    att2 = attestation_from_json(att.to_json())
    assert att2.sidechannel_calibration == att.sidechannel_calibration


# ---------------------------------------------------------------------------
# Golden fixture regression tests
# ---------------------------------------------------------------------------


@pytest.mark.skipif(
    not CORPUS_PATH.exists(), reason="replay corpus fixture not generated"
)
def test_replay_corpus_golden_fixture_exists():
    assert CORPUS_PATH.exists()
    assert GOLDEN_PATH.exists()


@pytest.mark.skipif(
    not CORPUS_PATH.exists(), reason="replay corpus fixture not generated"
)
def test_replay_corpus_golden_attestations_match():
    """Replaying the fixture corpus must produce byte-identical attestations
    as the committed golden attestations."""
    traces = load_replay_corpus_file(CORPUS_PATH)
    golden = json.loads(GOLDEN_PATH.read_text(encoding="utf-8"))

    assert len(traces) >= 4, "Expected ≥4 traces in fixture corpus"

    for trace in traces:
        expected = golden.get(trace.run_id)
        assert expected is not None, f"No golden entry for {trace.run_id}"
        actual = replay_attestation(trace).decode("utf-8")
        assert actual == expected, (
            f"Replay attestation for {trace.run_id} differs from golden.\n"
            f"  expected sig: {json.loads(expected).get('sig', '')[:40]}\n"
            f"  actual sig:   {json.loads(actual).get('sig', '')[:40]}"
        )


@pytest.mark.skipif(
    not CORPUS_PATH.exists(), reason="replay corpus fixture not generated"
)
def test_replay_corpus_each_trace_deterministic():
    """Every fixture trace produces identical bytes when replayed twice."""
    for trace in load_replay_corpus_file(CORPUS_PATH):
        b1 = replay_attestation(trace)
        b2 = replay_attestation(trace)
        assert b1 == b2, f"Trace {trace.run_id} is not deterministic"


@pytest.mark.skipif(
    not CORPUS_PATH.exists(), reason="replay corpus fixture not generated"
)
def test_replay_corpus_covers_all_run_ids():
    """Golden file has one entry per corpus trace (no missing entries)."""
    traces = load_replay_corpus_file(CORPUS_PATH)
    golden = json.loads(GOLDEN_PATH.read_text(encoding="utf-8"))
    corpus_ids = {t.run_id for t in traces}
    golden_ids = set(golden.keys())
    assert corpus_ids == golden_ids, (
        f"Corpus / golden mismatch.\n"
        f"  in corpus only: {corpus_ids - golden_ids}\n"
        f"  in golden only: {golden_ids - corpus_ids}"
    )
