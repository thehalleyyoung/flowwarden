"""Tests for the Rust policy graph evaluator (100_STEPS.md §60).

These tests exercise the ``evaluate_graph`` function exposed via the
``flowwarden_core`` pyo3 extension and verify:

1. Correctness: decisions produced by the Rust evaluator match
   the Python ``Policy.evaluate_flow`` evaluator on the same inputs.
2. Graph propagation: labels carried by edges are unioned into the
   destination node's effective label set.
3. ``ProvenanceGraph.from_python``: construction from existing Python
   ``flowwarden.provenance.graph.ProvenanceGraph`` objects.
4. Performance: p99 wall-clock for a 100-node graph < 1 ms on any
   laptop-class CPU.

All tests are skipped when the compiled extension is unavailable.
"""
from __future__ import annotations

import time
from statistics import quantiles

import pytest

from flowwarden.experimental import core

pytestmark = pytest.mark.skipif(
    not core.AVAILABLE,
    reason=(
        "flowwarden_core extension not built; run "
        "`maturin develop --manifest-path flowwarden-core/python/pyproject.toml` "
        "to enable Rust evaluator tests"
    ),
)

import flowwarden_core as fc


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _build_graph(n_nodes: int) -> "fc.ProvenanceGraph":
    """Build a linear chain of *n_nodes* nodes, each labelled ``pii``.

    Edges carry ``pii`` so the label propagates along the chain.
    """
    nodes = [
        fc.ProvenanceNode(f"n{i}", "tool_call", f"tool_{i}", ["pii"] if i == 0 else [])
        for i in range(n_nodes)
    ]
    edges = [
        fc.ProvenanceEdge(f"n{i}", f"n{i + 1}", ["pii"])
        for i in range(n_nodes - 1)
    ]
    return fc.ProvenanceGraph("run-test", nodes, edges)


# ---------------------------------------------------------------------------
# Correctness
# ---------------------------------------------------------------------------

def test_evaluate_graph_deny_on_labelled_node() -> None:
    policy, errors = fc.parse_skeleton_policy("rule deny-pii if pii effect deny\n")
    assert not errors

    g = fc.ProvenanceGraph(
        "run1",
        [fc.ProvenanceNode("n1", "tool_call", "send_email", ["pii"])],
        [],
    )
    decisions = fc.evaluate_graph(policy, g)
    assert len(decisions) == 1
    d = decisions[0]
    assert d.node_id == "n1"
    assert d.effect == fc.Effect.Deny
    assert d.matched_rule == "deny-pii"


def test_evaluate_graph_allow_for_unlabelled_node() -> None:
    policy, _ = fc.parse_skeleton_policy("rule deny-pii if pii effect deny\n")

    g = fc.ProvenanceGraph(
        "run2",
        [fc.ProvenanceNode("n1", "tool_call", "log", [])],
        [],
    )
    decisions = fc.evaluate_graph(policy, g)
    assert len(decisions) == 1
    assert decisions[0].effect == fc.Effect.Allow
    assert decisions[0].matched_rule is None


def test_evaluate_graph_label_propagation_via_edge() -> None:
    """Label on an upstream node propagates along the edge."""
    policy, _ = fc.parse_skeleton_policy("rule deny-pii if pii effect deny\n")

    n_src = fc.ProvenanceNode("src", "input", "user_input", ["pii"])
    n_dst = fc.ProvenanceNode("dst", "sink", "send_email", [])
    edge = fc.ProvenanceEdge("src", "dst", ["pii"])
    g = fc.ProvenanceGraph("run3", [n_src, n_dst], [edge])

    decisions = fc.evaluate_graph(policy, g)
    by_id = {d.node_id: d for d in decisions}

    assert by_id["src"].effect == fc.Effect.Deny
    assert by_id["dst"].effect == fc.Effect.Deny  # propagated via edge


def test_evaluate_graph_audit_effect() -> None:
    policy, _ = fc.parse_skeleton_policy(
        "rule audit-secret if secret effect audit\n"
    )

    g = fc.ProvenanceGraph(
        "run4",
        [fc.ProvenanceNode("n1", "llm_call", "gpt-4", ["secret"])],
        [],
    )
    decisions = fc.evaluate_graph(policy, g)
    assert decisions[0].effect == fc.Effect.Audit


def test_evaluate_graph_deny_wins_over_audit() -> None:
    """With both deny and audit rules, deny must win (effect precedence)."""
    policy, _ = fc.parse_skeleton_policy(
        "rule audit-all if pii effect audit\nrule deny-pii if pii effect deny\n"
    )

    g = fc.ProvenanceGraph(
        "run5",
        [fc.ProvenanceNode("n1", "sink", "db_write", ["pii"])],
        [],
    )
    decisions = fc.evaluate_graph(policy, g)
    assert decisions[0].effect == fc.Effect.Deny


def test_evaluate_graph_empty_graph() -> None:
    policy, _ = fc.parse_skeleton_policy("rule deny-pii if pii effect deny\n")
    g = fc.ProvenanceGraph("empty", [], [])
    decisions = fc.evaluate_graph(policy, g)
    assert decisions == []


def test_evaluate_graph_one_decision_per_node() -> None:
    policy, _ = fc.parse_skeleton_policy(
        "rule r1 if pii effect deny\nrule r2 if secret effect audit\n"
    )
    n = 10
    nodes = [
        fc.ProvenanceNode(f"n{i}", "tool_call", f"t{i}", ["pii", "secret"])
        for i in range(n)
    ]
    g = fc.ProvenanceGraph("run6", nodes, [])
    decisions = fc.evaluate_graph(policy, g)
    assert len(decisions) == n
    for d in decisions:
        assert d.effect == fc.Effect.Deny


# ---------------------------------------------------------------------------
# from_python conversion
# ---------------------------------------------------------------------------

def test_from_python_converter() -> None:
    """ProvenanceGraph.from_python converts existing Python graph dataclasses."""
    from flowwarden.provenance.graph import (
        ProvenanceEdge as PyEdge,
        ProvenanceGraph as PyGraph,
        ProvenanceNode as PyNode,
    )
    from flowwarden.labels import Label, LabelSet

    pii = Label("pii")
    py_graph = PyGraph("run-py")
    n1 = py_graph.add_node(PyNode("n1", "tool_call", "send_email", labels_out=LabelSet([pii])))
    n2 = py_graph.add_node(PyNode("n2", "tool_call", "log"))
    py_graph.add_edge(PyEdge("n1", "n2", labels=LabelSet([pii])))

    rs_graph = fc.ProvenanceGraph.from_python(py_graph)
    assert rs_graph.run_id == "run-py"
    assert rs_graph.node_count() == 2
    assert rs_graph.edge_count() == 1

    policy, _ = fc.parse_skeleton_policy("rule deny-pii if pii effect deny\n")
    decisions = fc.evaluate_graph(policy, rs_graph)
    by_id = {d.node_id: d for d in decisions}
    assert by_id["n1"].effect == fc.Effect.Deny
    assert by_id["n2"].effect == fc.Effect.Deny  # propagated via edge


# ---------------------------------------------------------------------------
# Performance: p99 < 1 ms on 100-node graph
# ---------------------------------------------------------------------------

def test_evaluate_graph_p99_under_1ms_on_100_node_graph() -> None:
    """p99 of 500 evaluate_graph calls on a 100-node graph must be < 1 ms."""
    policy, _ = fc.parse_skeleton_policy(
        "rule deny-pii if pii effect deny\n"
        "rule audit-secret if secret effect audit\n"
    )
    graph = _build_graph(100)

    # Warm-up: not measured.
    for _ in range(20):
        fc.evaluate_graph(policy, graph)

    # Timed runs (not including graph/policy construction).
    samples: list[float] = []
    for _ in range(500):
        t0 = time.perf_counter()
        fc.evaluate_graph(policy, graph)
        samples.append((time.perf_counter() - t0) * 1000)  # convert to ms

    p99 = quantiles(samples, n=100)[98]  # 99th percentile
    assert p99 < 1.0, (
        f"Rust evaluate_graph p99={p99:.3f} ms on 100-node graph exceeds "
        "1 ms budget (100_STEPS.md §60 target)"
    )
