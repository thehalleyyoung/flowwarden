"""Tests for `flowwarden graph --focus NODE_ID --hops N` — step 248."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from flowwarden.provenance.graph import ProvenanceGraph, ProvenanceNode, ProvenanceEdge
from flowwarden.visualize import slice_graph


def _make_graph() -> ProvenanceGraph:
    """Create a small 4-node linear chain: A → B → C → D"""
    nodes = [
        ProvenanceNode(id="A", kind="source", name="A"),
        ProvenanceNode(id="B", kind="tool_call", name="B"),
        ProvenanceNode(id="C", kind="tool_call", name="C"),
        ProvenanceNode(id="D", kind="sink", name="D"),
    ]
    edges = [
        ProvenanceEdge(src="A", dst="B", labels=[], channel="data"),
        ProvenanceEdge(src="B", dst="C", labels=[], channel="data"),
        ProvenanceEdge(src="C", dst="D", labels=[], channel="data"),
    ]
    return ProvenanceGraph(run_id="test-run", nodes=nodes, edges=edges)


def test_focus_single_node_hops_0():
    g = _make_graph()
    sub = slice_graph(g, node_ids=["B"], hops=0)
    ids = {n.id for n in sub.nodes}
    assert ids == {"B"}


def test_focus_single_node_hops_1():
    g = _make_graph()
    sub = slice_graph(g, node_ids=["B"], hops=1)
    ids = {n.id for n in sub.nodes}
    assert ids == {"A", "B", "C"}


def test_focus_single_node_hops_2():
    g = _make_graph()
    sub = slice_graph(g, node_ids=["B"], hops=2)
    ids = {n.id for n in sub.nodes}
    assert ids == {"A", "B", "C", "D"}


def test_focus_two_nodes_hops_1():
    g = _make_graph()
    sub = slice_graph(g, node_ids=["A", "D"], hops=1)
    ids = {n.id for n in sub.nodes}
    # A reaches B (1 hop), D reaches C (1 hop)
    assert "A" in ids and "D" in ids
    assert "B" in ids and "C" in ids


def test_focus_preserves_run_id():
    g = _make_graph()
    sub = slice_graph(g, node_ids=["B"], hops=1)
    assert sub.run_id == "test-run"


def test_focus_edges_stay_in_subgraph():
    g = _make_graph()
    sub = slice_graph(g, node_ids=["B"], hops=1)
    # All edges must connect nodes in the sub-graph
    ids = {n.id for n in sub.nodes}
    for e in sub.edges:
        assert e.src in ids and e.dst in ids


def test_focus_subgraph_subset_of_full():
    g = _make_graph()
    sub = slice_graph(g, node_ids=["C"], hops=1)
    full_ids = {n.id for n in g.nodes}
    sub_ids = {n.id for n in sub.nodes}
    assert sub_ids.issubset(full_ids)
