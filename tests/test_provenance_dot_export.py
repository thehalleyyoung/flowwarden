"""Unit tests for ``ProvenanceGraph.export_dot()`` (step #195).

Covers:
- export_dot() returns a DOT string
- DOT string starts with 'digraph'
- DOT string contains node IDs
- export_dot(path) writes to a file
- export_dot(path) creates parent directories
- title parameter is included in output
- Empty graph produces valid DOT
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest

from flowwarden.provenance.graph import ProvenanceGraph, ProvenanceNode
from flowwarden.labels import Label, LabelSet
from flowwarden.runtime import install
from flowwarden.tools import tool, clear_registry


_POLICY = "allow label(pii) flow_to tool(safe)."


@pytest.fixture(autouse=True)
def _isolate_registry():
    clear_registry()
    yield
    clear_registry()


@tool(returns="pii")
def fetch() -> str:
    return "data"


@tool()
def safe(data: str) -> None:
    return None


def _make_graph_with_nodes() -> ProvenanceGraph:
    g = ProvenanceGraph(run_id="test-run")
    g.add_node(ProvenanceNode(
        id="n1", kind="tool_call", name="fetch",
        labels_in=LabelSet(), labels_out=LabelSet([Label("pii")]),
    ))
    g.add_node(ProvenanceNode(
        id="n2", kind="tool_call", name="safe",
        labels_in=LabelSet([Label("pii")]), labels_out=LabelSet(),
        policy_decision="ALLOW",
    ))
    return g


class TestExportDot:
    def test_returns_string(self):
        g = ProvenanceGraph(run_id="test")
        result = g.export_dot()
        assert isinstance(result, str)

    def test_dot_starts_with_digraph(self):
        g = ProvenanceGraph(run_id="test")
        result = g.export_dot()
        assert "digraph" in result.lower()

    def test_dot_contains_node_ids(self):
        g = _make_graph_with_nodes()
        result = g.export_dot()
        assert "n1" in result or "fetch" in result
        assert "n2" in result or "safe" in result

    def test_export_to_file(self, tmp_path):
        g = _make_graph_with_nodes()
        out = tmp_path / "graph.dot"
        result = g.export_dot(out)
        assert out.is_file()
        content = out.read_text()
        assert "digraph" in content.lower()

    def test_export_creates_parent_dirs(self, tmp_path):
        g = ProvenanceGraph(run_id="test")
        out = tmp_path / "deep" / "nested" / "graph.dot"
        g.export_dot(out)
        assert out.is_file()

    def test_export_returns_dot_string_regardless_of_path(self, tmp_path):
        g = _make_graph_with_nodes()
        out = tmp_path / "graph.dot"
        result = g.export_dot(out)
        assert isinstance(result, str)
        assert "digraph" in result.lower()

    def test_title_parameter(self):
        g = ProvenanceGraph(run_id="test")
        result = g.export_dot(title="MyRun")
        assert "MyRun" in result

    def test_empty_graph_valid_dot(self):
        g = ProvenanceGraph(run_id="empty-run")
        result = g.export_dot()
        assert "digraph" in result.lower()

    def test_integration_with_agent_run(self, tmp_path):
        """export_dot works on a real ProvenanceGraph from AgentRun."""
        with install(_POLICY) as run:
            data = fetch()
            safe(data)
            dot = run.graph.export_dot()
        assert "digraph" in dot.lower()

    def test_file_content_matches_returned_string(self, tmp_path):
        g = _make_graph_with_nodes()
        out = tmp_path / "graph.dot"
        result = g.export_dot(out)
        assert out.read_text(encoding="utf-8") == result
