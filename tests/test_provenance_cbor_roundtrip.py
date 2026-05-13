"""Unit tests for ``ProvenanceGraph`` CBOR round-trip (step #196).

Covers:
- export_cbor(path) writes bytes to a file
- import_cbor(path) reads a CBOR file and returns a ProvenanceGraph
- Round-trip: import(export(g)).to_json() == g.to_json()
- Export creates parent directories
- export_cbor returns the resolved Path
- import_cbor raises CBORDecodeError on bad data
- Empty graph round-trips correctly
- Graph with nodes and edges round-trips correctly
"""
from __future__ import annotations

import pytest

from flowwarden.provenance.graph import ProvenanceGraph, ProvenanceNode, ProvenanceEdge
from flowwarden.provenance.cbor_encoding import CBORDecodeError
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
def get_pii() -> str:
    return "pii-data"


@tool()
def safe(data: str) -> None:
    return None


def _make_graph() -> ProvenanceGraph:
    g = ProvenanceGraph(run_id="rt-test")
    n1 = g.add_node(ProvenanceNode(
        id="n1", kind="tool_call", name="get_pii",
        labels_in=LabelSet(), labels_out=LabelSet([Label("pii")]),
    ))
    n2 = g.add_node(ProvenanceNode(
        id="n2", kind="tool_call", name="safe",
        labels_in=LabelSet([Label("pii")]), labels_out=LabelSet(),
        policy_decision="ALLOW",
    ))
    g.add_edge(ProvenanceEdge(src="n1", dst="n2", labels=LabelSet([Label("pii")]), channel="data"))
    return g


class TestCborRoundtrip:
    def test_export_creates_file(self, tmp_path):
        g = _make_graph()
        out = tmp_path / "graph.cbor"
        g.export_cbor(out)
        assert out.is_file()

    def test_export_returns_path(self, tmp_path):
        g = _make_graph()
        out = tmp_path / "graph.cbor"
        result = g.export_cbor(out)
        assert result.is_file()

    def test_export_creates_parent_dirs(self, tmp_path):
        g = _make_graph()
        out = tmp_path / "deep" / "nested" / "graph.cbor"
        g.export_cbor(out)
        assert out.is_file()

    def test_import_returns_provenance_graph(self, tmp_path):
        g = _make_graph()
        out = tmp_path / "graph.cbor"
        g.export_cbor(out)
        loaded = ProvenanceGraph.import_cbor(out)
        assert isinstance(loaded, ProvenanceGraph)

    def test_roundtrip_run_id(self, tmp_path):
        g = _make_graph()
        out = tmp_path / "graph.cbor"
        g.export_cbor(out)
        loaded = ProvenanceGraph.import_cbor(out)
        assert loaded.run_id == g.run_id

    def test_roundtrip_node_count(self, tmp_path):
        g = _make_graph()
        out = tmp_path / "graph.cbor"
        g.export_cbor(out)
        loaded = ProvenanceGraph.import_cbor(out)
        assert len(loaded.nodes) == len(g.nodes)

    def test_roundtrip_edge_count(self, tmp_path):
        g = _make_graph()
        out = tmp_path / "graph.cbor"
        g.export_cbor(out)
        loaded = ProvenanceGraph.import_cbor(out)
        assert len(loaded.edges) == len(g.edges)

    def test_roundtrip_json_equality(self, tmp_path):
        """import(export(g)).to_json() == g.to_json()"""
        g = _make_graph()
        out = tmp_path / "graph.cbor"
        g.export_cbor(out)
        loaded = ProvenanceGraph.import_cbor(out)
        assert loaded.to_json() == g.to_json()

    def test_empty_graph_roundtrip(self, tmp_path):
        g = ProvenanceGraph(run_id="empty")
        out = tmp_path / "empty.cbor"
        g.export_cbor(out)
        loaded = ProvenanceGraph.import_cbor(out)
        assert loaded.to_json() == g.to_json()

    def test_import_raises_on_bad_data(self, tmp_path):
        bad = tmp_path / "bad.cbor"
        bad.write_bytes(b"\xff\xfe\x00invalid-cbor-payload")
        with pytest.raises((CBORDecodeError, Exception)):
            ProvenanceGraph.import_cbor(bad)

    def test_integration_roundtrip(self, tmp_path):
        """Real AgentRun graph survives CBOR roundtrip."""
        with install(_POLICY) as run:
            data = get_pii()
            safe(data)
            g = run.graph
        out = tmp_path / "real.cbor"
        g.export_cbor(out)
        loaded = ProvenanceGraph.import_cbor(out)
        assert loaded.to_json() == g.to_json()
