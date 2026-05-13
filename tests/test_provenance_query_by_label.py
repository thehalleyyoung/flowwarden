"""Tests for ProvenanceStore.query_by_label (100_STEPS §150)."""
from __future__ import annotations

import pytest

from flowwarden.labels import Label, LabelSet
from flowwarden.provenance import (
    ProvenanceEdge,
    ProvenanceGraph,
    ProvenanceNode,
    ProvenanceStore,
)


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _graph_pii_secret(run_id: str = "run-1") -> ProvenanceGraph:
    """Graph with nodes carrying 'pii' and 'secret' labels."""
    g = ProvenanceGraph(run_id=run_id)
    g.add_node(
        ProvenanceNode(
            id="n1",
            kind="input",
            name="crm_read",
            labels_out=LabelSet({Label("pii")}),
        )
    )
    # n0 is the source of secret labels for n2
    g.add_node(
        ProvenanceNode(
            id="n0",
            kind="input",
            name="vault_source",
            labels_out=LabelSet({Label("secret")}),
        )
    )
    g.add_node(
        ProvenanceNode(
            id="n2",
            kind="tool_call",
            name="vault_lookup",
            labels_in=LabelSet({Label("secret")}),
            labels_out=LabelSet({Label("secret")}),
        )
    )
    g.add_node(
        ProvenanceNode(
            id="n3",
            kind="sink",
            name="email_send",
            labels_in=LabelSet({Label("pii"), Label("secret")}),
        )
    )
    g.add_edge(ProvenanceEdge(src="n0", dst="n2", labels=LabelSet({Label("secret")})))
    g.add_edge(ProvenanceEdge(src="n1", dst="n3", labels=LabelSet({Label("pii")})))
    g.add_edge(ProvenanceEdge(src="n2", dst="n3", labels=LabelSet({Label("secret")})))
    return g


def _graph_external(run_id: str = "run-2") -> ProvenanceGraph:
    """Graph whose only label is 'external'."""
    g = ProvenanceGraph(run_id=run_id)
    g.add_node(
        ProvenanceNode(
            id="e1",
            kind="input",
            name="web_fetch",
            labels_out=LabelSet({Label("external")}),
        )
    )
    g.add_node(
        ProvenanceNode(
            id="e2",
            kind="sink",
            name="display",
            labels_in=LabelSet({Label("external")}),
        )
    )
    g.add_edge(ProvenanceEdge(src="e1", dst="e2", labels=LabelSet({Label("external")})))
    return g


# ---------------------------------------------------------------------------
# basic correctness
# ---------------------------------------------------------------------------

def test_query_by_label_string_name() -> None:
    store = ProvenanceStore.in_memory()
    cid1 = store.put(_graph_pii_secret())
    results = store.query_by_label("pii")
    node_ids = {node.id for _, node in results}
    assert "n1" in node_ids   # labels_out contains pii
    assert "n3" in node_ids   # labels_in contains pii
    assert "n2" not in node_ids  # only carries secret


def test_query_by_label_label_instance() -> None:
    store = ProvenanceStore.in_memory()
    cid1 = store.put(_graph_pii_secret())
    results = store.query_by_label(Label("secret"))
    node_ids = {node.id for _, node in results}
    assert "n2" in node_ids   # labels_in and labels_out contain secret
    assert "n3" in node_ids   # labels_in contains secret
    assert "n1" not in node_ids


def test_query_returns_cid_with_node() -> None:
    store = ProvenanceStore.in_memory()
    cid1 = store.put(_graph_pii_secret())
    results = store.query_by_label("pii")
    for cid, node in results:
        assert cid == cid1
        assert isinstance(node, ProvenanceNode)


def test_query_no_match_returns_empty() -> None:
    store = ProvenanceStore.in_memory()
    store.put(_graph_pii_secret())
    results = store.query_by_label("nonexistent_label")
    assert results == []


def test_query_empty_store_returns_empty() -> None:
    store = ProvenanceStore.in_memory()
    results = store.query_by_label("pii")
    assert results == []


# ---------------------------------------------------------------------------
# multi-graph store
# ---------------------------------------------------------------------------

def test_query_across_multiple_graphs() -> None:
    store = ProvenanceStore.in_memory()
    cid1 = store.put(_graph_pii_secret("run-1"))
    cid2 = store.put(_graph_external("run-2"))

    pii_results = store.query_by_label("pii")
    cids_with_pii = {cid for cid, _ in pii_results}
    assert cid1 in cids_with_pii
    assert cid2 not in cids_with_pii

    external_results = store.query_by_label("external")
    cids_with_ext = {cid for cid, _ in external_results}
    assert cid2 in cids_with_ext
    assert cid1 not in cids_with_ext


def test_query_node_appears_once_per_matching_label_membership() -> None:
    """n3 carries pii in labels_in only; it should appear exactly once."""
    store = ProvenanceStore.in_memory()
    store.put(_graph_pii_secret())
    results = store.query_by_label("pii")
    n3_hits = [(cid, n) for cid, n in results if n.id == "n3"]
    assert len(n3_hits) == 1


# ---------------------------------------------------------------------------
# labels_in vs labels_out coverage
# ---------------------------------------------------------------------------

def test_query_matches_labels_in() -> None:
    """A node with the label only in labels_in must be returned."""
    g = ProvenanceGraph(run_id="run-in")
    g.add_node(
        ProvenanceNode(
            id="src",
            kind="input",
            name="source",
            labels_out=LabelSet({Label("phi")}),
        )
    )
    g.add_node(
        ProvenanceNode(
            id="only_in",
            kind="sink",
            name="sink",
            labels_in=LabelSet({Label("phi")}),
        )
    )
    g.add_edge(ProvenanceEdge(src="src", dst="only_in", labels=LabelSet({Label("phi")})))
    store = ProvenanceStore.in_memory()
    store.put(g)
    results = store.query_by_label("phi")
    assert any(n.id == "only_in" for _, n in results)


def test_query_matches_labels_out() -> None:
    """A node with the label only in labels_out must be returned."""
    g = ProvenanceGraph(run_id="run-out")
    g.add_node(
        ProvenanceNode(
            id="only_out",
            kind="input",
            name="source",
            labels_out=LabelSet({Label("confidential")}),
        )
    )
    store = ProvenanceStore.in_memory()
    store.put(g)
    results = store.query_by_label("confidential")
    assert any(n.id == "only_out" for _, n in results)


def test_query_node_with_no_labels_not_returned() -> None:
    g = ProvenanceGraph(run_id="run-empty")
    g.add_node(ProvenanceNode(id="bare", kind="tool_call", name="noop"))
    store = ProvenanceStore.in_memory()
    store.put(g)
    assert store.query_by_label("anything") == []
