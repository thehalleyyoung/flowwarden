"""DAG invariants enforced at write time (100_STEPS §82).

These tests pin the contract of
:func:`flowwarden.provenance.store.validate_invariants` and the
write-time hook in :meth:`ProvenanceStore.put`, including:

* Acyclicity
* labels_in must reference an upstream labels_out
* byte_range must be well-formed and in-bounds for its destination node
* Hypothesis property tests for the above invariants
"""
from __future__ import annotations

import pytest
from hypothesis import given, settings, assume
from hypothesis import strategies as st

from flowwarden.labels import Label, LabelSet
from flowwarden.provenance import (
    DAGInvariantError,
    ProvenanceEdge,
    ProvenanceGraph,
    ProvenanceNode,
    ProvenanceStore,
    validate_invariants,
)


def _well_formed() -> ProvenanceGraph:
    g = ProvenanceGraph(run_id="r")
    g.add_node(
        ProvenanceNode(
            id="src",
            kind="input",
            name="user",
            labels_out=LabelSet({Label("external")}),
        )
    )
    g.add_node(
        ProvenanceNode(
            id="mid",
            kind="tool_call",
            name="search",
            labels_in=LabelSet({Label("external")}),
            labels_out=LabelSet({Label("pii")}),
        )
    )
    g.add_node(
        ProvenanceNode(
            id="snk",
            kind="sink",
            name="email",
            labels_in=LabelSet({Label("pii")}),
        )
    )
    g.add_edge(ProvenanceEdge(src="src", dst="mid"))
    g.add_edge(ProvenanceEdge(src="mid", dst="snk"))
    return g


def test_well_formed_graph_passes() -> None:
    validate_invariants(_well_formed())


def test_unknown_edge_endpoint_raises() -> None:
    g = _well_formed()
    g.add_edge(ProvenanceEdge(src="mid", dst="ghost"))
    with pytest.raises(DAGInvariantError, match="unknown destination"):
        validate_invariants(g)


def test_unknown_edge_source_raises() -> None:
    g = _well_formed()
    g.add_edge(ProvenanceEdge(src="ghost", dst="snk"))
    with pytest.raises(DAGInvariantError, match="unknown source"):
        validate_invariants(g)


def test_cycle_is_rejected() -> None:
    g = ProvenanceGraph(run_id="r")
    g.add_node(ProvenanceNode(id="a", kind="tool_call", name="a"))
    g.add_node(ProvenanceNode(id="b", kind="tool_call", name="b"))
    g.add_edge(ProvenanceEdge(src="a", dst="b"))
    g.add_edge(ProvenanceEdge(src="b", dst="a"))
    with pytest.raises(DAGInvariantError, match="cycle"):
        validate_invariants(g)


def test_self_loop_is_rejected() -> None:
    g = ProvenanceGraph(run_id="r")
    g.add_node(ProvenanceNode(id="a", kind="tool_call", name="a"))
    g.add_edge(ProvenanceEdge(src="a", dst="a"))
    with pytest.raises(DAGInvariantError, match="cycle"):
        validate_invariants(g)


def test_labels_in_must_come_from_predecessor() -> None:
    g = ProvenanceGraph(run_id="r")
    g.add_node(
        ProvenanceNode(
            id="src",
            kind="input",
            name="user",
            labels_out=LabelSet({Label("external")}),
        )
    )
    g.add_node(
        ProvenanceNode(
            id="mid",
            kind="tool_call",
            name="t",
            # ``pii`` is not produced by ``src``.
            labels_in=LabelSet({Label("pii")}),
        )
    )
    g.add_edge(ProvenanceEdge(src="src", dst="mid"))
    with pytest.raises(DAGInvariantError, match="not produced by any direct predecessor"):
        validate_invariants(g)


def test_labels_in_without_predecessor_is_rejected_for_non_input() -> None:
    g = ProvenanceGraph(run_id="r")
    g.add_node(
        ProvenanceNode(
            id="orphan",
            kind="tool_call",
            name="t",
            labels_in=LabelSet({Label("pii")}),
        )
    )
    with pytest.raises(DAGInvariantError, match="no incoming edges"):
        validate_invariants(g)


def test_input_node_with_labels_in_is_allowed() -> None:
    """An ``input``-kind node may declare labels_in (they describe the
    upstream environment), even with no predecessor."""
    g = ProvenanceGraph(run_id="r")
    g.add_node(
        ProvenanceNode(
            id="src",
            kind="input",
            name="user",
            labels_in=LabelSet({Label("external")}),
            labels_out=LabelSet({Label("external")}),
        )
    )
    validate_invariants(g)


def test_store_put_enforces_invariants() -> None:
    store = ProvenanceStore.in_memory()
    bad = ProvenanceGraph(run_id="r")
    bad.add_node(ProvenanceNode(id="a", kind="tool_call", name="a"))
    bad.add_node(ProvenanceNode(id="b", kind="tool_call", name="b"))
    bad.add_edge(ProvenanceEdge(src="a", dst="b"))
    bad.add_edge(ProvenanceEdge(src="b", dst="a"))
    with pytest.raises(DAGInvariantError):
        store.put(bad)
    assert len(store) == 0


def test_multiple_predecessors_union_of_labels_out() -> None:
    """A node may consume labels produced by *any* of its predecessors."""
    g = ProvenanceGraph(run_id="r")
    g.add_node(
        ProvenanceNode(
            id="p1",
            kind="input",
            name="p1",
            labels_out=LabelSet({Label("a")}),
        )
    )
    g.add_node(
        ProvenanceNode(
            id="p2",
            kind="input",
            name="p2",
            labels_out=LabelSet({Label("b")}),
        )
    )
    g.add_node(
        ProvenanceNode(
            id="m",
            kind="tool_call",
            name="m",
            labels_in=LabelSet({Label("a"), Label("b")}),
        )
    )
    g.add_edge(ProvenanceEdge(src="p1", dst="m"))
    g.add_edge(ProvenanceEdge(src="p2", dst="m"))
    validate_invariants(g)


def test_duplicate_node_id_rejected_at_validate_time() -> None:
    """``ProvenanceGraph.add_node`` already rejects duplicates, but
    ``validate_invariants`` must also tolerate hand-built node lists
    that bypass the constructor (e.g. deserialised ones)."""
    g = ProvenanceGraph(run_id="r")
    g.nodes.append(ProvenanceNode(id="a", kind="tool_call", name="a"))
    g.nodes.append(ProvenanceNode(id="a", kind="tool_call", name="a2"))
    with pytest.raises(DAGInvariantError, match="duplicate node id"):
        validate_invariants(g)


# ---------------------------------------------------------------------------
# byte_range invariant unit tests (step §82)
# ---------------------------------------------------------------------------


def test_node_negative_lo_rejected() -> None:
    g = ProvenanceGraph(run_id="r")
    g.add_node(ProvenanceNode(id="a", kind="tool_call", name="a", byte_range=(-1, 10)))
    with pytest.raises(DAGInvariantError, match="negative lo"):
        validate_invariants(g)


def test_node_inverted_range_rejected() -> None:
    g = ProvenanceGraph(run_id="r")
    g.add_node(ProvenanceNode(id="a", kind="tool_call", name="a", byte_range=(10, 5)))
    with pytest.raises(DAGInvariantError, match="hi=5 < lo=10"):
        validate_invariants(g)


def test_node_zero_length_range_allowed() -> None:
    """A zero-length range (lo == hi) is technically empty but not malformed."""
    g = ProvenanceGraph(run_id="r")
    g.add_node(ProvenanceNode(id="a", kind="tool_call", name="a", byte_range=(5, 5)))
    validate_invariants(g)  # should not raise


def test_edge_negative_lo_rejected() -> None:
    g = ProvenanceGraph(run_id="r")
    g.add_node(ProvenanceNode(id="src", kind="input", name="src"))
    g.add_node(ProvenanceNode(id="dst", kind="tool_call", name="dst"))
    g.add_edge(ProvenanceEdge(src="src", dst="dst", byte_range=(-1, 10)))
    with pytest.raises(DAGInvariantError, match="negative lo"):
        validate_invariants(g)


def test_edge_inverted_range_rejected() -> None:
    g = ProvenanceGraph(run_id="r")
    g.add_node(ProvenanceNode(id="src", kind="input", name="src"))
    g.add_node(ProvenanceNode(id="dst", kind="tool_call", name="dst"))
    g.add_edge(ProvenanceEdge(src="src", dst="dst", byte_range=(10, 5)))
    with pytest.raises(DAGInvariantError, match="hi=5 < lo=10"):
        validate_invariants(g)


def test_edge_range_within_node_range_allowed() -> None:
    """An edge byte_range that falls within its destination node's range is fine."""
    g = ProvenanceGraph(run_id="r")
    g.add_node(ProvenanceNode(id="src", kind="input", name="src"))
    g.add_node(ProvenanceNode(id="dst", kind="tool_call", name="dst", byte_range=(0, 100)))
    g.add_edge(ProvenanceEdge(src="src", dst="dst", byte_range=(10, 50)))
    validate_invariants(g)


def test_edge_range_out_of_bounds_rejected() -> None:
    """An edge byte_range outside its destination node's range is rejected."""
    g = ProvenanceGraph(run_id="r")
    g.add_node(ProvenanceNode(id="src", kind="input", name="src"))
    g.add_node(ProvenanceNode(id="dst", kind="tool_call", name="dst", byte_range=(0, 50)))
    g.add_edge(ProvenanceEdge(src="src", dst="dst", byte_range=(40, 80)))
    with pytest.raises(DAGInvariantError, match="out of bounds"):
        validate_invariants(g)


def test_edge_range_without_node_range_allowed() -> None:
    """If destination node has no byte_range, any edge byte_range is fine."""
    g = ProvenanceGraph(run_id="r")
    g.add_node(ProvenanceNode(id="src", kind="input", name="src"))
    g.add_node(ProvenanceNode(id="dst", kind="tool_call", name="dst"))
    g.add_edge(ProvenanceEdge(src="src", dst="dst", byte_range=(0, 999)))
    validate_invariants(g)


# ---------------------------------------------------------------------------
# Hypothesis property tests (step §82)
# ---------------------------------------------------------------------------

_KINDS = st.sampled_from(["input", "tool_call", "llm_call", "sink"])
_LABEL_NAMES = st.sampled_from(["pii", "external", "secret", "internal", "public"])


def _make_chain_graph(n_mid: int, label: str = "pii") -> ProvenanceGraph:
    """Build a valid linear chain: src -> mid_0 -> ... -> mid_{n-1} -> snk."""
    g = ProvenanceGraph(run_id="chain")
    g.add_node(
        ProvenanceNode(
            id="src",
            kind="input",
            name="src",
            labels_out=LabelSet({Label(label)}),
        )
    )
    prev = "src"
    for i in range(n_mid):
        nid = f"mid{i}"
        g.add_node(
            ProvenanceNode(
                id=nid,
                kind="tool_call",
                name=nid,
                labels_in=LabelSet({Label(label)}),
                labels_out=LabelSet({Label(label)}),
            )
        )
        g.add_edge(ProvenanceEdge(src=prev, dst=nid))
        prev = nid
    g.add_node(
        ProvenanceNode(
            id="snk",
            kind="sink",
            name="snk",
            labels_in=LabelSet({Label(label)}),
        )
    )
    g.add_edge(ProvenanceEdge(src=prev, dst="snk"))
    return g


@given(n_mid=st.integers(min_value=0, max_value=8))
@settings(max_examples=30)
def test_property_linear_chain_always_valid(n_mid: int) -> None:
    """Any linear chain of well-formed nodes passes validate_invariants."""
    validate_invariants(_make_chain_graph(n_mid))


@given(
    lo=st.integers(min_value=0, max_value=1000),
    size=st.integers(min_value=0, max_value=500),
)
@settings(max_examples=30)
def test_property_well_formed_node_byte_range_passes(lo: int, size: int) -> None:
    """A node with byte_range (lo, lo+size) always passes validation."""
    hi = lo + size
    g = ProvenanceGraph(run_id="r")
    g.add_node(ProvenanceNode(id="a", kind="input", name="a", byte_range=(lo, hi)))
    validate_invariants(g)


@given(
    node_lo=st.integers(min_value=0, max_value=500),
    node_size=st.integers(min_value=1, max_value=500),
    offset=st.integers(min_value=0, max_value=499),
    edge_size=st.integers(min_value=0, max_value=500),
)
@settings(max_examples=40)
def test_property_edge_in_bounds_always_passes(
    node_lo: int, node_size: int, offset: int, edge_size: int
) -> None:
    """An edge whose range lies within its dest node's range always passes."""
    node_hi = node_lo + node_size
    # Place the edge within [node_lo, node_hi].
    elo = node_lo + (offset % node_size)
    ehi = min(elo + edge_size, node_hi)
    g = ProvenanceGraph(run_id="r")
    g.add_node(ProvenanceNode(id="src", kind="input", name="src"))
    g.add_node(
        ProvenanceNode(
            id="dst", kind="tool_call", name="dst", byte_range=(node_lo, node_hi)
        )
    )
    g.add_edge(ProvenanceEdge(src="src", dst="dst", byte_range=(elo, ehi)))
    validate_invariants(g)


@given(
    node_lo=st.integers(min_value=0, max_value=500),
    node_size=st.integers(min_value=1, max_value=500),
)
@settings(max_examples=30)
def test_property_edge_out_of_bounds_always_rejected(
    node_lo: int, node_size: int
) -> None:
    """An edge byte_range that exceeds its dest node's hi is always rejected."""
    node_hi = node_lo + node_size
    # Edge starts inside but ends beyond the node boundary.
    elo = node_lo
    ehi = node_hi + 1  # guaranteed to be out of bounds
    g = ProvenanceGraph(run_id="r")
    g.add_node(ProvenanceNode(id="src", kind="input", name="src"))
    g.add_node(
        ProvenanceNode(
            id="dst", kind="tool_call", name="dst", byte_range=(node_lo, node_hi)
        )
    )
    g.add_edge(ProvenanceEdge(src="src", dst="dst", byte_range=(elo, ehi)))
    with pytest.raises(DAGInvariantError, match="out of bounds"):
        validate_invariants(g)
