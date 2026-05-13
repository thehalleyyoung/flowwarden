"""Step 50: ``allow … if propagate(label=X)`` is evaluated against the
actual run-time provenance graph, not just a static ``markers_preserved``
set.
"""
from __future__ import annotations

from flowwarden.labels import Label, LabelSet
from flowwarden.policy import Decision, parse_policy
from flowwarden.provenance.graph import ProvenanceEdge, ProvenanceGraph, ProvenanceNode


_PII = LabelSet({Label("pii", level="confidential")})
_POL = parse_policy(
    "allow label(pii) flow_to tool(summariser) if propagate(label=pii) to_output."
)


def _hits(verdicts):
    return [d for _, d in verdicts]


def _graph_with_pii_upstream() -> ProvenanceGraph:
    g = ProvenanceGraph(run_id="r")
    g.add_node(ProvenanceNode(
        id="n1", kind="tool_call", name="fetch_user",
        labels_in=LabelSet(), labels_out=_PII,
    ))
    return g


def _graph_with_no_pii() -> ProvenanceGraph:
    g = ProvenanceGraph(run_id="r")
    g.add_node(ProvenanceNode(
        id="n1", kind="tool_call", name="fetch_public",
        labels_in=LabelSet(), labels_out=LabelSet({Label("public", level="public")}),
    ))
    return g


# ---------------------------------------------------------------------------
# graph-derived evidence
# ---------------------------------------------------------------------------

def test_allow_fires_when_pii_propagates_via_graph():
    g = _graph_with_pii_upstream()
    out = _POL.evaluate_flow(
        _PII, kind="tool", name="summariser", provenance=g,
    )
    assert Decision.ALLOW in _hits(out)


def test_allow_skipped_when_label_absent_from_current_input():
    # The graph proves PII existed historically, but it's not entering
    # this sink (labels arg is empty), so the propagate-clause fails.
    g = _graph_with_pii_upstream()
    out = _POL.evaluate_flow(
        LabelSet(), kind="tool", name="summariser", provenance=g,
    )
    assert out == []


def test_allow_skipped_when_graph_never_carried_label():
    g = _graph_with_no_pii()
    out = _POL.evaluate_flow(
        _PII, kind="tool", name="summariser", provenance=g,
    )
    assert out == []


def test_allow_uses_anchor_to_restrict_walk():
    # Build a graph where PII appears only in a sibling branch that is
    # NOT a transitive predecessor of the anchor — the propagate-clause
    # must not see it.
    g = ProvenanceGraph(run_id="r")
    g.add_node(ProvenanceNode(
        id="src_pii", kind="tool_call", name="leak", labels_out=_PII,
    ))
    g.add_node(ProvenanceNode(
        id="src_clean", kind="tool_call", name="clean",
        labels_out=LabelSet({Label("public", level="public")}),
    ))
    g.add_node(ProvenanceNode(
        id="anchor", kind="tool_call", name="prev", labels_out=LabelSet(),
    ))
    g.add_edge(ProvenanceEdge(src="src_clean", dst="anchor"))
    out_anchored = _POL.evaluate_flow(
        _PII, kind="tool", name="summariser",
        provenance=g, provenance_node="anchor",
    )
    out_global = _POL.evaluate_flow(
        _PII, kind="tool", name="summariser", provenance=g,
    )
    assert out_anchored == []        # walked only ancestors of anchor
    assert Decision.ALLOW in _hits(out_global)


def test_static_markers_preserved_still_works_without_graph():
    # Backwards compatibility: legacy callers pass markers_preserved.
    out = _POL.evaluate_flow(
        _PII, kind="tool", name="summariser",
        markers_preserved={"pii"},
    )
    assert Decision.ALLOW in _hits(out)


def test_no_evidence_means_fail_closed():
    # Neither markers_preserved nor a graph: the propagate-rule must
    # not fire (fail-closed).
    out = _POL.evaluate_flow(_PII, kind="tool", name="summariser")
    assert out == []


def test_either_evidence_source_is_sufficient():
    # Static evidence alone fires even with an empty graph.
    g = ProvenanceGraph(run_id="r")
    out = _POL.evaluate_flow(
        _PII, kind="tool", name="summariser",
        provenance=g, markers_preserved={"pii"},
    )
    assert Decision.ALLOW in _hits(out)


def test_edge_labels_count_as_propagation_evidence():
    g = ProvenanceGraph(run_id="r")
    # Upstream node has no labels_out (a misbehaved rewriter dropped
    # them), but the edge into the anchor preserves the tag — that
    # is still valid propagation evidence.
    g.add_node(ProvenanceNode(id="up", kind="tool_call", name="x"))
    g.add_node(ProvenanceNode(id="anchor", kind="tool_call", name="prev"))
    g.add_edge(ProvenanceEdge(src="up", dst="anchor", labels=_PII))
    out = _POL.evaluate_flow(
        _PII, kind="tool", name="summariser",
        provenance=g, provenance_node="anchor",
    )
    assert Decision.ALLOW in _hits(out)
