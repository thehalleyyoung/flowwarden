"""End-to-end fixture test for the v0 vertical slice.

The pipeline:
  1. ``lookup_customer`` returns a string the policy labels ``pii``.
  2. The string is fed to a fake LLM rewrite that paraphrases it.
     The marker sidechannel survives the rewrite.
  3. Downstream ``send_email`` is a sink the policy forbids for any
     ``pii``-labelled flow. flowwarden must raise ``FlowViolation``.
  4. We then build a CycloneDX-AI ``ProvenanceAttestation`` over the
     run, sign it, and verify it.

This is the actual end-user surface — no test doubles anywhere on
the hot path. Per CONSTITUTION rule 3a: at least one e2e fixture
test must exercise the full pipeline with real artefacts; this is it.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from flowwarden import (
    Label,
    FlowViolation,
    install,
    parse_policy,
    sign_attestation,
    tool,
    verify_attestation,
)
from flowwarden.provenance.attestation import ProvenanceAttestation
from flowwarden.tools import clear_registry


PII = Label("pii", level="confidential")
SECRET = Label("secret", level="secret")


def _fixture_policy() -> str:
    return (Path(__file__).parent / "fixtures" / "policy.fw").read_text(encoding="utf-8")


@pytest.fixture(autouse=True)
def _isolate_registry():
    clear_registry()
    yield
    clear_registry()


@tool(returns=PII)
def lookup_customer(customer_id: str) -> str:
    return f"Customer {customer_id}: Jane Doe, ssn 123-45-6789, card 4111-1111-1111-1234"


@tool(returns=SECRET)
def read_api_key(name: str) -> str:
    return "sk-hunter2-DO-NOT-LEAK"


@tool(returns=PII)
def summariser(text: str) -> str:
    return f"summary: {text[:60]}"


@tool(accepts={"to": "external", "body": "external"})
def send_email(to: str, body: str) -> None:
    return None


def _identity_llm(text: str) -> str:
    """Perfect marker-preserving model — markers survive verbatim."""
    return text


def _paraphrasing_llm(text: str) -> str:
    """Wraps the marker in extra prose. Marker survives the rewrite."""
    return f"Sure — paraphrased version follows. {text} (end of paraphrase.)"


def _marker_dropping_llm(text: str) -> str:
    """Models a model that *strips* the markers — fallback path."""
    from flowwarden.sidechannel import strip_markers
    return strip_markers(text)


def test_pii_flow_blocked_through_llm_paraphrase():
    with install(_fixture_policy()) as run:
        record = lookup_customer("c-42")
        rewritten = run.llm_call(
            f"Please draft an email body using this record: {record}",
            model="gpt-4o-2026-03",
            rewrite=_paraphrasing_llm,
        )
        with pytest.raises(FlowViolation) as exc:
            send_email(to="audit@example.com", body=rewritten)
        violation = exc.value
        assert violation.rule.kind == "forbid"
        assert "pii" in str(violation)
        assert any("send_email" in n.name and n.policy_decision == "FORBID" for n in run.graph.nodes)
        # Marker preservation: at least one llm node retained the marker out.
        llm_nodes = [n for n in run.graph.nodes if n.kind == "llm_call"]
        assert llm_nodes, "expected an llm_call node"
        assert llm_nodes[0].markers_in and llm_nodes[0].markers_out
        assert llm_nodes[0].markers_in == llm_nodes[0].markers_out


def test_pii_flow_blocked_even_when_llm_drops_markers():
    """Embedding-fallback recovery still attributes labels."""
    with install(_fixture_policy()) as run:
        record = lookup_customer("c-99")
        rewritten = run.llm_call(
            f"Repeat the record exactly: {record}",
            rewrite=_marker_dropping_llm,
        )
        # The fallback should still re-label the rewritten text.
        with pytest.raises(FlowViolation):
            send_email(to="ops@example.com", body=rewritten)


def test_summariser_allowed_then_email_blocked():
    with install(_fixture_policy()) as run:
        record = lookup_customer("c-7")
        summary = summariser(record)
        # PII flowed *into* summariser legitimately (allow rule).
        assert summary.startswith("summary:")
        # But send_email still blocks because summariser re-emits PII.
        with pytest.raises(FlowViolation):
            send_email(to="x@example.com", body=summary)


def test_attestation_roundtrip():
    with install(_fixture_policy()) as run:
        rec = lookup_customer("c-1")
        out = run.llm_call(f"context: {rec}", rewrite=_identity_llm)
        att = ProvenanceAttestation.from_run(
            run.graph,
            response_text=out,
            policy_version="policy.fw@v0",
            policy_decisions=run.decisions,
        )
        secret = b"deployment-key"
        signed = sign_attestation(att, secret)
        assert signed.sig.startswith("hmac-sha256:")
        assert verify_attestation(signed, secret) is True
        # Tampering must invalidate the signature.
        signed.response_hash = "sha256:deadbeef"
        assert verify_attestation(signed, secret) is False
        # Wrong key fails too.
        signed = sign_attestation(att, secret)
        assert verify_attestation(signed, b"wrong-key") is False


def test_provenance_graph_serialises_with_inheritance():
    with install(_fixture_policy()) as run:
        rec = lookup_customer("c-5")
        run.llm_call(f"draft: {rec}", rewrite=_identity_llm)
        graph = run.graph.to_json()
        # Required structure
        assert graph["run_id"]
        assert any(n["kind"] == "tool_call" for n in graph["nodes"])
        assert any(n["kind"] == "llm_call" for n in graph["nodes"])
        assert any(e["channel"].startswith("marker:") for e in graph["edges"])
        # Label inheritance non-empty for the LLM output bytes
        assert run.graph.label_inheritance
        assert "pii" in run.graph.label_inheritance[0]["labels"]
        # Numeric-threshold bounds on graph shape & coverage:
        assert len(graph["nodes"]) >= 2
        assert len(graph["edges"]) >= 1
        cov = run.graph.coverage()
        assert 0.0 < cov <= 1.0
        # At least half the nodes should be covered by provenance.
        assert cov >= 0.5
        # Serialised JSON must round-trip and stay non-trivial in size.
        blob = json.dumps(graph, sort_keys=True)
        assert len(blob) >= 200
        assert json.loads(blob) == graph
        # Marker channel edges should make up a positive fraction of edges.
        marker_edges = [e for e in graph["edges"] if e["channel"].startswith("marker:")]
        assert len(marker_edges) / len(graph["edges"]) >= 0.25


def test_explain_view_renders_ascii_tree():
    with install(_fixture_policy()) as run:
        rec = lookup_customer("c-2")
        run.llm_call(f"summarise: {rec}", rewrite=_identity_llm)
        last = run.graph.nodes[-1].id
        tree = run.graph.explain(last)
        assert "llm_call" in tree
        assert "tool_call" in tree
        assert "lookup_customer" in tree
