"""Tests for the policy DSL parser + evaluator."""
from __future__ import annotations

import pytest

from flowwarden import Label, LabelSet, parse_policy
from flowwarden.policy import Decision


SOURCE = """
# sample
forbid label(pii) flow_to tool(send_email).
allow label(pii) flow_to tool(summariser).
forbid label(tenant=acme) flow_to tool(*) where tool.tenant != "acme".
require provenance_coverage(0.95) at sink(user_response).
require attestation(signed=true) at sink(audit_export).
config embedding_theta = 0.78 for task("customer-support").
"""


def test_parse_basic_rules():
    pol = parse_policy(SOURCE)
    assert len(pol.rules) == 5
    assert pol.rules[0].kind == "forbid"
    assert pol.rules[0].sink.pattern == "send_email"
    assert pol.rules[2].condition is not None


def test_evaluate_forbid_pii_to_send_email():
    pol = parse_policy(SOURCE)
    labels = LabelSet({Label("pii", level="confidential")})
    decisions = pol.evaluate_flow(labels, kind="tool", name="send_email")
    assert any(d == Decision.FORBID for _, d in decisions)


def test_evaluate_allow_pii_to_summariser():
    pol = parse_policy(SOURCE)
    labels = LabelSet({Label("pii", level="confidential")})
    decisions = pol.evaluate_flow(labels, kind="tool", name="summariser")
    assert any(d == Decision.ALLOW for _, d in decisions)


def test_evaluate_cross_tenant_condition():
    pol = parse_policy(SOURCE)
    labels = LabelSet({Label("tenant", attrs=(("tenant", "acme"),))})
    blocked = pol.evaluate_flow(
        labels, kind="tool", name="vector_search",
        ctx={"tool": {"tenant": "globex"}},
    )
    allowed = pol.evaluate_flow(
        labels, kind="tool", name="vector_search",
        ctx={"tool": {"tenant": "acme"}},
    )
    assert any(d == Decision.FORBID for _, d in blocked)
    assert allowed == []


def test_config_lookup():
    pol = parse_policy(SOURCE)
    assert pol.get_config("embedding_theta", task="customer-support") == 0.78
    assert pol.get_config("embedding_theta", task="other", default=0.5) == 0.5


def test_syntax_error():
    with pytest.raises(SyntaxError):
        parse_policy("forbid wat")


def test_pattern_wildcard_in_sink():
    pol = parse_policy("forbid label(secret) flow_to llm_call(*).")
    decisions = pol.evaluate_flow(
        LabelSet({Label("secret", level="secret")}),
        kind="llm_call", name="gpt-4o",
    )
    assert any(d == Decision.FORBID for _, d in decisions)


def test_requirement_evaluation():
    pol = parse_policy(SOURCE)
    cov_rule = next(r for r in pol.rules if r.requirement == "provenance_coverage")
    assert pol.evaluate_requirement(cov_rule, coverage=0.99) == Decision.REQUIRE_OK
    assert pol.evaluate_requirement(cov_rule, coverage=0.50) == Decision.REQUIRE_FAIL
    att_rule = next(r for r in pol.rules if r.requirement == "attestation_signed")
    assert pol.evaluate_requirement(att_rule, signed=True) == Decision.REQUIRE_OK
    assert pol.evaluate_requirement(att_rule, signed=False) == Decision.REQUIRE_FAIL
