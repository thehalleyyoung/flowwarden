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
    # Numeric-threshold bounds on the parsed policy:
    forbid_count = sum(1 for r in pol.rules if r.kind == "forbid")
    allow_count = sum(1 for r in pol.rules if r.kind == "allow")
    require_count = sum(1 for r in pol.rules if r.kind == "require")
    assert forbid_count == 2
    assert allow_count == 1
    assert require_count == 2
    assert forbid_count + allow_count + require_count == len(pol.rules)
    # The condition predicate on rule[2] must reference the tenant attr.
    cond_repr = repr(pol.rules[2].condition).lower()
    assert "tenant" in cond_repr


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
    val = pol.get_config("embedding_theta", task="customer-support")
    assert val == 0.78
    # Strict numeric bounds — config value must be a calibrated probability.
    assert isinstance(val, float)
    assert 0.0 < val < 1.0
    assert abs(val - 0.78) < 1e-9
    # Default fallback path returns the supplied default exactly.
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


def test_combine_decisions_precedence():
    from flowwarden.policy import combine_decisions
    pol = parse_policy(SOURCE)
    forbid = next(r for r in pol.rules if r.kind == "forbid")
    allow = next(r for r in pol.rules if r.kind == "allow")
    # FORBID dominates ALLOW regardless of order.
    assert combine_decisions([(allow, Decision.ALLOW), (forbid, Decision.FORBID)]) == Decision.FORBID
    assert combine_decisions([(forbid, Decision.FORBID), (allow, Decision.ALLOW)]) == Decision.FORBID
    # Empty input collapses to the permit-by-default ALLOW.
    assert combine_decisions([]) == Decision.ALLOW


def test_policy_to_dict_roundtrip_preserves_rule_count():
    from flowwarden.policy import Policy
    pol = parse_policy(SOURCE)
    d = pol.to_dict()
    # Dict form must carry every rule exactly once.
    assert isinstance(d["rules"], list)
    assert len(d["rules"]) == len(pol.rules) == 5
    assert d["version"] == "v1"
    rebuilt = Policy.from_dict(d)
    assert len(rebuilt.rules) == len(pol.rules)
    # Kinds must match position-for-position after the round-trip.
    assert [r.kind for r in rebuilt.rules] == [r.kind for r in pol.rules]


def test_provenance_coverage_threshold_is_strict_inequality_boundary():
    pol = parse_policy(SOURCE)
    cov_rule = next(r for r in pol.rules if r.requirement == "provenance_coverage")
    threshold = float(cov_rule.requirement_arg)
    # The configured threshold must be the literal 0.95 from SOURCE.
    assert abs(threshold - 0.95) < 1e-9
    # At-threshold coverage passes (>= semantics).
    assert pol.evaluate_requirement(cov_rule, coverage=threshold) == Decision.REQUIRE_OK
    # Just-below-threshold fails by a measurable margin.
    assert pol.evaluate_requirement(cov_rule, coverage=threshold - 1e-6) == Decision.REQUIRE_FAIL


def test_evaluate_flow_returns_no_decisions_for_unrelated_label():
    pol = parse_policy(SOURCE)
    labels = LabelSet({Label("benign", level="public")})
    decisions = pol.evaluate_flow(labels, kind="tool", name="send_email")
    # No rule mentions a "benign" label so the decision list must be empty.
    assert decisions == []
    assert len(decisions) == 0


def test_forbid_dominates_allow_in_full_decision_set():
    """Numeric: over a PII→send_email flow, FORBID must outnumber ALLOW
    by at least 1 and the combined verdict must be FORBID."""
    from flowwarden.policy import combine_decisions
    pol = parse_policy(SOURCE)
    labels = LabelSet({Label("pii", level="confidential")})
    decisions = pol.evaluate_flow(labels, kind="tool", name="send_email")
    forbids = sum(1 for _, d in decisions if d == Decision.FORBID)
    allows = sum(1 for _, d in decisions if d == Decision.ALLOW)
    assert forbids >= 1
    assert forbids - allows >= 1
    assert combine_decisions(decisions) == Decision.FORBID


def test_evaluate_flow_decision_set_size_bounds():
    # PII -> send_email: rule[0] forbids, rule[1] is for summariser only.
    # Exactly one decision must come back, and it must be FORBID.
    pol = parse_policy(SOURCE)
    labels = LabelSet({Label("pii", level="confidential")})
    decisions = pol.evaluate_flow(labels, kind="tool", name="send_email")
    assert len(decisions) == 1
    assert decisions[0][1] == Decision.FORBID
    # And summariser sink yields exactly one ALLOW.
    allowed = pol.evaluate_flow(labels, kind="tool", name="summariser")
    assert len(allowed) == 1
    assert allowed[0][1] == Decision.ALLOW


def test_parse_policy_rule_kind_distribution_is_exact():
    pol = parse_policy(SOURCE)
    kinds = [r.kind for r in pol.rules]
    # Exact multiset equality — any change in SOURCE counts breaks this.
    assert sorted(kinds) == sorted(["forbid", "allow", "forbid", "require", "require"])
    # Ratio of forbid to total must be 2/5 = 0.4 within float tolerance.
    assert abs(kinds.count("forbid") / len(kinds) - 0.4) < 1e-9


def test_e2e_fixture_policy_file_parses_with_exact_rule_counts():
    """End-to-end: load the on-disk tests/fixtures/policy.fw and pin
    its parsed structure against hand-counted numeric thresholds."""
    from pathlib import Path
    fixture = Path(__file__).parent / "fixtures" / "policy.fw"
    src = fixture.read_text(encoding="utf-8")
    # Fixture must be a non-trivial real policy file, not a stub.
    assert len(src) >= 200, f"fixture too small: {len(src)} bytes"
    pol = parse_policy(src)
    # Hand-counted from tests/fixtures/policy.fw:
    #   3 forbids, 1 allow, 2 requires, 0 temporals, 1 config.
    kinds = [r.kind for r in pol.rules]
    assert kinds.count("forbid") == 3
    assert kinds.count("allow") == 1
    assert kinds.count("require") == 2
    assert len(pol.rules) == 6
    assert len(pol.temporal_rules) == 0
    # PII -> send_email must be FORBID with at least one decision.
    labels = LabelSet({Label("pii", level="confidential")})
    decs = pol.evaluate_flow(labels, kind="tool", name="send_email")
    forbids = sum(1 for _, d in decs if d == Decision.FORBID)
    assert forbids >= 1
    # provenance_coverage threshold in the fixture is exactly 0.50.
    cov_rule = next(r for r in pol.rules if r.requirement == "provenance_coverage")
    assert abs(float(cov_rule.requirement_arg) - 0.50) < 1e-9
    assert pol.evaluate_requirement(cov_rule, coverage=0.50) == Decision.REQUIRE_OK
    assert pol.evaluate_requirement(cov_rule, coverage=0.49) == Decision.REQUIRE_FAIL
    # Config float bound from the fixture.
    theta = pol.get_config("embedding_theta", task="customer-support")
    assert isinstance(theta, float) and 0.0 < theta < 1.0
    assert abs(theta - 0.78) < 1e-9
