"""Tests for v1 policy DSL: label algebra, redact, propagate, JSON, errors."""
from __future__ import annotations

import pytest

from flowwarden import Label, LabelSet, parse_policy
from flowwarden.policy import (
    AndExpr,
    AtomLabel,
    Decision,
    NotExpr,
    OrExpr,
    Policy,
    PolicySyntaxError,
    PropagateExpr,
    Rule,
    combine_decisions,
)


# ---------------------------------------------------------------------------
# Compositional label predicates (from Proposer 1)
# ---------------------------------------------------------------------------


def test_label_and_requires_both():
    pol = parse_policy(
        "forbid label(pii) and label(tenant=acme) flow_to tool(send_email)."
    )
    only_pii = LabelSet({Label("pii", level="confidential")})
    both = LabelSet({
        Label("pii", level="confidential"),
        Label("tenant", attrs=(("tenant", "acme"),)),
    })
    assert pol.evaluate_flow(only_pii, kind="tool", name="send_email") == []
    decisions = pol.evaluate_flow(both, kind="tool", name="send_email")
    assert any(d == Decision.FORBID for _, d in decisions)
    # Numeric: parsed exactly one rule, exactly one decision returned.
    assert len(pol.rules) == 1
    assert len(decisions) == 1


def test_label_or_triggers_on_either():
    pol = parse_policy(
        "forbid label(pii) or label(secret) flow_to tool(send_email)."
    )
    pii = LabelSet({Label("pii", level="confidential")})
    secret = LabelSet({Label("secret", level="secret")})
    assert any(d == Decision.FORBID for _, d in pol.evaluate_flow(pii, kind="tool", name="send_email"))
    assert any(d == Decision.FORBID for _, d in pol.evaluate_flow(secret, kind="tool", name="send_email"))
    none = LabelSet({Label("audit", level="internal")})
    assert pol.evaluate_flow(none, kind="tool", name="send_email") == []


def test_label_not_matches_when_absent():
    pol = parse_policy(
        "forbid not label(redacted) flow_to tool(send_email)."
    )
    bare = LabelSet({Label("pii", level="confidential")})
    redacted = LabelSet({Label("redacted", level="internal")})
    assert any(d == Decision.FORBID for _, d in pol.evaluate_flow(bare, kind="tool", name="send_email"))
    assert pol.evaluate_flow(redacted, kind="tool", name="send_email") == []


def test_operator_precedence_not_or():
    pol = parse_policy(
        "forbid not label(a) or label(b) flow_to tool(s)."
    )
    expr = pol.rules[0].label
    assert isinstance(expr, OrExpr)
    assert isinstance(expr.lhs, NotExpr)
    assert isinstance(expr.lhs.expr, AtomLabel) and expr.lhs.expr.name == "a"
    assert isinstance(expr.rhs, AtomLabel) and expr.rhs.name == "b"


def test_operator_precedence_and_over_or():
    pol = parse_policy(
        "forbid label(a) or label(b) and label(c) flow_to tool(s)."
    )
    expr = pol.rules[0].label
    # a or (b and c)
    assert isinstance(expr, OrExpr)
    assert isinstance(expr.rhs, AndExpr)


def test_parenthesised_label_expr():
    pol = parse_policy(
        "forbid (label(a) or label(b)) and label(c) flow_to tool(s)."
    )
    expr = pol.rules[0].label
    assert isinstance(expr, AndExpr)
    assert isinstance(expr.lhs, OrExpr)


# ---------------------------------------------------------------------------
# Redact action (from Proposer 2)
# ---------------------------------------------------------------------------


def test_redact_returns_redact_decision():
    pol = parse_policy(
        "redact label(pii) flow_to tool(send_email)."
    )
    labels = LabelSet({Label("pii", level="confidential")})
    decisions = pol.evaluate_flow(labels, kind="tool", name="send_email")
    assert any(d == Decision.REDACT for _, d in decisions)


# ---------------------------------------------------------------------------
# Syntax errors (from Proposer 2)
# ---------------------------------------------------------------------------


def test_syntax_error_carries_caret_and_position():
    src = "allow label(pii) flowto tool(summariser).\n"
    with pytest.raises(PolicySyntaxError) as exc:
        parse_policy(src)
    err = exc.value
    assert err.line == 1
    assert err.col > 1
    rendered = str(err)
    assert "flow_to" in rendered  # mentions what was expected
    assert "^" in rendered
    assert "flowto" in rendered  # caret line shows the source


def test_syntax_error_is_a_syntaxerror_subclass():
    """Existing tests `pytest.raises(SyntaxError)` must keep working."""
    with pytest.raises(SyntaxError):
        parse_policy("forbid wat")


def test_unknown_character_reports_position():
    with pytest.raises(PolicySyntaxError) as exc:
        parse_policy("forbid label(pii) flow_to tool(s) @ ext.")
    assert exc.value.line == 1
    assert exc.value.col >= 1


# ---------------------------------------------------------------------------
# Numeric and set conditions (from Proposer 3)
# ---------------------------------------------------------------------------


def test_numeric_condition_ge():
    pol = parse_policy(
        'forbid label(pii) flow_to tool(send_email) where coverage >= 0.75.'
    )
    labels = LabelSet({Label("pii", level="confidential")})
    blocked = pol.evaluate_flow(labels, kind="tool", name="send_email", ctx={"coverage": 0.9})
    permitted = pol.evaluate_flow(labels, kind="tool", name="send_email", ctx={"coverage": 0.5})
    assert any(d == Decision.FORBID for _, d in blocked)
    assert permitted == []


def test_set_membership_condition_in():
    pol = parse_policy(
        'forbid label(pii) flow_to tool(*) where tool.name in ["send_email","exfil"].'
    )
    labels = LabelSet({Label("pii", level="confidential")})
    hit = pol.evaluate_flow(labels, kind="tool", name="exfil",
                            ctx={"tool": {"name": "exfil"}})
    miss = pol.evaluate_flow(labels, kind="tool", name="benign",
                             ctx={"tool": {"name": "benign"}})
    assert any(d == Decision.FORBID for _, d in hit)
    assert miss == []


def test_set_membership_condition_not_in():
    pol = parse_policy(
        'forbid label(pii) flow_to tool(*) where tool.name not in ["allowed"].'
    )
    labels = LabelSet({Label("pii", level="confidential")})
    blocked = pol.evaluate_flow(labels, kind="tool", name="other",
                                ctx={"tool": {"name": "other"}})
    fine = pol.evaluate_flow(labels, kind="tool", name="allowed",
                             ctx={"tool": {"name": "allowed"}})
    assert any(d == Decision.FORBID for _, d in blocked)
    assert fine == []


# ---------------------------------------------------------------------------
# Propagate clause (from Proposer 3)
# ---------------------------------------------------------------------------


def test_propagate_clause_honoured_only_when_marker_preserved():
    pol = parse_policy(
        "allow label(pii) flow_to tool(summariser) if propagate(label=pii) to_output."
    )
    labels = LabelSet({Label("pii", level="confidential")})
    # Marker dropped → allow rule does NOT fire (no decision returned).
    dropped = pol.evaluate_flow(labels, kind="tool", name="summariser",
                                markers_preserved=set())
    # Marker preserved → allow rule fires.
    kept = pol.evaluate_flow(labels, kind="tool", name="summariser",
                             markers_preserved={"pii"})
    assert dropped == []
    assert any(d == Decision.ALLOW for _, d in kept)
    rule = pol.rules[0]
    assert isinstance(rule.propagate, PropagateExpr)
    assert rule.propagate.label_name == "pii"
    assert rule.propagate.to_output is True


# ---------------------------------------------------------------------------
# JSON round-trip (from Proposer 3)
# ---------------------------------------------------------------------------


SAMPLE_V1 = """
forbid label(pii) and label(tenant=acme) flow_to tool(send_email).
allow label(pii) flow_to tool(summariser) if propagate(label=pii) to_output.
redact label(secret) flow_to llm_call(*).
forbid label(pii) flow_to tool(*) where coverage >= 0.5.
require provenance_coverage(0.9) at sink(user_response).
require attestation(signed=true) at sink(audit_export).
config embedding_theta = 0.78 for task("customer-support").
"""


def test_policy_roundtrip_through_dict():
    pol = parse_policy(SAMPLE_V1)
    d = pol.to_dict()
    pol2 = Policy.from_dict(d)
    assert len(pol2.rules) == len(pol.rules)
    # SAMPLE_V1: 4 flow rules + 2 require = 6 (config is separate).
    assert len(pol.rules) == 6, f"expected 6 rules, got {len(pol.rules)}"
    for a, b in zip(pol.rules, pol2.rules):
        assert a.kind == b.kind
        assert str(a.sink) == str(b.sink)
        if a.label is not None:
            assert str(a.label) == str(b.label)
        if a.condition is not None:
            assert b.condition is not None
            assert a.condition.field == b.condition.field
            assert a.condition.op == b.condition.op
            assert a.condition.value == b.condition.value
        if a.propagate is not None:
            assert b.propagate is not None
            assert a.propagate.label_name == b.propagate.label_name
            assert a.propagate.to_output == b.propagate.to_output
        assert a.requirement == b.requirement
        assert a.requirement_arg == b.requirement_arg


def test_policy_to_dict_is_json_serialisable():
    import json
    pol = parse_policy(SAMPLE_V1)
    s = json.dumps(pol.to_dict())
    again = Policy.from_dict(json.loads(s))
    assert len(again.rules) == len(pol.rules)
    # The serialised form must be substantive — not an empty `{}` or `[]`.
    assert len(s) >= 400, f"serialised policy unexpectedly small: {len(s)} bytes"
    # Round-trip is byte-stable when keys are sorted.
    s2 = json.dumps(again.to_dict(), sort_keys=True)
    s1 = json.dumps(pol.to_dict(), sort_keys=True)
    assert s1 == s2, "JSON round-trip is not byte-stable"


# ---------------------------------------------------------------------------
# combine_decisions precedence helper
# ---------------------------------------------------------------------------


def test_combine_decisions_forbid_beats_redact_beats_allow():
    sink = parse_policy("forbid label(a) flow_to tool(s).").rules[0].sink
    rule = lambda kind: Rule(kind=kind, label=AtomLabel(name="a"), sink=sink)
    pairs = [
        (rule("allow"), Decision.ALLOW),
        (rule("redact"), Decision.REDACT),
    ]
    assert combine_decisions(pairs) == Decision.REDACT
    pairs.append((rule("forbid"), Decision.FORBID))
    assert combine_decisions(pairs) == Decision.FORBID
    assert combine_decisions([]) == Decision.ALLOW


# ---------------------------------------------------------------------------
# Back-compat: existing fixture parses identically under the new parser
# ---------------------------------------------------------------------------


def test_existing_fixture_policy_still_parses():
    from pathlib import Path
    src = (Path(__file__).parent / "fixtures" / "policy.fw").read_text(encoding="utf-8")
    pol = parse_policy(src)
    # Same rule cardinality the v0 parser produced (4 flow + 2 require = 6).
    assert len(pol.rules) == 6
    flow_kinds = sorted(r.kind for r in pol.rules if r.kind in ("forbid", "allow", "redact"))
    assert flow_kinds == ["allow", "forbid", "forbid", "forbid"]
    # The cross-tenant rule retains its condition.
    cond_rule = next(r for r in pol.rules if r.condition is not None)
    assert cond_rule.condition.field == "tool.tenant"
    assert cond_rule.condition.op == "!="
    assert cond_rule.condition.value == "acme"
    # Config still extractable.
    assert pol.get_config("embedding_theta", task="customer-support") == 0.78


def test_policy_dsl_dict_roundtrip_preserves_rule_count_at_scale():
    """Numeric-stress: parse a 30-rule policy, round-trip through dict
    and JSON, and assert exact rule preservation plus byte-stable JSON."""
    import json
    rules = []
    for i in range(30):
        rules.append(
            f"forbid label(pii_{i}) flow_to tool(send_email) where "
            f"coverage >= {(i % 10) / 10:.2f}."
        )
    src = "\n".join(rules)
    pol = parse_policy(src)
    assert len(pol.rules) == 30
    s1 = json.dumps(pol.to_dict(), sort_keys=True)
    pol2 = Policy.from_dict(json.loads(s1))
    assert len(pol2.rules) == 30
    s2 = json.dumps(pol2.to_dict(), sort_keys=True)
    assert s1 == s2
    # Each rule serialises to roughly the same size; the whole blob must
    # be substantively larger than the per-rule baseline.
    assert len(s1) >= 30 * 60, len(s1)
