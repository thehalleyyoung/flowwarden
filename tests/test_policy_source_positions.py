"""Source-position tracking on every policy AST node — step 46.

Asserts that ``parse_policy`` populates a ``SrcPos`` on every AST node
it constructs (atoms, boolean combinators, sinks, conditions,
propagate clauses, config entries, event predicates, rules, temporal
rules, and the policy itself), that the positions agree with the
input string, and that ``format_position`` renders a useful
caret-line preview suitable for ``flowwarden trace --explain``.
"""
from __future__ import annotations

import dataclasses

import pytest

from flowwarden.policy import (
    AndExpr,
    AtomLabel,
    Condition,
    ConfigEntry,
    EventPredicate,
    NotExpr,
    OrExpr,
    Policy,
    PropagateExpr,
    Rule,
    SinkPredicate,
    SrcPos,
    TemporalRule,
    _parse_policy_legacy,
    format_position,
    parse_policy,
)


SAMPLE = (
    "forbid label(pii) flow_to tool(send_email).\n"
    "allow label(public) and label(internal) flow_to tool(*) "
    'where tool.tenant == "acme".\n'
    "allow label(pii) flow_to tool(summariser) if propagate(label=pii).\n"
    "redact not label(secret) flow_to llm_call(*).\n"
    'config embedding_theta = 0.7 for task("triage").\n'
    "require provenance_coverage(0.95) at tool(send_*).\n"
    "require attestation(signed=true) at tool(*).\n"
    "require authority_check before tool(transfer).\n"
    "require tool(audit) before tool(send_*) when tool(quote) preceded.\n"
)


def _has_pos(node: object) -> bool:
    return bool(getattr(node, "pos", None))


def _walk(expr: object) -> list[object]:
    """Yield ``expr`` and all its label sub-expressions."""
    out: list[object] = [expr]
    if isinstance(expr, (AndExpr, OrExpr)):
        out += _walk(expr.lhs)
        out += _walk(expr.rhs)
    elif isinstance(expr, NotExpr):
        out += _walk(expr.expr)
    return out


@pytest.fixture(params=["lark", "legacy"])
def policy(request: pytest.FixtureRequest) -> Policy:
    if request.param == "lark":
        return parse_policy(SAMPLE)
    return _parse_policy_legacy(SAMPLE)


def test_srcpos_default_end_extends_start() -> None:
    p = SrcPos(line=3, col=5)
    assert p.end_line == 3
    assert p.end_col == 5
    assert bool(p) is True
    assert bool(SrcPos()) is False


def test_pos_field_does_not_break_equality_or_hash() -> None:
    a = AtomLabel(name="pii")
    b = AtomLabel(name="pii")
    object.__setattr__(a, "pos", SrcPos(line=1, col=1))
    object.__setattr__(b, "pos", SrcPos(line=99, col=42))
    assert a == b
    # AtomLabel itself is unhashable (attrs is a dict). Use a node
    # whose fields are all hashable to assert hash invariance.
    sa = SinkPredicate(kind="tool", pattern="x")
    sb = SinkPredicate(kind="tool", pattern="x")
    object.__setattr__(sa, "pos", SrcPos(line=1, col=1))
    object.__setattr__(sb, "pos", SrcPos(line=99, col=42))
    assert sa == sb
    assert hash(sa) == hash(sb)


def test_pos_field_is_init_false_on_pinned_classes() -> None:
    """Public constructors of pinned classes must not gain a ``pos`` arg."""
    pinned = [Rule, TemporalRule, EventPredicate, Policy]
    for cls in pinned:
        fields = {f.name: f for f in dataclasses.fields(cls)}
        assert "pos" in fields, f"{cls.__name__} missing pos field"
        assert fields["pos"].init is False, (
            f"{cls.__name__}.pos must be init=False to keep its public "
            "constructor signature stable"
        )


def test_every_rule_has_a_position(policy: Policy) -> None:
    assert _has_pos(policy)
    for rule in policy.rules:
        assert _has_pos(rule), f"rule has no pos: {rule}"
        assert rule.pos.line == rule.line
        assert _has_pos(rule.sink)
        if rule.label is not None:
            for node in _walk(rule.label):
                assert _has_pos(node), f"label node has no pos: {node!r}"
        if rule.condition is not None:
            assert _has_pos(rule.condition)
        if rule.propagate is not None:
            assert _has_pos(rule.propagate)


def test_every_temporal_and_config_node_has_a_position(policy: Policy) -> None:
    assert policy.temporal_rules, "fixture must produce temporal rules"
    for trule in policy.temporal_rules:
        assert _has_pos(trule)
        assert _has_pos(trule.required_event)
        assert _has_pos(trule.sink)
        if trule.when_preceded is not None:
            assert _has_pos(trule.when_preceded)
    assert policy.config, "fixture must produce a config entry"
    for entry in policy.config:
        assert _has_pos(entry)


def test_positions_index_into_source_text(policy: Policy) -> None:
    """A node's position must point into the source line where its text lives."""
    lines = SAMPLE.splitlines()
    # The first rule is on line 1; its label "label(pii)" begins at col 8.
    first = policy.rules[0]
    assert first.label is not None and isinstance(first.label, AtomLabel)
    assert first.label.pos.line == 1
    snippet = lines[0][first.label.pos.col - 1 : first.label.pos.end_col - 1]
    assert "label(pii)" in snippet


def test_format_position_renders_caret_line() -> None:
    src = "forbid label(pii) flow_to tool(send_email).\n"
    pol = parse_policy(src)
    rendered = format_position(pol.rules[0].label.pos, src)
    assert "line 1:" in rendered
    assert "label(pii)" in rendered
    assert "^" in rendered


def test_format_position_handles_unknown_position() -> None:
    assert format_position(None, "anything") == ""
    assert format_position(SrcPos(line=0), "x") == ""
    # Out-of-range line still produces a helpful header rather than crashing.
    assert format_position(SrcPos(line=99, col=1), "x") == "line 99:1"


def test_positions_survive_to_dict_round_trip_only_on_to_dict_loss() -> None:
    """Positions are intentionally NOT serialised in to_dict.

    They are debug metadata; round-tripping through ``to_dict`` /
    ``from_dict`` must not require positions to be preserved.
    """
    pol = parse_policy("forbid label(pii) flow_to tool(send_email).\n")
    rebuilt = Policy.from_dict(pol.to_dict())
    # The rebuilt rule still equals the original (positions don't enter
    # equality), but its inner nodes have no position attached.
    assert rebuilt.rules[0] == pol.rules[0]
    assert rebuilt.rules[0].label is not None
    assert rebuilt.rules[0].label.pos is None
