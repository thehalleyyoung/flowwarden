"""Tests for step 49: arbitrary label-attribute predicates in ``where``.

Covers compound boolean composition (``and``, ``or``, ``not``,
parentheses) of atomic conditions, and the ``label.<attr>`` LHS that
resolves through the matched LabelSet.
"""
from __future__ import annotations

import pytest

from flowwarden.labels import Label, LabelSet
from flowwarden.policy import (
    AndCondition,
    Condition,
    CondExpr,
    Decision,
    NotCondition,
    OrCondition,
    parse_policy,
)
from flowwarden.policy_print import unparse_policy


# ---------------------------------------------------------------------------
# Compound boolean composition
# ---------------------------------------------------------------------------


def _hits(decisions: list[tuple[object, Decision]]) -> bool:
    return any(d == Decision.FORBID for _, d in decisions)


def test_where_and_short_circuits_when_either_clause_false() -> None:
    pol = parse_policy(
        'forbid label(pii) flow_to tool(*) '
        'where tool.tenant != "acme" and tool.zone == "prod".'
    )
    labels = LabelSet({Label("pii")})
    assert _hits(pol.evaluate_flow(
        labels, kind="tool", name="x",
        ctx={"tool": {"tenant": "globex", "zone": "prod"}},
    ))
    # tenant matches → first clause false → no FORBID.
    assert not _hits(pol.evaluate_flow(
        labels, kind="tool", name="x",
        ctx={"tool": {"tenant": "acme", "zone": "prod"}},
    ))
    # wrong zone → second clause false → no FORBID.
    assert not _hits(pol.evaluate_flow(
        labels, kind="tool", name="x",
        ctx={"tool": {"tenant": "globex", "zone": "dev"}},
    ))


def test_where_or_fires_on_either_clause() -> None:
    pol = parse_policy(
        'forbid label(pii) flow_to tool(*) '
        'where tool.zone == "prod" or tool.zone == "stg".'
    )
    labels = LabelSet({Label("pii")})
    assert _hits(pol.evaluate_flow(
        labels, kind="tool", name="x", ctx={"tool": {"zone": "prod"}},
    ))
    assert _hits(pol.evaluate_flow(
        labels, kind="tool", name="x", ctx={"tool": {"zone": "stg"}},
    ))
    assert not _hits(pol.evaluate_flow(
        labels, kind="tool", name="x", ctx={"tool": {"zone": "dev"}},
    ))


def test_where_not_negates_atomic_predicate() -> None:
    pol = parse_policy(
        'forbid label(pii) flow_to tool(*) where not tool.zone == "dev".'
    )
    labels = LabelSet({Label("pii")})
    assert _hits(pol.evaluate_flow(
        labels, kind="tool", name="x", ctx={"tool": {"zone": "prod"}},
    ))
    assert not _hits(pol.evaluate_flow(
        labels, kind="tool", name="x", ctx={"tool": {"zone": "dev"}},
    ))


def test_where_parens_override_default_precedence() -> None:
    # Without parens: ``A or B and C`` parses as ``A or (B and C)``.
    # With parens: ``(A or B) and C`` requires C.
    src = (
        'forbid label(pii) flow_to tool(*) '
        'where (tool.zone == "prod" or tool.zone == "stg") '
        'and tool.tenant == "acme".'
    )
    pol = parse_policy(src)
    labels = LabelSet({Label("pii")})
    # zone matches first arm, tenant matches → fires.
    assert _hits(pol.evaluate_flow(
        labels, kind="tool", name="x",
        ctx={"tool": {"zone": "prod", "tenant": "acme"}},
    ))
    # zone matches but tenant doesn't → no fire.
    assert not _hits(pol.evaluate_flow(
        labels, kind="tool", name="x",
        ctx={"tool": {"zone": "prod", "tenant": "globex"}},
    ))
    # neither zone arm matches → no fire.
    assert not _hits(pol.evaluate_flow(
        labels, kind="tool", name="x",
        ctx={"tool": {"zone": "dev", "tenant": "acme"}},
    ))


def test_where_compound_default_precedence_or_below_and() -> None:
    # ``A or B and C`` → ``A or (B and C)``.
    src = (
        'forbid label(pii) flow_to tool(*) '
        'where tool.zone == "prod" or tool.zone == "stg" '
        'and tool.tenant == "acme".'
    )
    pol = parse_policy(src)
    labels = LabelSet({Label("pii")})
    # First disjunct alone fires (no AND requirement on this arm).
    assert _hits(pol.evaluate_flow(
        labels, kind="tool", name="x",
        ctx={"tool": {"zone": "prod", "tenant": "globex"}},
    ))
    # Second arm requires both stg and acme.
    assert _hits(pol.evaluate_flow(
        labels, kind="tool", name="x",
        ctx={"tool": {"zone": "stg", "tenant": "acme"}},
    ))
    assert not _hits(pol.evaluate_flow(
        labels, kind="tool", name="x",
        ctx={"tool": {"zone": "stg", "tenant": "globex"}},
    ))


# ---------------------------------------------------------------------------
# label.<attr> predicates
# ---------------------------------------------------------------------------


def test_where_label_attr_eq_existential() -> None:
    pol = parse_policy(
        'forbid label(*) flow_to tool(*) where label.tenant == "acme".'
    )
    acme = LabelSet({Label("tenant", attrs=(("tenant", "acme"),))})
    globex = LabelSet({Label("tenant", attrs=(("tenant", "globex"),))})
    assert _hits(pol.evaluate_flow(acme, kind="tool", name="x"))
    assert not _hits(pol.evaluate_flow(globex, kind="tool", name="x"))


def test_where_label_attr_neq_universal() -> None:
    pol = parse_policy(
        'forbid label(*) flow_to tool(*) where label.tenant != "acme".'
    )
    acme = LabelSet({Label("tenant", attrs=(("tenant", "acme"),))})
    globex = LabelSet({Label("tenant", attrs=(("tenant", "globex"),))})
    assert not _hits(pol.evaluate_flow(acme, kind="tool", name="x"))
    assert _hits(pol.evaluate_flow(globex, kind="tool", name="x"))


def test_where_label_level_resolves_through_view() -> None:
    pol = parse_policy(
        'forbid label(*) flow_to tool(*) where label.level == "secret".'
    )
    secret = LabelSet({Label("s", level="secret")})
    public = LabelSet({Label("s", level="public")})
    assert _hits(pol.evaluate_flow(secret, kind="tool", name="x"))
    assert not _hits(pol.evaluate_flow(public, kind="tool", name="x"))


def test_where_label_attr_in_list() -> None:
    pol = parse_policy(
        'forbid label(*) flow_to tool(*) '
        'where label.tenant in ["acme", "stark"].'
    )
    acme = LabelSet({Label("t", attrs=(("tenant", "acme"),))})
    stark = LabelSet({Label("t", attrs=(("tenant", "stark"),))})
    globex = LabelSet({Label("t", attrs=(("tenant", "globex"),))})
    assert _hits(pol.evaluate_flow(acme, kind="tool", name="x"))
    assert _hits(pol.evaluate_flow(stark, kind="tool", name="x"))
    assert not _hits(pol.evaluate_flow(globex, kind="tool", name="x"))


def test_where_mixes_label_and_context_predicates() -> None:
    pol = parse_policy(
        'forbid label(*) flow_to tool(*) '
        'where label.tenant == "acme" and tool.zone == "prod".'
    )
    acme_label = LabelSet({Label("t", attrs=(("tenant", "acme"),))})
    globex_label = LabelSet({Label("t", attrs=(("tenant", "globex"),))})
    # acme + prod → fire
    assert _hits(pol.evaluate_flow(
        acme_label, kind="tool", name="x",
        ctx={"tool": {"zone": "prod"}},
    ))
    # globex (label-side mismatch) → no fire
    assert not _hits(pol.evaluate_flow(
        globex_label, kind="tool", name="x",
        ctx={"tool": {"zone": "prod"}},
    ))
    # acme + dev (zone mismatch) → no fire
    assert not _hits(pol.evaluate_flow(
        acme_label, kind="tool", name="x",
        ctx={"tool": {"zone": "dev"}},
    ))


# ---------------------------------------------------------------------------
# Round-trip: parse → unparse → parse must preserve compound conditions.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "src",
    [
        'forbid label(pii) flow_to tool(*) '
        'where tool.tenant != "acme" and tool.zone == "prod".',
        'forbid label(pii) flow_to tool(*) '
        'where tool.zone == "prod" or tool.zone == "stg".',
        'forbid label(pii) flow_to tool(*) where not tool.zone == "dev".',
        'forbid label(*) flow_to tool(*) '
        'where (tool.zone == "prod" or tool.zone == "stg") '
        'and tool.tenant == "acme".',
        'forbid label(*) flow_to tool(*) '
        'where label.tenant == "acme" and tool.zone == "prod".',
    ],
)
def test_compound_where_roundtrips(src: str) -> None:
    p1 = parse_policy(src)
    out = unparse_policy(p1)
    p2 = parse_policy(out)
    assert p1.rules[0].condition is not None
    assert p2.rules[0].condition is not None
    assert p2.rules[0].condition.to_dict() == p1.rules[0].condition.to_dict()


# ---------------------------------------------------------------------------
# AST programmatic API.
# ---------------------------------------------------------------------------


def test_cond_expr_from_dict_round_trips_compound() -> None:
    expr: CondExpr = AndCondition(
        lhs=Condition(field="a", op="==", value="x"),
        rhs=OrCondition(
            lhs=Condition(field="b", op=">=", value=5),
            rhs=NotCondition(expr=Condition(field="c", op="!=", value="y")),
        ),
    )
    d = expr.to_dict()
    assert CondExpr.from_dict(d).to_dict() == d


def test_cond_expr_from_dict_atomic_back_compat() -> None:
    # Legacy serialised shape (no ``op`` field at top level — only the
    # leaf's ``op``) must still deserialise to a Condition leaf.
    legacy = {"field": "tool.tenant", "op": "==", "value": "acme"}
    leaf = CondExpr.from_dict(legacy)
    assert isinstance(leaf, Condition)
    assert leaf.field == "tool.tenant" and leaf.op == "==" and leaf.value == "acme"
