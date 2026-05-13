"""Verify policy AST nodes are fully typed @dataclass(frozen=True) — step 45."""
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
    TemporalRule,
    parse_policy,
)


AST_NODE_TYPES = [
    AtomLabel, NotExpr, AndExpr, OrExpr,
    SinkPredicate, Condition, PropagateExpr,
    Rule, EventPredicate, TemporalRule, ConfigEntry,
    Policy,
]


@pytest.mark.parametrize("cls", AST_NODE_TYPES)
def test_ast_node_is_frozen_dataclass(cls: type) -> None:
    assert dataclasses.is_dataclass(cls), f"{cls.__name__} must be a dataclass"
    params = cls.__dataclass_params__  # type: ignore[attr-defined]
    assert params.frozen is True, f"{cls.__name__} must be frozen=True"


def test_atom_label_field_assignment_is_rejected() -> None:
    a = AtomLabel(name="pii", attrs={})
    with pytest.raises(dataclasses.FrozenInstanceError):
        a.name = "phi"  # type: ignore[misc]


def test_rule_field_assignment_is_rejected() -> None:
    rule = Rule(
        kind="forbid",
        label=AtomLabel(name="pii"),
        sink=SinkPredicate(kind="tool", pattern="*"),
    )
    with pytest.raises(dataclasses.FrozenInstanceError):
        rule.line = 99  # type: ignore[misc]
    with pytest.raises(dataclasses.FrozenInstanceError):
        rule.raw = "x"  # type: ignore[misc]


def test_dataclasses_replace_evolves_rule_metadata() -> None:
    rule = Rule(
        kind="forbid",
        label=AtomLabel(name="pii"),
        sink=SinkPredicate(kind="tool", pattern="*"),
    )
    evolved = dataclasses.replace(rule, line=42, raw="forbid label(pii) flow_to tool(*)")
    assert evolved.line == 42
    assert evolved.raw.startswith("forbid")
    assert rule.line == 0  # original untouched


def test_parsed_policy_is_frozen_with_populated_metadata() -> None:
    src = "forbid label(pii) flow_to tool(send_email).\n"
    pol = parse_policy(src)
    assert isinstance(pol, Policy)
    assert pol.rules
    rule = pol.rules[0]
    assert rule.line >= 1
    assert rule.raw.startswith("forbid")
    with pytest.raises(dataclasses.FrozenInstanceError):
        pol.version = "v999"  # type: ignore[misc]


def test_policy_from_dict_round_trip() -> None:
    src = (
        "forbid label(pii) flow_to tool(send_email).\n"
        "config embedding_theta = 0.7.\n"
    )
    pol = parse_policy(src)
    rebuilt = Policy.from_dict(pol.to_dict())
    assert isinstance(rebuilt, Policy)
    assert len(rebuilt.rules) == len(pol.rules)
    assert rebuilt.config[0].key == "embedding_theta"
