"""Tests for step 43: Lark grammar at ``grammar/policy.lark`` is the
canonical parser path.

The 100-step roadmap (``docs/100_STEPS.md`` §43) requires that the
Policy DSL parser be driven by a committed Lark grammar file and not
by an ad-hoc regex tokenizer + recursive-descent parser. These tests
pin that contract so a future refactor cannot silently regress the
"grammar lives in a real file" property.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from flowwarden import policy as policy_mod
from flowwarden.policy import parse_policy


REPO_ROOT = Path(__file__).resolve().parent.parent


def test_grammar_file_is_committed():
    """The canonical grammar must live at ``grammar/policy.lark``."""
    grammar = REPO_ROOT / "grammar" / "policy.lark"
    assert grammar.is_file(), f"missing grammar file: {grammar}"
    body = grammar.read_text(encoding="utf-8")
    # Sanity checks on the grammar's surface syntax.
    assert "start:" in body
    assert "flow_rule:" in body
    assert "label_expr" in body
    assert "sink_pred" in body
    assert "require_rule" in body
    assert "config_rule" in body


def test_lark_parser_module_is_importable():
    from flowwarden import policy_lark
    assert hasattr(policy_lark, "parse_policy_lark")


def test_parse_policy_uses_lark_path_by_default():
    """``parse_policy`` should route through ``parse_policy_lark`` when
    the module is loaded under its canonical name (which it always is
    in production)."""
    from flowwarden import policy_lark
    calls: list[str] = []
    original = policy_lark.parse_policy_lark

    def spy(source):
        calls.append(source)
        return original(source)

    policy_lark.parse_policy_lark = spy  # type: ignore[assignment]
    try:
        parse_policy("forbid label(pii) flow_to tool(send_email).\n")
    finally:
        policy_lark.parse_policy_lark = original  # type: ignore[assignment]
    assert len(calls) == 1


def test_parser_handles_full_starter_ruleset():
    starter = REPO_ROOT / "flowwarden" / "policies" / "starter.fw"
    pol = parse_policy(starter.read_text(encoding="utf-8"))
    # Starter has 20 explicit forbid/allow/redact/require rules + 2 config.
    assert len(pol.rules) >= 18
    assert any(c.key == "embedding_theta" for c in pol.config)


def test_parser_handles_complex_label_expr_and_propagate():
    src = (
        "forbid (label(pii) or label(secret)) and not label(public) "
        "flow_to tool(send_email) where tool.tenant != \"acme\".\n"
        "allow label(pii) flow_to tool(rewrite) if propagate(label=pii) to_output.\n"
    )
    pol = parse_policy(src)
    assert len(pol.rules) == 2
    assert pol.rules[0].condition is not None
    assert pol.rules[1].propagate is not None
    assert pol.rules[1].propagate.to_output is True


def test_parser_handles_require_temporal_and_attestation():
    src = (
        "require authority_check before tool(send_*) when tool(login) preceded.\n"
        "require attestation(signed=true) at sink(audit).\n"
        "require provenance_coverage(0.80) at sink(audit).\n"
    )
    pol = parse_policy(src)
    assert len(pol.temporal_rules) == 1
    assert pol.temporal_rules[0].when_preceded is not None
    assert any(r.requirement == "attestation_signed" for r in pol.rules)
    assert any(r.requirement == "provenance_coverage" for r in pol.rules)


def test_parse_policy_raises_policy_syntax_error_on_garbage():
    with pytest.raises(policy_mod.PolicySyntaxError) as exc:
        parse_policy("allow label(pii) flowto tool(x).\n")
    rendered = str(exc.value)
    assert "flow_to" in rendered
