"""Tests for ``flowwarden.policy_lint`` (100_STEPS step #47)."""
from __future__ import annotations

import pytest

from flowwarden import parse_policy
from flowwarden.policy_lint import (
    KNOWN_CONFIG_KEYS,
    LintFinding,
    lint,
)


def _codes(findings: list[LintFinding]) -> list[str]:
    return [f.code for f in findings]


def test_clean_policy_yields_no_findings():
    pol = parse_policy(
        "forbid label(pii) flow_to tool(send_email).\n"
        "allow label(public) flow_to tool(*).\n"
        "config embedding_theta = 0.78.\n"
    )
    assert lint(pol) == []


def test_unknown_config_key_w001():
    pol = parse_policy("config nonsense = 0.5.\n")
    findings = lint(pol)
    assert _codes(findings) == ["W001"]
    assert "nonsense" in findings[0].message
    assert "embedding_theta" in KNOWN_CONFIG_KEYS


def test_duplicate_rule_w002():
    pol = parse_policy(
        "forbid label(pii) flow_to tool(send_email).\n"
        "forbid label(pii) flow_to tool(send_email).\n"
    )
    findings = lint(pol)
    assert "W002" in _codes(findings)
    dup = next(f for f in findings if f.code == "W002")
    assert dup.line == 2
    assert "line 1" in dup.message


def test_shadowed_rule_w003_broader_sink():
    pol = parse_policy(
        "forbid label(pii) flow_to tool(*).\n"
        "forbid label(pii) flow_to tool(send_email).\n"
    )
    findings = lint(pol)
    assert "W003" in _codes(findings)
    sh = next(f for f in findings if f.code == "W003")
    assert sh.line == 2


def test_shadowed_rule_w003_broader_label():
    pol = parse_policy(
        "forbid label(pii) flow_to tool(send_email).\n"
        "forbid label(pii) and label(secret) flow_to tool(send_email).\n"
    )
    findings = lint(pol)
    assert "W003" in _codes(findings)


def test_unreachable_allow_w004_same_scope():
    pol = parse_policy(
        "forbid label(pii) flow_to tool(send_email).\n"
        "allow  label(pii) flow_to tool(send_email).\n"
    )
    findings = lint(pol)
    assert "W004" in _codes(findings)
    bad = next(f for f in findings if f.code == "W004")
    assert bad.line == 2


def test_unreachable_allow_w004_broader_forbid():
    pol = parse_policy(
        "forbid label(pii) flow_to tool(*).\n"
        "allow  label(pii) and label(approved) flow_to tool(send_email).\n"
    )
    findings = lint(pol)
    assert "W004" in _codes(findings)


def test_allow_with_condition_not_reported_when_forbid_unconditional():
    # A conditional forbid does not always co-fire, but in this case
    # the forbid IS unconditional and broader, so the allow IS dead.
    pol = parse_policy(
        "forbid label(pii) flow_to tool(*).\n"
        "allow  label(pii) flow_to tool(send_email) where tool.tenant == \"a\".\n"
    )
    findings = lint(pol)
    assert "W004" in _codes(findings)


def test_allow_safe_when_forbid_has_condition():
    pol = parse_policy(
        "forbid label(pii) flow_to tool(*) where tool.tenant == \"a\".\n"
        "allow  label(pii) flow_to tool(send_email).\n"
    )
    # Forbid is conditional, so allow may be reachable when condition
    # doesn't hold; we must NOT flag W004.
    findings = lint(pol)
    assert "W004" not in _codes(findings)


def test_unused_propagate_label_w005():
    pol = parse_policy(
        "allow label(pii) flow_to tool(send_email) "
        "if propagate(label=secret).\n"
    )
    findings = lint(pol)
    assert "W005" in _codes(findings)
    msg = next(f for f in findings if f.code == "W005").message
    assert "secret" in msg


def test_used_propagate_label_no_w005():
    pol = parse_policy(
        "allow label(pii) flow_to tool(send_email) "
        "if propagate(label=pii).\n"
    )
    findings = lint(pol)
    assert "W005" not in _codes(findings)


def test_findings_sorted_by_line():
    pol = parse_policy(
        "forbid label(pii) flow_to tool(*).\n"
        "forbid label(pii) flow_to tool(send_email).\n"
        "allow  label(pii) flow_to tool(send_email).\n"
        "config nonsense = 0.5.\n"
    )
    findings = lint(pol)
    lines = [f.line for f in findings]
    assert lines == sorted(lines)


def test_or_expression_not_falsely_shadowed():
    # Disjunctive rule should not be marked as shadowing a conjunctive
    # one, since OR can match labelsets the AND would not.
    pol = parse_policy(
        "forbid label(pii) or label(secret) flow_to tool(send_email).\n"
        "forbid label(pii) and label(secret) flow_to tool(send_email).\n"
    )
    findings = lint(pol)
    assert "W003" not in _codes(findings)


def test_starter_policy_is_clean_or_warns_only():
    """The bundled starter policy should not trigger any error-level
    findings. Warnings are tolerated but recorded for visibility."""
    from flowwarden import load_starter_policy
    findings = lint(load_starter_policy())
    # All findings must be warnings/info, never silently rejected.
    assert all(f.severity in {"warning", "info"} for f in findings)


def test_cli_strict_flag(tmp_path, capsys):
    from flowwarden.cli import main
    p = tmp_path / "p.fw"
    p.write_text(
        "forbid label(pii) flow_to tool(*).\n"
        "allow  label(pii) flow_to tool(send_email).\n"
    )
    rc = main(["policy", "lint", str(p)])
    assert rc == 0  # default: warnings don't fail
    rc = main(["policy", "lint", "--strict", str(p)])
    assert rc == 1
    out = capsys.readouterr().out
    assert "W004" in out


def test_cli_clean_policy_no_findings(tmp_path, capsys):
    from flowwarden.cli import main
    p = tmp_path / "p.fw"
    p.write_text("forbid label(pii) flow_to tool(send_email).\n")
    rc = main(["policy", "lint", str(p)])
    assert rc == 0
    out = capsys.readouterr().out
    assert "OK: 1 rule" in out
    assert "lint finding" not in out
