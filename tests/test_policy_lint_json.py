"""Tests for `flowwarden policy lint --format json` (step 210).

Verifies that machine-readable JSON lint output has the required shape:
{file, line, col, message, severity, code}.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from flowwarden.cli import main


POLICY_CLEAN = "forbid label(pii) flow_to tool(send_email).\n"
POLICY_DUPLICATE = (
    "forbid label(pii) flow_to tool(send_email).\n"
    "forbid label(pii) flow_to tool(send_email).\n"
)


def _write(tmp_path: Path, name: str, content: str) -> Path:
    p = tmp_path / name
    p.write_text(content, encoding="utf-8")
    return p


# ---------------------------------------------------------------------------
# JSON format: clean policy
# ---------------------------------------------------------------------------

def test_lint_json_clean_policy_exits_0(tmp_path):
    fw = _write(tmp_path, "clean.fw", POLICY_CLEAN)
    rc = main(["policy", "lint", "--format", "json", str(fw)])
    assert rc == 0


def test_lint_json_clean_policy_emits_empty_array(tmp_path, capsys):
    fw = _write(tmp_path, "clean.fw", POLICY_CLEAN)
    main(["policy", "lint", "--format", "json", str(fw)])
    out = capsys.readouterr().out
    parsed = json.loads(out)
    assert parsed == []


# ---------------------------------------------------------------------------
# JSON format: policy with findings
# ---------------------------------------------------------------------------

def test_lint_json_duplicate_policy_emits_finding(tmp_path, capsys):
    fw = _write(tmp_path, "dup.fw", POLICY_DUPLICATE)
    main(["policy", "lint", "--format", "json", str(fw)])
    out = capsys.readouterr().out
    findings = json.loads(out)
    assert len(findings) >= 1


def test_lint_json_finding_has_required_keys(tmp_path, capsys):
    fw = _write(tmp_path, "dup.fw", POLICY_DUPLICATE)
    main(["policy", "lint", "--format", "json", str(fw)])
    out = capsys.readouterr().out
    findings = json.loads(out)
    f = findings[0]
    for key in ("file", "line", "col", "message", "severity", "code"):
        assert key in f, f"Missing key {key!r} in finding"


def test_lint_json_finding_file_is_the_input_path(tmp_path, capsys):
    fw = _write(tmp_path, "dup.fw", POLICY_DUPLICATE)
    main(["policy", "lint", "--format", "json", str(fw)])
    out = capsys.readouterr().out
    findings = json.loads(out)
    assert findings[0]["file"] == str(fw)


def test_lint_json_finding_line_is_int(tmp_path, capsys):
    fw = _write(tmp_path, "dup.fw", POLICY_DUPLICATE)
    main(["policy", "lint", "--format", "json", str(fw)])
    out = capsys.readouterr().out
    findings = json.loads(out)
    assert isinstance(findings[0]["line"], int)


def test_lint_json_finding_severity_is_string(tmp_path, capsys):
    fw = _write(tmp_path, "dup.fw", POLICY_DUPLICATE)
    main(["policy", "lint", "--format", "json", str(fw)])
    out = capsys.readouterr().out
    findings = json.loads(out)
    assert isinstance(findings[0]["severity"], str)


def test_lint_json_finding_code_is_string(tmp_path, capsys):
    fw = _write(tmp_path, "dup.fw", POLICY_DUPLICATE)
    main(["policy", "lint", "--format", "json", str(fw)])
    out = capsys.readouterr().out
    findings = json.loads(out)
    assert isinstance(findings[0]["code"], str)


# ---------------------------------------------------------------------------
# Text format (default) still works
# ---------------------------------------------------------------------------

def test_lint_text_default_clean_policy(tmp_path, capsys):
    fw = _write(tmp_path, "clean.fw", POLICY_CLEAN)
    rc = main(["policy", "lint", str(fw)])
    assert rc == 0
    out = capsys.readouterr().out
    assert "OK:" in out


def test_lint_text_format_explicit_clean(tmp_path, capsys):
    fw = _write(tmp_path, "clean.fw", POLICY_CLEAN)
    rc = main(["policy", "lint", "--format", "text", str(fw)])
    assert rc == 0
    out = capsys.readouterr().out
    assert "OK:" in out


# ---------------------------------------------------------------------------
# --strict combined with --format json
# ---------------------------------------------------------------------------

def test_lint_json_strict_with_findings_exits_1(tmp_path):
    fw = _write(tmp_path, "dup.fw", POLICY_DUPLICATE)
    rc = main(["policy", "lint", "--format", "json", "--strict", str(fw)])
    assert rc == 1


def test_lint_json_strict_clean_policy_exits_0(tmp_path):
    fw = _write(tmp_path, "clean.fw", POLICY_CLEAN)
    rc = main(["policy", "lint", "--format", "json", "--strict", str(fw)])
    assert rc == 0
