"""Tests for `flowwarden policy lint --strict-imports` — step 244."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

from flowwarden import tool
from flowwarden.cli import main
from flowwarden.tools import clear_registry


POLICY_REGISTERED = "forbid label(pii) flow_to tool(my_sink).\n"
POLICY_UNREGISTERED = "forbid label(pii) flow_to tool(nonexistent_tool).\n"
POLICY_WILDCARD = "forbid label(pii) flow_to tool(*).\n"


@pytest.fixture(autouse=True)
def clean_registry():
    """Clear tool registry before each test to avoid cross-test pollution."""
    clear_registry()
    yield
    clear_registry()


def _register_sink():
    @tool(accepts={"data": "external"})
    def my_sink(data): return None
    return my_sink


def test_strict_imports_pass_when_registered(tmp_path):
    _register_sink()
    p = tmp_path / "policy.fw"
    p.write_text(POLICY_REGISTERED)
    rc = main(["policy", "lint", str(p), "--strict-imports"])
    assert rc == 0


def test_strict_imports_fail_when_not_registered(tmp_path):
    p = tmp_path / "policy.fw"
    p.write_text(POLICY_UNREGISTERED)
    rc = main(["policy", "lint", str(p), "--strict-imports"])
    assert rc == 1


def test_strict_imports_no_flag_does_not_fail(tmp_path):
    p = tmp_path / "policy.fw"
    p.write_text(POLICY_UNREGISTERED)
    rc = main(["policy", "lint", str(p)])
    assert rc == 0


def test_strict_imports_wildcard_not_checked(tmp_path):
    """tool(*) is a wildcard — cannot statically resolve."""
    p = tmp_path / "policy.fw"
    p.write_text(POLICY_WILDCARD)
    rc = main(["policy", "lint", str(p), "--strict-imports"])
    assert rc == 0


def test_strict_imports_json_output_includes_finding(tmp_path, capsys):
    p = tmp_path / "policy.fw"
    p.write_text(POLICY_UNREGISTERED)
    main(["policy", "lint", str(p), "--strict-imports", "--format", "json"])
    import json
    out = json.loads(capsys.readouterr().out)
    codes = [f["code"] for f in out]
    assert "E099" in codes


def test_strict_imports_text_output_shows_message(tmp_path, capsys):
    p = tmp_path / "policy.fw"
    p.write_text(POLICY_UNREGISTERED)
    main(["policy", "lint", str(p), "--strict-imports"])
    # Error message should appear in stdout or stderr
    captured = capsys.readouterr()
    assert "nonexistent_tool" in captured.out or "nonexistent_tool" in captured.err
