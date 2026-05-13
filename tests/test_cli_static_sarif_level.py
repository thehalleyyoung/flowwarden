"""Tests for `flowwarden static --sarif-level` — step 230."""
from __future__ import annotations

import io
import json
import sys
from pathlib import Path

import pytest

from flowwarden.cli import main

_FIXTURES = Path(__file__).parent / "fixtures"
_AGENT_APP = _FIXTURES / "agent_app.py"


@pytest.fixture()
def tool_dir(tmp_path):
    (tmp_path / "agent.py").write_text(_AGENT_APP.read_text())
    return tmp_path


@pytest.fixture()
def policy_file(tmp_path):
    p = tmp_path / "policy.fw"
    p.write_text("forbid label(pii) flow_to tool(send_email).\n")
    return p


def _run_static_sarif(tool_dir, policy_file, sarif_out, level=None):
    argv = ["static", str(tool_dir), "--policy", str(policy_file), "--sarif", str(sarif_out)]
    if level:
        argv += ["--sarif-level", level]
    return main(argv)


def _violation_results(sarif):
    return [r for r in sarif["runs"][0]["results"] if r.get("ruleId") in ("FW0010", "FW0011")]


def test_default_level_is_error(tool_dir, policy_file, tmp_path):
    out = tmp_path / "report.sarif"
    _run_static_sarif(tool_dir, policy_file, out)
    sarif = json.loads(out.read_text())
    violations = _violation_results(sarif)
    assert violations, "expected at least one violation in the SARIF"
    assert all(r["level"] == "error" for r in violations)


def test_sarif_level_warning(tool_dir, policy_file, tmp_path):
    out = tmp_path / "report.sarif"
    _run_static_sarif(tool_dir, policy_file, out, level="warning")
    sarif = json.loads(out.read_text())
    violations = _violation_results(sarif)
    assert violations, "expected at least one violation"
    assert all(r["level"] == "warning" for r in violations)


def test_sarif_level_note(tool_dir, policy_file, tmp_path):
    out = tmp_path / "report.sarif"
    _run_static_sarif(tool_dir, policy_file, out, level="note")
    sarif = json.loads(out.read_text())
    violations = _violation_results(sarif)
    assert violations, "expected at least one violation"
    assert all(r["level"] == "note" for r in violations)


def test_sarif_level_does_not_affect_tool_notes(tool_dir, policy_file, tmp_path):
    out = tmp_path / "report.sarif"
    _run_static_sarif(tool_dir, policy_file, out, level="error")
    sarif = json.loads(out.read_text())
    tool_results = [r for r in sarif["runs"][0]["results"] if r.get("ruleId") == "FW0001"]
    assert all(r["level"] == "note" for r in tool_results)


def test_invalid_sarif_level_rejected(tool_dir):
    try:
        rc = main(["static", str(tool_dir), "--sarif-level", "critical"])
    except SystemExit as e:
        rc = e.code
    assert rc != 0


def test_sarif_level_in_help():
    buf = io.StringIO()
    old = sys.stdout
    sys.stdout = buf
    try:
        main(["static", "--help"])
    except SystemExit:
        pass
    finally:
        sys.stdout = old
    assert "--sarif-level" in buf.getvalue()
