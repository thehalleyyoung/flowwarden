"""Tests for `flowwarden policy diff` subcommand.

Step 208: Add flowwarden policy diff OLD.fw NEW.fw subcommand.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from flowwarden.cli import main


POLICY_BASE = """\
forbid label(pii) flow_to tool(send_email).
allow label(public) flow_to tool(log_event).
"""

POLICY_SAME = """\
forbid label(pii) flow_to tool(send_email).
allow label(public) flow_to tool(log_event).
"""

POLICY_ADDED = """\
forbid label(pii) flow_to tool(send_email).
allow label(public) flow_to tool(log_event).
forbid label(secret) flow_to tool(external_api).
"""

POLICY_REMOVED = """\
allow label(public) flow_to tool(log_event).
"""

POLICY_CHANGED = """\
forbid label(pii) flow_to tool(send_email).
forbid label(secret) flow_to tool(log_event).
"""


def _write(tmp_path: Path, name: str, content: str) -> Path:
    p = tmp_path / name
    p.write_text(content, encoding="utf-8")
    return p


# ---------------------------------------------------------------------------
# Basic diffing
# ---------------------------------------------------------------------------

def test_policy_diff_identical_exits_0(tmp_path, capsys):
    old = _write(tmp_path, "old.fw", POLICY_BASE)
    new = _write(tmp_path, "new.fw", POLICY_SAME)
    rc = main(["policy", "diff", str(old), str(new)])
    assert rc == 0


def test_policy_diff_identical_prints_no_diff(tmp_path, capsys):
    old = _write(tmp_path, "old.fw", POLICY_BASE)
    new = _write(tmp_path, "new.fw", POLICY_SAME)
    main(["policy", "diff", str(old), str(new)])
    out = capsys.readouterr().out
    assert "No differences" in out


def test_policy_diff_added_rule_exits_1(tmp_path):
    old = _write(tmp_path, "old.fw", POLICY_BASE)
    new = _write(tmp_path, "new.fw", POLICY_ADDED)
    rc = main(["policy", "diff", str(old), str(new)])
    assert rc == 1


def test_policy_diff_added_rule_shows_plus(tmp_path, capsys):
    old = _write(tmp_path, "old.fw", POLICY_BASE)
    new = _write(tmp_path, "new.fw", POLICY_ADDED)
    main(["policy", "diff", str(old), str(new)])
    out = capsys.readouterr().out
    assert any(line.startswith("+") for line in out.splitlines())


def test_policy_diff_removed_rule_exits_1(tmp_path):
    old = _write(tmp_path, "old.fw", POLICY_BASE)
    new = _write(tmp_path, "new.fw", POLICY_REMOVED)
    rc = main(["policy", "diff", str(old), str(new)])
    assert rc == 1


def test_policy_diff_removed_rule_shows_minus(tmp_path, capsys):
    old = _write(tmp_path, "old.fw", POLICY_BASE)
    new = _write(tmp_path, "new.fw", POLICY_REMOVED)
    main(["policy", "diff", str(old), str(new)])
    out = capsys.readouterr().out
    assert any(line.startswith("-") for line in out.splitlines())


def test_policy_diff_changed_shows_minus_and_plus(tmp_path, capsys):
    old = _write(tmp_path, "old.fw", POLICY_BASE)
    new = _write(tmp_path, "new.fw", POLICY_CHANGED)
    main(["policy", "diff", str(old), str(new)])
    out = capsys.readouterr().out
    lines = out.splitlines()
    assert any(l.startswith("+") for l in lines)
    assert any(l.startswith("-") for l in lines)


# ---------------------------------------------------------------------------
# --json flag
# ---------------------------------------------------------------------------

def test_policy_diff_json_identical(tmp_path, capsys):
    old = _write(tmp_path, "old.fw", POLICY_BASE)
    new = _write(tmp_path, "new.fw", POLICY_SAME)
    main(["policy", "diff", str(old), str(new), "--json"])
    # No JSON output on identical → exits 0


def test_policy_diff_json_added(tmp_path, capsys):
    old = _write(tmp_path, "old.fw", POLICY_BASE)
    new = _write(tmp_path, "new.fw", POLICY_ADDED)
    main(["policy", "diff", str(old), str(new), "--json"])
    out = capsys.readouterr().out
    payload = json.loads(out)
    assert isinstance(payload["added"], list)
    assert isinstance(payload["removed"], list)
    assert len(payload["added"]) == 1
    assert len(payload["removed"]) == 0


def test_policy_diff_json_removed(tmp_path, capsys):
    old = _write(tmp_path, "old.fw", POLICY_BASE)
    new = _write(tmp_path, "new.fw", POLICY_REMOVED)
    main(["policy", "diff", str(old), str(new), "--json"])
    out = capsys.readouterr().out
    payload = json.loads(out)
    assert len(payload["removed"]) == 1


# ---------------------------------------------------------------------------
# --quiet flag
# ---------------------------------------------------------------------------

def test_policy_diff_quiet_suppresses_no_diff_message(tmp_path, capsys):
    old = _write(tmp_path, "old.fw", POLICY_BASE)
    new = _write(tmp_path, "new.fw", POLICY_SAME)
    main(["policy", "diff", str(old), str(new), "--quiet"])
    out = capsys.readouterr().out
    assert "No differences" not in out


# ---------------------------------------------------------------------------
# Error handling
# ---------------------------------------------------------------------------

def test_policy_diff_missing_old_file_exits_2(tmp_path):
    new = _write(tmp_path, "new.fw", POLICY_BASE)
    rc = main(["policy", "diff", str(tmp_path / "nonexistent.fw"), str(new)])
    assert rc == 2


def test_policy_diff_missing_new_file_exits_2(tmp_path):
    old = _write(tmp_path, "old.fw", POLICY_BASE)
    rc = main(["policy", "diff", str(old), str(tmp_path / "nonexistent.fw")])
    assert rc == 2


def test_policy_diff_invalid_policy_exits_nonzero(tmp_path):
    old = _write(tmp_path, "old.fw", POLICY_BASE)
    bad = _write(tmp_path, "bad.fw", "THIS IS NOT VALID POLICY SYNTAX @#$%")
    rc = main(["policy", "diff", str(old), str(bad)])
    assert rc != 0
