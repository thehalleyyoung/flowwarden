"""Tests for `flowwarden trace --summary` and `--json-summary` (Step 133)."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from flowwarden.cli import cmd_trace
from flowwarden.runlog import RunLog


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _write_runlog(tmp_path: Path, events: list[dict]) -> Path:
    log = RunLog(events=events)
    p = tmp_path / "run.jsonl"
    log.write(p)
    return p


def _make_args(runlog: Path, *, summary: bool = False, json_summary: bool = False):
    class _Args:
        pass
    args = _Args()
    args.runlog = str(runlog)
    args.explain = None
    args.summary = summary
    args.json_summary = json_summary
    return args


_VIOLATION_EVENTS = [
    {"event": "run_start", "run_id": "abc", "policy_version": "p@v1"},
    {
        "event": "decision", "step": 1,
        "rule": "forbid label(pii) flow_to tool(send_email)",
        "fired": True, "decision": "FORBID",
    },
    {
        "event": "violation", "step": 1,
        "rule": "forbid label(pii) flow_to tool(send_email)",
        "labels": "pii", "tool": "send_email",
    },
    {"event": "run_end"},
]

_CLEAN_EVENTS = [
    {"event": "run_start", "run_id": "xyz", "policy_version": "p@v2"},
    {
        "event": "decision", "step": 1,
        "rule": "allow label(public) flow_to tool(log)",
        "fired": True, "decision": "ALLOW",
    },
    {"event": "run_end"},
]


# ---------------------------------------------------------------------------
# --summary: human-readable output
# ---------------------------------------------------------------------------

def test_summary_contains_run_id(tmp_path, capsys):
    rl = _write_runlog(tmp_path, _VIOLATION_EVENTS)
    rc = cmd_trace(_make_args(rl, summary=True))
    assert rc == 0
    out, _ = capsys.readouterr()
    assert "abc" in out


def test_summary_contains_policy_version(tmp_path, capsys):
    rl = _write_runlog(tmp_path, _VIOLATION_EVENTS)
    cmd_trace(_make_args(rl, summary=True))
    out, _ = capsys.readouterr()
    assert "p@v1" in out


def test_summary_shows_violation_rule(tmp_path, capsys):
    rl = _write_runlog(tmp_path, _VIOLATION_EVENTS)
    cmd_trace(_make_args(rl, summary=True))
    out, _ = capsys.readouterr()
    assert "forbid label(pii)" in out


def test_summary_shows_violation_count(tmp_path, capsys):
    rl = _write_runlog(tmp_path, _VIOLATION_EVENTS)
    cmd_trace(_make_args(rl, summary=True))
    out, _ = capsys.readouterr()
    assert "1 violation" in out or "violation(s)" in out


def test_summary_clean_run_shows_none(tmp_path, capsys):
    rl = _write_runlog(tmp_path, _CLEAN_EVENTS)
    cmd_trace(_make_args(rl, summary=True))
    out, _ = capsys.readouterr()
    assert "none" in out.lower() or "0 violation" in out.lower()


def test_summary_decision_counts(tmp_path, capsys):
    rl = _write_runlog(tmp_path, _VIOLATION_EVENTS)
    cmd_trace(_make_args(rl, summary=True))
    out, _ = capsys.readouterr()
    assert "FORBID" in out or "forbid" in out.lower()


def test_summary_returns_0(tmp_path):
    rl = _write_runlog(tmp_path, _VIOLATION_EVENTS)
    rc = cmd_trace(_make_args(rl, summary=True))
    assert rc == 0


# ---------------------------------------------------------------------------
# --json-summary: machine-readable output
# ---------------------------------------------------------------------------

def test_json_summary_is_valid_json(tmp_path, capsys):
    rl = _write_runlog(tmp_path, _VIOLATION_EVENTS)
    rc = cmd_trace(_make_args(rl, json_summary=True))
    assert rc == 0
    out, _ = capsys.readouterr()
    parsed = json.loads(out)  # must not raise
    assert isinstance(parsed, dict)


def test_json_summary_run_id(tmp_path, capsys):
    rl = _write_runlog(tmp_path, _VIOLATION_EVENTS)
    cmd_trace(_make_args(rl, json_summary=True))
    out, _ = capsys.readouterr()
    data = json.loads(out)
    assert data["run_id"] == "abc"


def test_json_summary_policy_version(tmp_path, capsys):
    rl = _write_runlog(tmp_path, _VIOLATION_EVENTS)
    cmd_trace(_make_args(rl, json_summary=True))
    out, _ = capsys.readouterr()
    data = json.loads(out)
    assert data["policy_version"] == "p@v1"


def test_json_summary_violation_count(tmp_path, capsys):
    rl = _write_runlog(tmp_path, _VIOLATION_EVENTS)
    cmd_trace(_make_args(rl, json_summary=True))
    out, _ = capsys.readouterr()
    data = json.loads(out)
    assert data["violation_count"] == 1


def test_json_summary_forbid_count(tmp_path, capsys):
    rl = _write_runlog(tmp_path, _VIOLATION_EVENTS)
    cmd_trace(_make_args(rl, json_summary=True))
    out, _ = capsys.readouterr()
    data = json.loads(out)
    assert data["forbid_count"] == 1
    assert data["allow_count"] == 0


def test_json_summary_violations_list(tmp_path, capsys):
    rl = _write_runlog(tmp_path, _VIOLATION_EVENTS)
    cmd_trace(_make_args(rl, json_summary=True))
    out, _ = capsys.readouterr()
    data = json.loads(out)
    assert len(data["violations"]) == 1
    v = data["violations"][0]
    assert v["step"] == 1
    assert "pii" in v["rule"]
    assert v["labels"] == "pii"
    assert v["tool"] == "send_email"


def test_json_summary_clean_run(tmp_path, capsys):
    rl = _write_runlog(tmp_path, _CLEAN_EVENTS)
    cmd_trace(_make_args(rl, json_summary=True))
    out, _ = capsys.readouterr()
    data = json.loads(out)
    assert data["violation_count"] == 0
    assert data["violations"] == []
    assert data["allow_count"] == 1


def test_json_summary_decisions_list(tmp_path, capsys):
    rl = _write_runlog(tmp_path, _VIOLATION_EVENTS)
    cmd_trace(_make_args(rl, json_summary=True))
    out, _ = capsys.readouterr()
    data = json.loads(out)
    assert isinstance(data["decisions"], list)
    assert data["decisions"][0]["decision"] == "FORBID"


# ---------------------------------------------------------------------------
# CLI integration
# ---------------------------------------------------------------------------

def test_cli_trace_summary_flag_exists():
    result = __import__("subprocess").run(
        [sys.executable, "-m", "flowwarden", "trace", "--help"],
        capture_output=True, text=True,
    )
    assert result.returncode == 0
    assert "--summary" in result.stdout
    assert "--json-summary" in result.stdout


# ---------------------------------------------------------------------------
# Golden file: update trace_help.txt
# ---------------------------------------------------------------------------

def test_trace_help_contains_summary_flags():
    import subprocess
    import os

    env = {**os.environ, "COLUMNS": "80"}
    result = subprocess.run(
        [sys.executable, "-m", "flowwarden", "trace", "--help"],
        capture_output=True, text=True, env=env,
    )
    assert "--summary" in result.stdout
    assert "--json-summary" in result.stdout
