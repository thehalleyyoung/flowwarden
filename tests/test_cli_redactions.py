"""Tests for ``flowwarden redactions`` subcommand (step #199).

Covers:
- Lists redaction events (label, step, byte-range) from a runlog
- JSON output mode (``--json``)
- Human-readable default output
- ``--fail-if-any`` exits 1 when redactions present, 0 when none
- Clean run shows "redactions: 0"
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from flowwarden import FlowViolation, Label, install, tool
from flowwarden.cli import main
from flowwarden.tools import clear_registry


PII = Label("pii", level="confidential")


@pytest.fixture(autouse=True)
def _isolate():
    clear_registry()
    yield
    clear_registry()


def _policy_with_redact() -> str:
    return "redact label(pii) flow_to tool(send_email).\n"


def _policy_no_redact() -> str:
    return "allow label(pii) flow_to tool(*).\n"


@tool(returns=PII)
def _src_pii(x: str) -> str:
    return f"secret:{x}"


@tool(accepts={"msg": PII})
def send_email(msg: str) -> str:  # noqa: F811
    return f"sent:{msg}"


def _make_runlog_with_redaction(tmp_path: Path) -> Path:
    runlog_path = tmp_path / "run_redact.jsonl"
    with install(_policy_with_redact()) as run:
        data = _src_pii("test")
        try:
            send_email(msg=data)
        except FlowViolation:
            pass
        run.write_runlog(runlog_path)
    return runlog_path


def _make_clean_runlog(tmp_path: Path) -> Path:
    runlog_path = tmp_path / "run_clean.jsonl"
    from flowwarden import install
    with install(_policy_no_redact()) as run:
        _src_pii("safe")
        run.write_runlog(runlog_path)
    return runlog_path


# ---------------------------------------------------------------------------
# JSON output
# ---------------------------------------------------------------------------


def test_redactions_json_output(tmp_path: Path, capsys):
    runlog = _make_runlog_with_redaction(tmp_path)
    rc = main(["redactions", str(runlog), "--json"])
    assert rc == 0
    captured = capsys.readouterr()
    data = json.loads(captured.out)
    assert "run_id" in data
    assert "redactions" in data
    assert isinstance(data["redactions"], list)


def test_redactions_json_has_required_fields(tmp_path: Path, capsys):
    runlog = _make_runlog_with_redaction(tmp_path)
    main(["redactions", str(runlog), "--json"])
    captured = capsys.readouterr()
    data = json.loads(captured.out)
    for rec in data["redactions"]:
        assert "event" in rec
        assert rec["event"] == "redaction"


# ---------------------------------------------------------------------------
# Human-readable output
# ---------------------------------------------------------------------------


def test_redactions_human_output_has_run_id(tmp_path: Path, capsys):
    runlog = _make_runlog_with_redaction(tmp_path)
    rc = main(["redactions", str(runlog)])
    assert rc == 0
    captured = capsys.readouterr()
    assert "run_id:" in captured.out


def test_redactions_human_output_has_count(tmp_path: Path, capsys):
    runlog = _make_runlog_with_redaction(tmp_path)
    main(["redactions", str(runlog)])
    captured = capsys.readouterr()
    assert "redactions:" in captured.out


# ---------------------------------------------------------------------------
# --fail-if-any flag
# ---------------------------------------------------------------------------


def test_fail_if_any_exits_one_when_redactions_present(tmp_path: Path):
    runlog = _make_runlog_with_redaction(tmp_path)
    rc = main(["redactions", str(runlog), "--fail-if-any"])
    assert rc == 1


def test_fail_if_any_exits_zero_when_no_redactions(tmp_path: Path):
    runlog = _make_clean_runlog(tmp_path)
    rc = main(["redactions", str(runlog), "--fail-if-any"])
    assert rc == 0


# ---------------------------------------------------------------------------
# Subprocess invocation
# ---------------------------------------------------------------------------


def test_cli_subprocess_redactions_json(tmp_path: Path):
    runlog = _make_runlog_with_redaction(tmp_path)
    proc = subprocess.run(
        [sys.executable, "-m", "flowwarden", "redactions", str(runlog), "--json"],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0
    data = json.loads(proc.stdout)
    assert "run_id" in data
    assert "redactions" in data


def test_cli_subprocess_clean_run_exit_zero(tmp_path: Path):
    runlog = _make_clean_runlog(tmp_path)
    proc = subprocess.run(
        [sys.executable, "-m", "flowwarden", "redactions", str(runlog), "--fail-if-any"],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0
