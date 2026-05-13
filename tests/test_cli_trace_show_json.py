"""Tests for `flowwarden trace --format json` — step 245."""
from __future__ import annotations

import io
import json
import sys
from pathlib import Path

import pytest

from flowwarden.cli import main
from flowwarden.runlog import RunLog


@pytest.fixture()
def runlog_file(tmp_path):
    log = RunLog()
    log.append(event="run_start", run_id="r1")
    log.append(event="tool_call", step=1, node_id="t1", name="fetch",
                labels_in=[], labels_out=["pii"], policy_decision="ALLOW")
    log.append(event="run_end", run_id="r1")
    p = tmp_path / "run.jsonl"
    log.write(p)
    return p


def test_format_json_returns_0(runlog_file, capsys):
    rc = main(["trace", str(runlog_file), "--format", "json"])
    assert rc == 0


def test_format_json_is_valid_json(runlog_file, capsys):
    main(["trace", str(runlog_file), "--format", "json"])
    out = capsys.readouterr().out
    parsed = json.loads(out)
    assert isinstance(parsed, list)


def test_format_json_contains_all_events(runlog_file, capsys):
    main(["trace", str(runlog_file), "--format", "json"])
    out = capsys.readouterr().out
    events = json.loads(out)
    event_names = [e["event"] for e in events]
    assert "run_start" in event_names
    assert "tool_call" in event_names
    assert "run_end" in event_names


def test_format_json_has_correct_event_count(runlog_file, capsys):
    main(["trace", str(runlog_file), "--format", "json"])
    out = capsys.readouterr().out
    events = json.loads(out)
    assert len(events) == 3


def test_format_text_still_works(runlog_file, capsys):
    rc = main(["trace", str(runlog_file), "--format", "text"])
    assert rc == 0


def test_format_json_in_help():
    buf = io.StringIO()
    old = sys.stdout
    sys.stdout = buf
    try:
        main(["trace", "--help"])
    except SystemExit:
        pass
    finally:
        sys.stdout = old
    assert "--format" in buf.getvalue()
    assert "json" in buf.getvalue()
