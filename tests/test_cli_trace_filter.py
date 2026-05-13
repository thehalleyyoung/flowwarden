"""Tests for `flowwarden trace-filter --tool --decision` — step 237."""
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
    log.append(event="tool_call", step=1, node_id="t1", name="get_data",
                labels_in=[], labels_out=["pii"], policy_decision="ALLOW")
    log.append(event="tool_call", step=2, node_id="t2", name="send_email",
                labels_in=["pii"], labels_out=[], policy_decision="FORBID")
    log.append(event="tool_call", step=3, node_id="t3", name="log_event",
                labels_in=[], labels_out=[], policy_decision="ALLOW")
    log.append(event="run_end", run_id="r1")
    p = tmp_path / "run.jsonl"
    log.write(p)
    return p


def test_filter_by_tool_name(runlog_file, tmp_path, capsys):
    out = tmp_path / "filtered.jsonl"
    rc = main(["trace-filter", str(runlog_file), "--tool", "send_email", "--output", str(out)])
    assert rc == 0
    lines = [l for l in out.read_text().splitlines() if l.strip()]
    tool_calls = [json.loads(l) for l in lines if json.loads(l).get("event") == "tool_call"]
    assert len(tool_calls) == 1
    assert tool_calls[0]["name"] == "send_email"


def test_filter_by_decision_forbid(runlog_file, tmp_path):
    out = tmp_path / "filtered.jsonl"
    main(["trace-filter", str(runlog_file), "--decision", "FORBID", "--output", str(out)])
    lines = [l for l in out.read_text().splitlines() if l.strip()]
    tool_calls = [json.loads(l) for l in lines if json.loads(l).get("event") == "tool_call"]
    assert len(tool_calls) == 1
    assert tool_calls[0]["policy_decision"] == "FORBID"


def test_filter_by_decision_allow(runlog_file, tmp_path):
    out = tmp_path / "filtered.jsonl"
    main(["trace-filter", str(runlog_file), "--decision", "ALLOW", "--output", str(out)])
    lines = [l for l in out.read_text().splitlines() if l.strip()]
    tool_calls = [json.loads(l) for l in lines if json.loads(l).get("event") == "tool_call"]
    assert all(t["policy_decision"] == "ALLOW" for t in tool_calls)
    assert len(tool_calls) == 2


def test_filter_by_tool_glob(runlog_file, tmp_path):
    out = tmp_path / "filtered.jsonl"
    main(["trace-filter", str(runlog_file), "--tool", "log_*", "--output", str(out)])
    lines = [l for l in out.read_text().splitlines() if l.strip()]
    tool_calls = [json.loads(l) for l in lines if json.loads(l).get("event") == "tool_call"]
    assert len(tool_calls) == 1
    assert tool_calls[0]["name"] == "log_event"


def test_filter_no_flags_passes_all(runlog_file, tmp_path):
    out = tmp_path / "filtered.jsonl"
    main(["trace-filter", str(runlog_file), "--output", str(out)])
    lines = [l for l in out.read_text().splitlines() if l.strip()]
    assert len(lines) == 5  # run_start + 3 tool_calls + run_end


def test_filter_stdout(runlog_file, capsys):
    rc = main(["trace-filter", str(runlog_file), "--tool", "send_email"])
    assert rc == 0
    out = capsys.readouterr().out
    events = [json.loads(l) for l in out.splitlines() if l.strip()]
    assert any(e.get("name") == "send_email" for e in events)


def test_filter_nonexistent_file(capsys):
    rc = main(["trace-filter", "/nonexistent/run.jsonl"])
    assert rc == 2


def test_filter_in_help():
    buf = io.StringIO()
    old = sys.stdout
    sys.stdout = buf
    try:
        main(["trace-filter", "--help"])
    except SystemExit:
        pass
    finally:
        sys.stdout = old
    text = buf.getvalue()
    assert "--tool" in text
    assert "--decision" in text
