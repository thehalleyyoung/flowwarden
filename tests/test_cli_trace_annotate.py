"""Tests for `flowwarden trace-annotate --node NODE_ID --label LABEL` — step 224."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from flowwarden.cli import main
from flowwarden.runlog import RunLog


@pytest.fixture()
def runlog_file(tmp_path):
    log = RunLog()
    log.append(event="run_start", run_id="r1")
    log.append(event="tool_call", node_id="t1", name="get_data", labels_in=[], labels_out=["pii"])
    log.append(event="tool_call", node_id="t2", name="send_email", labels_in=["pii"], labels_out=[])
    log.append(event="run_end", run_id="r1")
    p = tmp_path / "run.jsonl"
    log.write(p)
    return p


def test_trace_annotate_success(runlog_file, capsys):
    rc = main(["trace-annotate", str(runlog_file), "--node", "t1", "--label", "reviewed"])
    assert rc == 0


def test_trace_annotate_adds_user_label(runlog_file, capsys):
    main(["trace-annotate", str(runlog_file), "--node", "t1", "--label", "reviewed"])
    log = RunLog.read(runlog_file)
    t1_events = [e for e in log.events if e.get("node_id") == "t1"]
    assert t1_events
    assert "reviewed" in t1_events[0].get("user_labels", [])


def test_trace_annotate_idempotent(runlog_file, capsys):
    main(["trace-annotate", str(runlog_file), "--node", "t1", "--label", "reviewed"])
    main(["trace-annotate", str(runlog_file), "--node", "t1", "--label", "reviewed"])
    log = RunLog.read(runlog_file)
    t1_events = [e for e in log.events if e.get("node_id") == "t1"]
    # Label should only appear once
    assert t1_events[0].get("user_labels", []).count("reviewed") == 1


def test_trace_annotate_multiple_labels(runlog_file, capsys):
    main(["trace-annotate", str(runlog_file), "--node", "t1", "--label", "reviewed"])
    main(["trace-annotate", str(runlog_file), "--node", "t1", "--label", "approved"])
    log = RunLog.read(runlog_file)
    t1_events = [e for e in log.events if e.get("node_id") == "t1"]
    labels = t1_events[0].get("user_labels", [])
    assert "reviewed" in labels
    assert "approved" in labels


def test_trace_annotate_output_file(runlog_file, tmp_path, capsys):
    out = tmp_path / "annotated.jsonl"
    rc = main(["trace-annotate", str(runlog_file), "--node", "t2", "--label", "checked",
               "--output", str(out)])
    assert rc == 0
    assert out.exists()
    log = RunLog.read(out)
    t2_events = [e for e in log.events if e.get("node_id") == "t2"]
    assert "checked" in t2_events[0].get("user_labels", [])


def test_trace_annotate_nonexistent_node(runlog_file, capsys):
    rc = main(["trace-annotate", str(runlog_file), "--node", "t99", "--label", "reviewed"])
    assert rc == 3


def test_trace_annotate_nonexistent_file(capsys):
    rc = main(["trace-annotate", "/nonexistent/run.jsonl", "--node", "t1", "--label", "lbl"])
    assert rc != 0


def test_trace_annotate_does_not_alter_other_events(runlog_file, capsys):
    before_count = len(RunLog.read(runlog_file).events)
    main(["trace-annotate", str(runlog_file), "--node", "t1", "--label", "reviewed"])
    log = RunLog.read(runlog_file)
    assert len(log.events) == before_count  # event count unchanged


def test_trace_annotate_in_help():
    import io, sys
    buf = io.StringIO()
    old = sys.stdout
    sys.stdout = buf
    try:
        main(["trace-annotate", "--help"])
    except SystemExit:
        pass
    finally:
        sys.stdout = old
    assert "--node" in buf.getvalue()
    assert "--label" in buf.getvalue()
