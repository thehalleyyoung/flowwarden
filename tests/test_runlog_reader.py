"""Tests for RunLogReader streaming iterator and iter_runlog_events.

Step 140: verify that RunLogReader streams JSONL without loading the
entire file into memory, that iter_runlog_events is equivalent, and
that cmd_redactions uses the streaming path.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from flowwarden.runlog import RunLog, RunLogReader, iter_runlog_events


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _write_jsonl(path: Path, events: list[dict]) -> None:
    with path.open("w", encoding="utf-8") as fh:
        for ev in events:
            fh.write(json.dumps(ev, sort_keys=True) + "\n")


SAMPLE_EVENTS = [
    {"event": "run_start", "run_id": "abc123", "policy_version": "policy.fw@v0", "ts": 1.0},
    {"event": "tool_call", "step": 1, "node_id": "t1", "name": "lookup_customer",
     "labels_in": [], "labels_out": ["pii"], "policy_decision": "ALLOW",
     "result_preview": "Jane Doe", "byte_range": [0, 8]},
    {"event": "redaction", "step": 2, "sink_kind": "email", "sink_name": "send",
     "bytes_removed": 12, "spans": [{"labels": ["pii"], "text": "redacted"}]},
    {"event": "run_end", "run_id": "abc123", "graph_hash": "sha256:00", "response_text": "ok"},
]


# ---------------------------------------------------------------------------
# RunLogReader basic behaviour
# ---------------------------------------------------------------------------


def test_runlog_reader_yields_all_events(tmp_path: Path):
    p = tmp_path / "run.jsonl"
    _write_jsonl(p, SAMPLE_EVENTS)
    with RunLogReader(p) as reader:
        events = list(reader)
    assert len(events) == len(SAMPLE_EVENTS)
    assert events[0]["event"] == "run_start"
    assert events[-1]["event"] == "run_end"


def test_runlog_reader_skips_blank_lines(tmp_path: Path):
    p = tmp_path / "run.jsonl"
    with p.open("w", encoding="utf-8") as fh:
        fh.write(json.dumps(SAMPLE_EVENTS[0]) + "\n")
        fh.write("\n")
        fh.write("   \n")
        fh.write(json.dumps(SAMPLE_EVENTS[1]) + "\n")
    with RunLogReader(p) as reader:
        events = list(reader)
    assert len(events) == 2


def test_runlog_reader_raises_on_malformed_line(tmp_path: Path):
    p = tmp_path / "run.jsonl"
    with p.open("w", encoding="utf-8") as fh:
        fh.write('{"event": "run_start"}\n')
        fh.write("not-json\n")
    with pytest.raises(ValueError, match="malformed run-log line"):
        with RunLogReader(p) as reader:
            list(reader)


def test_runlog_reader_raises_without_context_manager(tmp_path: Path):
    p = tmp_path / "run.jsonl"
    _write_jsonl(p, SAMPLE_EVENTS)
    reader = RunLogReader(p)
    with pytest.raises(RuntimeError, match="context manager"):
        list(reader)


def test_runlog_reader_context_manager_closes_file(tmp_path: Path):
    p = tmp_path / "run.jsonl"
    _write_jsonl(p, SAMPLE_EVENTS)
    reader = RunLogReader(p)
    with reader:
        assert reader._fh is not None
    assert reader._fh is None


def test_runlog_reader_handles_empty_file(tmp_path: Path):
    p = tmp_path / "empty.jsonl"
    p.write_text("", encoding="utf-8")
    with RunLogReader(p) as reader:
        events = list(reader)
    assert events == []


# ---------------------------------------------------------------------------
# iter_runlog_events
# ---------------------------------------------------------------------------


def test_iter_runlog_events_equivalent_to_reader(tmp_path: Path):
    p = tmp_path / "run.jsonl"
    _write_jsonl(p, SAMPLE_EVENTS)
    streamed = list(iter_runlog_events(p))
    with RunLogReader(p) as reader:
        direct = list(reader)
    assert streamed == direct


def test_iter_runlog_events_can_filter_without_materialising(tmp_path: Path):
    """Demonstrate single-pass streaming filter (key use-case)."""
    p = tmp_path / "run.jsonl"
    _write_jsonl(p, SAMPLE_EVENTS)
    redactions = [ev for ev in iter_runlog_events(p) if ev.get("event") == "redaction"]
    assert len(redactions) == 1
    assert redactions[0]["sink_name"] == "send"


# ---------------------------------------------------------------------------
# RunLog.read() uses RunLogReader internally
# ---------------------------------------------------------------------------


def test_runlog_read_uses_streaming_internally(tmp_path: Path):
    """RunLog.read() still works and produces identical results."""
    p = tmp_path / "run.jsonl"
    _write_jsonl(p, SAMPLE_EVENTS)
    log = RunLog.read(p)
    assert len(log.events) == len(SAMPLE_EVENTS)
    assert log.run_id() == "abc123"
    assert log.policy_version() == "policy.fw@v0"


def test_runlog_read_skips_blank_lines(tmp_path: Path):
    p = tmp_path / "run.jsonl"
    with p.open("w", encoding="utf-8") as fh:
        fh.write(json.dumps(SAMPLE_EVENTS[0]) + "\n")
        fh.write("\n")
        fh.write(json.dumps(SAMPLE_EVENTS[-1]) + "\n")
    log = RunLog.read(p)
    assert len(log.events) == 2


# ---------------------------------------------------------------------------
# cmd_redactions uses streaming (via iter_runlog_events)
# ---------------------------------------------------------------------------


def test_cmd_redactions_streaming(tmp_path: Path, capsys):
    """cmd_redactions streams the file and reports redactions correctly."""
    from flowwarden.cli import main

    p = tmp_path / "run.jsonl"
    _write_jsonl(p, SAMPLE_EVENTS)
    rc = main(["redactions", str(p)])
    assert rc == 0
    out = capsys.readouterr().out
    assert "run_id: abc123" in out
    assert "redactions: 1" in out
    assert "send" in out


def test_cmd_redactions_fail_if_any(tmp_path: Path, capsys):
    from flowwarden.cli import main

    p = tmp_path / "run.jsonl"
    _write_jsonl(p, SAMPLE_EVENTS)
    rc = main(["redactions", "--fail-if-any", str(p)])
    assert rc == 1


def test_cmd_redactions_no_redactions(tmp_path: Path, capsys):
    from flowwarden.cli import main

    events_no_redaction = [e for e in SAMPLE_EVENTS if e.get("event") != "redaction"]
    p = tmp_path / "run.jsonl"
    _write_jsonl(p, events_no_redaction)
    rc = main(["redactions", str(p)])
    assert rc == 0
    out = capsys.readouterr().out
    assert "redactions: 0" in out


def test_cmd_redactions_json_output(tmp_path: Path, capsys):
    from flowwarden.cli import main

    p = tmp_path / "run.jsonl"
    _write_jsonl(p, SAMPLE_EVENTS)
    rc = main(["redactions", "--json", str(p)])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["run_id"] == "abc123"
    assert len(payload["redactions"]) == 1


# ---------------------------------------------------------------------------
# Public API export
# ---------------------------------------------------------------------------


def test_runlog_reader_exported_from_package():
    import flowwarden
    assert hasattr(flowwarden, "RunLogReader")
    assert hasattr(flowwarden, "iter_runlog_events")


def test_runlog_reader_in_all():
    import flowwarden
    assert "RunLogReader" in flowwarden.__all__
    assert "iter_runlog_events" in flowwarden.__all__
