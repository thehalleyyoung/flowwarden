"""Tests for `flowwarden trace-merge` subcommand (step 212)."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from flowwarden.cli import main
from flowwarden.runtime import RunLog


def _make_log(tmp_path: Path, name: str, events: list[dict]) -> Path:
    log = RunLog(events=events)
    p = tmp_path / name
    log.write(p)
    return p


def _read_jsonl(path: str | Path) -> list[dict]:
    return [json.loads(line) for line in Path(path).read_text().splitlines() if line.strip()]


# ---------------------------------------------------------------------------
# Basic merge
# ---------------------------------------------------------------------------

def test_trace_merge_two_logs_stdout(tmp_path, capsys):
    a = _make_log(tmp_path, "a.jsonl", [{"event": "e1", "ts": 1.0}])
    b = _make_log(tmp_path, "b.jsonl", [{"event": "e2", "ts": 2.0}])
    rc = main(["trace-merge", str(a), str(b)])
    assert rc == 0
    out = capsys.readouterr().out
    events = [json.loads(l) for l in out.splitlines() if l.strip()]
    assert len(events) == 2


def test_trace_merge_output_file(tmp_path):
    a = _make_log(tmp_path, "a.jsonl", [{"event": "e1", "ts": 1.0}])
    b = _make_log(tmp_path, "b.jsonl", [{"event": "e2", "ts": 2.0}])
    out = tmp_path / "merged.jsonl"
    rc = main(["trace-merge", str(a), str(b), "--output", str(out)])
    assert rc == 0
    assert out.exists()
    events = _read_jsonl(out)
    assert len(events) == 2


def test_trace_merge_sorted_chronologically(tmp_path):
    a = _make_log(tmp_path, "a.jsonl", [{"event": "e_late", "ts": 3.0}])
    b = _make_log(tmp_path, "b.jsonl", [{"event": "e_early", "ts": 1.0}, {"event": "e_mid", "ts": 2.0}])
    out = tmp_path / "merged.jsonl"
    main(["trace-merge", str(a), str(b), "--output", str(out)])
    events = _read_jsonl(out)
    timestamps = [e["ts"] for e in events]
    assert timestamps == sorted(timestamps)


def test_trace_merge_first_event_is_earliest(tmp_path):
    a = _make_log(tmp_path, "a.jsonl", [{"event": "late", "ts": 10.0}])
    b = _make_log(tmp_path, "b.jsonl", [{"event": "early", "ts": 1.0}])
    out = tmp_path / "merged.jsonl"
    main(["trace-merge", str(a), str(b), "--output", str(out)])
    events = _read_jsonl(out)
    assert events[0]["ts"] == 1.0


def test_trace_merge_deduplicates_identical_events(tmp_path):
    ev = {"event": "dup", "ts": 1.0, "value": "x"}
    a = _make_log(tmp_path, "a.jsonl", [ev])
    b = _make_log(tmp_path, "b.jsonl", [ev])  # Same event in both
    out = tmp_path / "merged.jsonl"
    main(["trace-merge", str(a), str(b), "--output", str(out)])
    events = _read_jsonl(out)
    assert len(events) == 1


def test_trace_merge_distinct_events_not_deduped(tmp_path):
    a = _make_log(tmp_path, "a.jsonl", [{"event": "e1", "ts": 1.0}])
    b = _make_log(tmp_path, "b.jsonl", [{"event": "e2", "ts": 2.0}])
    out = tmp_path / "merged.jsonl"
    main(["trace-merge", str(a), str(b), "--output", str(out)])
    events = _read_jsonl(out)
    assert len(events) == 2


def test_trace_merge_three_logs(tmp_path):
    a = _make_log(tmp_path, "a.jsonl", [{"event": "e1", "ts": 1.0}])
    b = _make_log(tmp_path, "b.jsonl", [{"event": "e2", "ts": 2.0}])
    c = _make_log(tmp_path, "c.jsonl", [{"event": "e3", "ts": 3.0}])
    out = tmp_path / "merged.jsonl"
    rc = main(["trace-merge", str(a), str(b), str(c), "--output", str(out)])
    assert rc == 0
    events = _read_jsonl(out)
    assert len(events) == 3


# ---------------------------------------------------------------------------
# Error handling
# ---------------------------------------------------------------------------

def test_trace_merge_missing_file_exits_2(tmp_path):
    a = _make_log(tmp_path, "a.jsonl", [{"event": "e1", "ts": 1.0}])
    rc = main(["trace-merge", str(a), str(tmp_path / "nonexistent.jsonl")])
    assert rc == 2


def test_trace_merge_empty_log(tmp_path):
    a = _make_log(tmp_path, "a.jsonl", [{"event": "e1", "ts": 1.0}])
    b = _make_log(tmp_path, "b.jsonl", [])
    out = tmp_path / "merged.jsonl"
    rc = main(["trace-merge", str(a), str(b), "--output", str(out)])
    assert rc == 0
    events = _read_jsonl(out)
    assert len(events) == 1
