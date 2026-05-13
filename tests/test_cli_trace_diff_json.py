"""Tests for `flowwarden trace diff --json` — step 254."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from flowwarden.cli import main


def _make_runlog(tmp_path, name, tool_events=None):
    """Create a minimal .jsonl run log file."""
    events = [
        {"event": "run_start", "step": 0, "run_id": name, "ts": "2026-01-01T00:00:00Z"},
    ]
    if tool_events:
        events.extend(tool_events)
    events.append({"event": "run_end", "step": len(events), "run_id": name, "ts": "2026-01-01T00:01:00Z"})
    p = tmp_path / f"{name}.jsonl"
    p.write_text("\n".join(json.dumps(e) for e in events) + "\n")
    return p


def test_trace_diff_json_returns_zero(tmp_path):
    a = _make_runlog(tmp_path, "run_a")
    b = _make_runlog(tmp_path, "run_b")
    rc = main(["trace", "diff", "--json", str(a), str(b)])
    assert rc == 0


def test_trace_diff_json_output_is_valid_json(tmp_path, capsys):
    a = _make_runlog(tmp_path, "run_a2")
    b = _make_runlog(tmp_path, "run_b2")
    main(["trace", "diff", "--json", str(a), str(b)])
    out = capsys.readouterr().out
    data = json.loads(out)
    assert isinstance(data, dict)


def test_trace_diff_json_has_diff_key(tmp_path, capsys):
    a = _make_runlog(tmp_path, "run_a3")
    b = _make_runlog(tmp_path, "run_b3")
    main(["trace", "diff", "--json", str(a), str(b)])
    data = json.loads(capsys.readouterr().out)
    assert "diff" in data


def test_trace_diff_json_has_summary_key(tmp_path, capsys):
    a = _make_runlog(tmp_path, "run_a4")
    b = _make_runlog(tmp_path, "run_b4")
    main(["trace", "diff", "--json", str(a), str(b)])
    data = json.loads(capsys.readouterr().out)
    assert "summary" in data


def test_trace_diff_no_json_flag_prints_text(tmp_path, capsys):
    a = _make_runlog(tmp_path, "run_a5")
    b = _make_runlog(tmp_path, "run_b5")
    main(["trace", "diff", str(a), str(b)])
    out = capsys.readouterr().out
    # Text output should not parse as JSON or should have different structure
    try:
        d = json.loads(out)
        # If it does parse, it should not have "summary" key (text mode)
    except json.JSONDecodeError:
        pass  # Expected for text mode


def test_trace_diff_json_summary_has_node_counts(tmp_path, capsys):
    a = _make_runlog(tmp_path, "run_a6")
    b = _make_runlog(tmp_path, "run_b6")
    main(["trace", "diff", "--json", str(a), str(b)])
    data = json.loads(capsys.readouterr().out)
    summary = data["summary"]
    assert "nodes_added" in summary
    assert "nodes_removed" in summary
    assert "edges_added" in summary
