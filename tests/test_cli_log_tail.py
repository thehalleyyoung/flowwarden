"""Tests for `flowwarden log tail --last N` — step 223."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from flowwarden.cli import main
from flowwarden.runlog import RunLog


@pytest.fixture()
def runlog_file(tmp_path):
    log = RunLog()
    for i in range(30):
        log.append(event="tool_call", tool=f"tool_{i}", step=i)
    p = tmp_path / "run.jsonl"
    log.write(p)
    return p


def test_log_tail_default_20(runlog_file, capsys):
    rc = main(["log", "tail", str(runlog_file)])
    assert rc == 0
    lines = [l for l in capsys.readouterr().out.strip().splitlines() if l]
    assert len(lines) == 20


def test_log_tail_custom_last(runlog_file, capsys):
    rc = main(["log", "tail", str(runlog_file), "--last", "5"])
    assert rc == 0
    lines = [l for l in capsys.readouterr().out.strip().splitlines() if l]
    assert len(lines) == 5


def test_log_tail_last_zero_returns_all(runlog_file, capsys):
    rc = main(["log", "tail", str(runlog_file), "--last", "0"])
    assert rc == 0
    lines = [l for l in capsys.readouterr().out.strip().splitlines() if l]
    assert len(lines) == 30


def test_log_tail_last_larger_than_log(tmp_path, capsys):
    log = RunLog()
    for i in range(5):
        log.append(event="tool_call", tool=f"t{i}")
    p = tmp_path / "small.jsonl"
    log.write(p)
    rc = main(["log", "tail", str(p), "--last", "100"])
    assert rc == 0
    lines = [l for l in capsys.readouterr().out.strip().splitlines() if l]
    assert len(lines) == 5


def test_log_tail_output_is_json(runlog_file, capsys):
    main(["log", "tail", str(runlog_file), "--last", "3"])
    lines = [l for l in capsys.readouterr().out.strip().splitlines() if l]
    for line in lines:
        data = json.loads(line)
        assert isinstance(data, dict)


def test_log_tail_returns_last_events(runlog_file, capsys):
    """The tail should include events from the end of the log (highest step numbers)."""
    main(["log", "tail", str(runlog_file), "--last", "3"])
    lines = [l for l in capsys.readouterr().out.strip().splitlines() if l]
    events = [json.loads(l) for l in lines]
    steps = [e["step"] for e in events]
    # Last 3 of 30 events should have steps 27, 28, 29
    assert steps == [27, 28, 29]


def test_log_tail_nonexistent_file(capsys):
    rc = main(["log", "tail", "/nonexistent/run.jsonl"])
    assert rc != 0


def test_log_tail_in_help():
    import io, sys
    buf = io.StringIO()
    old = sys.stdout
    sys.stdout = buf
    try:
        main(["log", "tail", "--help"])
    except SystemExit:
        pass
    finally:
        sys.stdout = old
    out = buf.getvalue()
    assert "--last" in out
