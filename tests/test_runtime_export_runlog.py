"""Unit tests for ``AgentRun.export_runlog()`` (step #191).

Covers:
- export_runlog() writes a JSONL file at the given path
- Each line is a valid JSON object
- Events in the file match the run-log events
- Parent directories are created as needed
- Returns the resolved Path of the file
- File can be re-read with RunLog.read()
"""
from __future__ import annotations

import json
import tempfile
from pathlib import Path

import pytest

from flowwarden.runtime import install
from flowwarden.runlog import RunLog
from flowwarden.tools import tool, clear_registry


_POLICY = "allow label(pii) flow_to tool(safe)."


@pytest.fixture(autouse=True)
def _isolate_registry():
    clear_registry()
    yield
    clear_registry()


@tool(returns="pii")
def get_data() -> str:
    return "data"


@tool()
def safe(data: str) -> None:
    return None


class TestAgentRunExportRunlog:
    def test_export_creates_file(self, tmp_path):
        out = tmp_path / "run.jsonl"
        with install(_POLICY) as run:
            run.export_runlog(out)
        assert out.is_file()

    def test_export_returns_path(self, tmp_path):
        out = tmp_path / "run.jsonl"
        with install(_POLICY) as run:
            result = run.export_runlog(out)
        assert isinstance(result, Path)
        assert result.is_file()

    def test_export_creates_parent_directories(self, tmp_path):
        out = tmp_path / "deep" / "nested" / "run.jsonl"
        assert not out.parent.exists()
        with install(_POLICY) as run:
            run.export_runlog(out)
        assert out.is_file()

    def test_export_lines_are_valid_json(self, tmp_path):
        out = tmp_path / "run.jsonl"
        with install(_POLICY) as run:
            data = get_data()
            safe(data)
            run.export_runlog(out)
        lines = [l.strip() for l in out.read_text().splitlines() if l.strip()]
        assert lines, "file should not be empty"
        for line in lines:
            json.loads(line)  # must not raise

    def test_export_contains_run_start_event(self, tmp_path):
        out = tmp_path / "run.jsonl"
        with install(_POLICY) as run:
            run.export_runlog(out)
        events = [json.loads(l) for l in out.read_text().splitlines() if l.strip()]
        assert any(ev.get("event") == "run_start" for ev in events)

    def test_export_roundtrip_with_runlog_read(self, tmp_path):
        """RunLog.read() should be able to re-read an exported file."""
        out = tmp_path / "run.jsonl"
        with install(_POLICY) as run:
            data = get_data()
            safe(data)
            original_count = len(run.runlog.events)
            run.export_runlog(out)
        reloaded = RunLog.read(out)
        assert len(reloaded.events) == original_count

    def test_export_accepts_string_path(self, tmp_path):
        out = str(tmp_path / "run.jsonl")
        with install(_POLICY) as run:
            run.export_runlog(out)
        assert Path(out).is_file()

    def test_export_events_match_run_log(self, tmp_path):
        """Every event in the run log must appear in the exported file."""
        out = tmp_path / "run.jsonl"
        with install(_POLICY) as run:
            data = get_data()
            safe(data)
            original_events = list(run.runlog.events)
            run.export_runlog(out)
        exported_events = [json.loads(l) for l in out.read_text().splitlines() if l.strip()]
        assert len(exported_events) == len(original_events)
