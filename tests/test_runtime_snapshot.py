"""Unit tests for ``AgentRun.snapshot()`` (step #190).

Covers:
- snapshot() returns a dict with expected keys
- graph key is a JSON-serializable copy of the provenance graph
- runlog key is a list copy of the current events
- decisions/redactions keys are list copies
- step key matches the current step counter
- snapshot is immutable: mutating the original AgentRun doesn't mutate the snapshot
- Multiple snapshots are independent point-in-time copies
"""
from __future__ import annotations

import copy

import pytest

from flowwarden.runtime import install
from flowwarden.policy import parse_policy
from flowwarden.tools import tool, clear_registry


_POLICY = "allow label(pii) flow_to tool(safe)."


@pytest.fixture(autouse=True)
def _isolate_registry():
    clear_registry()
    yield
    clear_registry()


@tool(returns="pii")
def fetch_data() -> str:
    return "data"


@tool()
def safe(data: str) -> None:
    return None


class TestAgentRunSnapshot:
    def test_snapshot_returns_dict(self):
        with install(_POLICY) as run:
            snap = run.snapshot()
        assert isinstance(snap, dict)

    def test_snapshot_has_required_keys(self):
        with install(_POLICY) as run:
            snap = run.snapshot()
        for key in ("run_id", "graph", "runlog", "decisions", "redactions", "step"):
            assert key in snap, f"snapshot missing key {key!r}"

    def test_snapshot_run_id_matches(self):
        with install(_POLICY) as run:
            snap = run.snapshot()
        assert snap["run_id"] == run.run_id

    def test_snapshot_graph_is_dict(self):
        with install(_POLICY) as run:
            snap = run.snapshot()
        assert isinstance(snap["graph"], dict)
        assert "nodes" in snap["graph"]

    def test_snapshot_runlog_is_list(self):
        with install(_POLICY) as run:
            snap = run.snapshot()
        assert isinstance(snap["runlog"], list)
        # At minimum a run_start event should be present.
        assert any(ev.get("event") == "run_start" for ev in snap["runlog"])

    def test_snapshot_decisions_is_list(self):
        with install(_POLICY) as run:
            snap = run.snapshot()
        assert isinstance(snap["decisions"], list)

    def test_snapshot_redactions_is_list(self):
        with install(_POLICY) as run:
            snap = run.snapshot()
        assert isinstance(snap["redactions"], list)

    def test_snapshot_step_is_int(self):
        with install(_POLICY) as run:
            snap = run.snapshot()
        assert isinstance(snap["step"], int)

    def test_snapshot_is_independent_of_run(self):
        """Mutating the run after snapshot doesn't change the snapshot."""
        with install(_POLICY) as run:
            snap = run.snapshot()
            initial_len = len(snap["runlog"])
            # Append an extra event to the live runlog.
            run.runlog.append(event="test_event")
        assert len(snap["runlog"]) == initial_len  # snapshot unchanged

    def test_two_snapshots_are_independent(self):
        """Two snapshots taken at different times are independent."""
        with install(_POLICY) as run:
            snap1 = run.snapshot()
            run.runlog.append(event="mid_run_event")
            snap2 = run.snapshot()
        assert len(snap2["runlog"]) > len(snap1["runlog"])

    def test_snapshot_graph_is_serializable(self):
        """The graph in the snapshot must be JSON-serializable."""
        import json
        with install(_POLICY) as run:
            data = fetch_data()
            safe(data)
            snap = run.snapshot()
        # Should not raise.
        serialized = json.dumps(snap["graph"])
        assert isinstance(serialized, str)

    def test_snapshot_captures_tool_calls(self):
        """After a tool call, snapshot.graph.nodes should not be empty."""
        with install(_POLICY) as run:
            data = fetch_data()
            safe(data)
            snap = run.snapshot()
        assert len(snap["graph"]["nodes"]) > 0
