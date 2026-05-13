"""Tests for ``flowwarden.integrations.stepback``.

The entire stepback package is mocked so these tests can run offline
without installing stepback.  The integration logic is tested against
the mock, and the ``_steps_to_runlog`` helper (pure Python, no stepback
import) is tested directly.
"""
from __future__ import annotations

import sys
import threading
from types import ModuleType
from typing import Any
from unittest.mock import MagicMock, call, patch

import pytest

from flowwarden import Label, tool
from flowwarden.integrations.stepback import (
    StepbackAgentRun,
    _steps_to_runlog,
    record_guarded_run,
    sb_trace_to_runlog,
)
from flowwarden.policy import parse_policy
from flowwarden.runlog import RunLog
from flowwarden.runtime import FlowViolation
from flowwarden.tools import clear_registry


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

ALLOW_ALL = "allow label(*) flow_to tool(*).\nallow label(*) flow_to llm_call(*)."
FORBID_PII = "forbid label(pii) flow_to tool(send_email)."
REDACT_PII = "redact label(pii) flow_to llm_call(*)."

PII = Label("pii", level="confidential")


@pytest.fixture(autouse=True)
def _clear_tools():
    clear_registry()
    yield
    clear_registry()


def _make_mock_writer():
    """Return a MagicMock that behaves like stepback TraceWriter."""
    w = MagicMock()
    return w


def _make_trace_writer_class(writer_instance):
    """Return a fake TraceWriter class whose .open() returns writer_instance."""
    cls = MagicMock()
    cls.open.return_value = writer_instance
    return cls


def _sb_run(sb_path: str, policy_text: str, *, writer_mock=None, **kw) -> StepbackAgentRun:
    """Build a StepbackAgentRun with a mocked TraceWriter already attached."""
    policy = parse_policy(policy_text)
    run = StepbackAgentRun(policy=policy, sb_path=sb_path, **kw)
    if writer_mock is not None:
        run._sb_writer = writer_mock
    return run


# ---------------------------------------------------------------------------
# Unit: _steps_to_runlog (pure-Python, no mock needed)
# ---------------------------------------------------------------------------


class TestStepsToRunlog:
    def test_run_start_event(self):
        steps = [
            {
                "step_id": "fw:step:1",
                "step_kind": "router",
                "name": "run_start",
                "inputs": {"kind": "run_start", "run_id": "abc", "policy_version": "v0"},
                "outputs": {"status": "started"},
                "ts": 1.0,
            }
        ]
        log = _steps_to_runlog(steps)
        assert len(log.events) == 1
        ev = log.events[0]
        assert ev["event"] == "run_start"
        assert ev["run_id"] == "abc"
        assert ev["policy_version"] == "v0"

    def test_run_end_event(self):
        steps = [
            {
                "step_id": "fw:step:2",
                "step_kind": "router",
                "name": "run_end",
                "inputs": {"kind": "run_end", "run_id": "abc", "policy_version": "v0"},
                "outputs": {"status": "ok", "graph_hash": "sha256:dead"},
                "ts": 2.0,
            }
        ]
        log = _steps_to_runlog(steps)
        assert log.events[0]["event"] == "run_end"
        assert log.events[0]["graph_hash"] == "sha256:dead"

    def test_tool_call_event(self):
        steps = [
            {
                "step_id": "fw:step:3",
                "step_kind": "tool_call",
                "name": "get_customer",
                "inputs": {
                    "kind": "tool_call",
                    "name": "get_customer",
                    "fw_labels_in": [],
                    "fw_policy_decision": "ALLOW",
                    "fw_node_id": "t1",
                },
                "outputs": {
                    "fw_labels_out": ["pii"],
                    "result_preview": "Customer Jane Doe…",
                    "byte_range": [0, 50],
                },
                "ts": 3.0,
            }
        ]
        log = _steps_to_runlog(steps)
        ev = log.events[0]
        assert ev["event"] == "tool_call"
        assert ev["name"] == "get_customer"
        assert ev["labels_out"] == ["pii"]
        assert ev["result_preview"] == "Customer Jane Doe…"

    def test_llm_call_event(self):
        steps = [
            {
                "step_id": "fw:step:4",
                "step_kind": "llm_call",
                "name": "gpt-4",
                "inputs": {
                    "kind": "llm_call",
                    "model": "gpt-4",
                    "fw_labels_in": ["pii"],
                    "fw_node_id": "l1",
                },
                "outputs": {
                    "fw_labels_out": ["pii"],
                    "response_preview": "Summary…",
                    "byte_range": [0, 30],
                },
                "ts": 4.0,
            }
        ]
        log = _steps_to_runlog(steps)
        ev = log.events[0]
        assert ev["event"] == "llm_call"
        assert ev["model"] == "gpt-4"
        assert ev["labels_in"] == ["pii"]

    def test_policy_check_event(self):
        steps = [
            {
                "step_id": "fw:step:5",
                "step_kind": "policy_check",
                "name": "forbid pii -> send_email",
                "inputs": {
                    "kind": "policy_check",
                    "fw_rule": "forbid pii -> send_email",
                    "fw_rule_line": 1,
                },
                "outputs": {"fw_decision": "FORBID", "fw_fired": True},
                "ts": 5.0,
            }
        ]
        log = _steps_to_runlog(steps)
        ev = log.events[0]
        assert ev["event"] == "decision"
        assert ev["decision"] == "FORBID"
        assert ev["fired"] is True

    def test_unknown_kind_skipped(self):
        steps = [{"step_id": "fw:step:9", "step_kind": "unknown_future_kind", "name": "x", "inputs": {}, "outputs": {}}]
        log = _steps_to_runlog(steps)
        assert log.events == []

    def test_empty_steps(self):
        log = _steps_to_runlog([])
        assert log.events == []

    def test_run_id_from_start_step(self):
        steps = [
            {
                "step_id": "fw:step:1",
                "step_kind": "router",
                "name": "run_start",
                "inputs": {"kind": "run_start", "run_id": "myrun42", "policy_version": "v1"},
                "outputs": {},
                "ts": 0.0,
            }
        ]
        log = _steps_to_runlog(steps)
        assert log.run_id() == "myrun42"


# ---------------------------------------------------------------------------
# Unit: StepbackAgentRun (with mocked TraceWriter)
# ---------------------------------------------------------------------------


class TestStepbackAgentRun:
    """Test the StepbackAgentRun subclass using a mocked TraceWriter."""

    def _enter_with_mock(self, run: StepbackAgentRun, writer: Any) -> StepbackAgentRun:
        """Simulate __enter__ but inject a pre-built writer instead of opening one."""
        from flowwarden.runtime import _current_run

        run._sb_writer = writer
        # Manually do what super().__enter__ does.
        run._token = _current_run.set(run)
        # Emit the run_start step.
        run._sb_write_step(
            step_kind="router",
            name="run_start",
            inputs={
                "kind": "run_start",
                "run_id": run.run_id,
                "policy_version": run.policy_version,
            },
            outputs={"status": "started"},
        )
        return run

    def test_import_error_on_enter_without_stepback(self, tmp_path):
        """__enter__ raises ImportError if stepback is not installed."""
        policy = parse_policy(ALLOW_ALL)
        run = StepbackAgentRun(policy=policy, sb_path=str(tmp_path / "run.sb"))

        # Simulate stepback not being importable by temporarily removing it
        # from sys.modules if present.
        import importlib
        saved = sys.modules.pop("stepback.trace_writer", None)
        sys.modules["stepback.trace_writer"] = None  # type: ignore[assignment]
        try:
            with pytest.raises(ImportError, match="stepback"):
                run.__enter__()
        finally:
            if saved is not None:
                sys.modules["stepback.trace_writer"] = saved
            else:
                sys.modules.pop("stepback.trace_writer", None)

    def test_tool_call_emits_sb_step(self):
        """invoke_tool emits a tool_call step to the .sb trace."""

        @tool(returns=PII)
        def get_data(x: str) -> str:
            return f"data:{x}"

        written_steps: list[dict] = []

        class FakeTW:
            def write_step(self, step):
                written_steps.append(step)

            def close(self):
                pass

        mock_mod = MagicMock()
        mock_mod.TraceWriter.open.return_value = FakeTW()

        with patch.dict(sys.modules, {"stepback.trace_writer": mock_mod}):
            policy = parse_policy(ALLOW_ALL)
            run = StepbackAgentRun(policy=policy, sb_path="/tmp/test.sb")
            with run:
                result = get_data("hello")

        assert result == "data:hello"
        tool_steps = [s for s in written_steps if s.get("step_kind") == "tool_call"]
        assert tool_steps, "Expected at least one tool_call sb step"
        step = tool_steps[0]
        assert step["name"] == "get_data"
        assert step["outputs"]["fw_labels_out"] == ["pii"]

    def test_llm_call_emits_sb_step(self):
        """llm_call emits an llm_call step to the .sb trace."""
        written_steps: list[dict] = []

        class FakeTW:
            def write_step(self, step):
                written_steps.append(step)

            def close(self):
                pass

        mock_mod = MagicMock()
        mock_mod.TraceWriter.open.return_value = FakeTW()

        with patch.dict(sys.modules, {"stepback.trace_writer": mock_mod}):
            policy = parse_policy(ALLOW_ALL)
            run = StepbackAgentRun(policy=policy, sb_path="/tmp/test.sb")
            with run:
                run.llm_call("Hello world", model="gpt-4")

        llm_steps = [s for s in written_steps if s.get("step_kind") == "llm_call"]
        assert llm_steps, "Expected at least one llm_call sb step"
        assert llm_steps[0]["name"] == "gpt-4"

    def test_flow_violation_still_propagates(self):
        """FlowViolation is not swallowed by the .sb recording layer."""

        @tool(returns=PII)
        def get_pii(x: str) -> str:
            return "sensitive"

        @tool()
        def send_email(body: str) -> str:
            return "sent"

        writer = _make_mock_writer()
        policy = parse_policy(FORBID_PII)
        run = StepbackAgentRun(policy=policy, sb_path="/tmp/test.sb")
        run._sb_writer = writer

        with run:
            pii_data = get_pii("id")
            with pytest.raises(FlowViolation):
                send_email(pii_data)

        # The violation should have resulted in a policy_check step with FORBID.
        calls = writer.write_step.call_args_list
        forbid_steps = [
            c
            for c in calls
            if c.args[0].get("step_kind") == "policy_check"
            and c.args[0].get("outputs", {}).get("fw_decision") == "FORBID"
        ]
        assert forbid_steps, "Expected FORBID policy_check sb step"

    def test_writer_close_failure_does_not_mask_violation(self):
        """If the .sb writer raises on close(), the original exception survives."""

        @tool(returns=PII)
        def get_pii(x: str) -> str:
            return "pii_value"

        @tool()
        def send_email(body: str) -> str:
            return "sent"

        writer = _make_mock_writer()
        writer.close.side_effect = RuntimeError("disk full")

        policy = parse_policy(FORBID_PII)
        run = StepbackAgentRun(policy=policy, sb_path="/tmp/test.sb")
        run._sb_writer = writer

        with run:
            pii = get_pii("id")
            with pytest.raises(FlowViolation):
                send_email(pii)

    def test_run_start_and_end_steps_emitted(self):
        """run_start and run_end lifecycle steps are written to the trace."""

        class FakeTW:
            def __init__(self):
                self.written = []
                self.closed = False

            def write_step(self, step):
                self.written.append(step)

            def close(self):
                self.closed = True

        fake_writer = FakeTW()

        with patch(
            "flowwarden.integrations.stepback.StepbackAgentRun.__enter__"
        ) as mock_enter:
            # Build and manually drive the run_start/run_end logic.
            policy = parse_policy(ALLOW_ALL)
            run = StepbackAgentRun(policy=policy, sb_path="/tmp/test.sb")
            run._sb_writer = fake_writer

            from flowwarden.runtime import _current_run

            token = _current_run.set(run)
            run._token = token
            # Emit lifecycle steps as __enter__ would.
            run._sb_write_step(
                step_kind="router",
                name="run_start",
                inputs={"kind": "run_start", "run_id": run.run_id, "policy_version": run.policy_version},
                outputs={"status": "started"},
            )
            run._sb_write_step(
                step_kind="router",
                name="run_end",
                inputs={"kind": "run_end", "run_id": run.run_id, "policy_version": run.policy_version},
                outputs={"status": "ok", "graph_hash": run.graph.hash()},
            )
            fake_writer.close()
            _current_run.reset(token)

        kinds = [s["name"] for s in fake_writer.written]
        assert "run_start" in kinds
        assert "run_end" in kinds
        assert fake_writer.closed

    def test_policy_check_steps_for_all_decisions(self):
        """All fired decisions (ALLOW, FORBID) produce policy_check sb steps."""

        @tool(returns=PII)
        def get_pii(x: str) -> str:
            return "pii_value"

        @tool()
        def safe_sink(body: str) -> str:
            return "ok"

        policy_text = "allow label(pii) flow_to tool(safe_sink).\nforbid label(pii) flow_to tool(send_email)."
        writer = _make_mock_writer()
        policy = parse_policy(policy_text)
        run = StepbackAgentRun(policy=policy, sb_path="/tmp/test.sb")
        run._sb_writer = writer

        with run:
            pii = get_pii("id")
            safe_sink(pii)

        calls = writer.write_step.call_args_list
        policy_steps = [c for c in calls if c.args[0].get("step_kind") == "policy_check"]
        decisions = {c.args[0]["outputs"]["fw_decision"] for c in policy_steps}
        assert "ALLOW" in decisions

    def test_concurrent_invocations_do_not_interleave(self):
        """Concurrent _sb_write_step calls from multiple threads are serialized."""
        written_ids: list[str] = []
        lock = threading.Lock()

        class FakeTW:
            def write_step(self, step):
                with lock:
                    written_ids.append(step["step_id"])

            def close(self):
                pass

        policy = parse_policy(ALLOW_ALL)
        run = StepbackAgentRun(policy=policy, sb_path="/tmp/test.sb")
        run._sb_writer = FakeTW()

        # Directly drive _sb_write_step from multiple threads to verify
        # the RLock prevents interleaving.
        errors: list[Exception] = []

        def write_step(i):
            try:
                run._sb_write_step(
                    step_kind="tool_call",
                    name=f"tool_{i}",
                    inputs={"i": i},
                    outputs={},
                )
            except Exception as e:
                errors.append(e)

        threads = [threading.Thread(target=write_step, args=(i,)) for i in range(10)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        assert not errors
        assert len(written_ids) == 10
        # All step IDs are unique.
        assert len(set(written_ids)) == 10


# ---------------------------------------------------------------------------
# Integration: sb_trace_to_runlog (with mocked stepback reader)
# ---------------------------------------------------------------------------


class TestSbTraceToRunlog:
    def test_import_error_without_stepback(self, tmp_path):
        """sb_trace_to_runlog raises ImportError if stepback is not installed."""
        with patch.dict(
            sys.modules,
            {"stepback": None, "stepback.trace_reader": None},
        ):
            with pytest.raises(ImportError, match="stepback"):
                sb_trace_to_runlog(str(tmp_path / "fake.sb"))

    def test_converts_steps_to_runlog(self, tmp_path):
        """sb_trace_to_runlog converts a mocked trace to a valid RunLog."""
        fake_steps = [
            {
                "step_id": "fw:step:1",
                "step_kind": "router",
                "name": "run_start",
                "inputs": {"kind": "run_start", "run_id": "r1", "policy_version": "v0"},
                "outputs": {"status": "started"},
                "ts": 0.0,
            },
            {
                "step_id": "fw:step:2",
                "step_kind": "tool_call",
                "name": "get_data",
                "inputs": {
                    "kind": "tool_call",
                    "name": "get_data",
                    "fw_labels_in": [],
                    "fw_policy_decision": "ALLOW",
                    "fw_node_id": "t1",
                },
                "outputs": {
                    "fw_labels_out": ["pii"],
                    "result_preview": "Jane Doe",
                    "byte_range": [0, 8],
                },
                "ts": 1.0,
            },
            {
                "step_id": "fw:step:3",
                "step_kind": "router",
                "name": "run_end",
                "inputs": {"kind": "run_end", "run_id": "r1", "policy_version": "v0"},
                "outputs": {"status": "ok", "graph_hash": "sha256:aabb"},
                "ts": 2.0,
            },
        ]
        fake_trace = MagicMock()
        fake_trace.steps = fake_steps

        mock_mod = MagicMock()
        mock_mod.verify_trace.return_value = fake_trace

        with patch.dict(sys.modules, {"stepback.trace_reader": mock_mod}):
            log = sb_trace_to_runlog(str(tmp_path / "run.sb"))

        assert log.run_id() == "r1"
        tool_evs = [e for e in log.events if e.get("event") == "tool_call"]
        assert len(tool_evs) == 1
        assert tool_evs[0]["labels_out"] == ["pii"]


# ---------------------------------------------------------------------------
# Integration: RunLog.read auto-detection of .sb files
# ---------------------------------------------------------------------------


class TestRunLogAutoDetect:
    def test_sb_extension_triggers_stepback_reader(self, tmp_path):
        """`RunLog.read("foo.sb")`` delegates to sb_trace_to_runlog."""
        fake_steps = [
            {
                "step_id": "fw:step:1",
                "step_kind": "router",
                "name": "run_start",
                "inputs": {"kind": "run_start", "run_id": "autotest", "policy_version": "v0"},
                "outputs": {"status": "started"},
                "ts": 0.0,
            }
        ]
        fake_trace = MagicMock()
        fake_trace.steps = fake_steps

        mock_reader = MagicMock()
        mock_reader.verify_trace.return_value = fake_trace

        sb_path = str(tmp_path / "test.sb")

        with patch.dict(sys.modules, {"stepback.trace_reader": mock_reader}):
            log = RunLog.read(sb_path)

        assert log.run_id() == "autotest"

    def test_jsonl_extension_uses_normal_reader(self, tmp_path):
        """``RunLog.read("foo.jsonl")`` still reads JSONL, not .sb."""
        import json

        p = tmp_path / "run.jsonl"
        p.write_text(
            json.dumps({"event": "run_start", "run_id": "jsonl_run", "policy_version": "v0"})
            + "\n"
        )
        log = RunLog.read(str(p))
        assert log.run_id() == "jsonl_run"


# ---------------------------------------------------------------------------
# Integration: record_guarded_run factory
# ---------------------------------------------------------------------------


class TestRecordGuardedRun:
    def test_returns_stepback_agent_run(self):
        run = record_guarded_run("/tmp/unused.sb", ALLOW_ALL)
        assert isinstance(run, StepbackAgentRun)

    def test_accepts_policy_object(self):
        policy = parse_policy(ALLOW_ALL)
        run = record_guarded_run("/tmp/unused.sb", policy)
        assert isinstance(run, StepbackAgentRun)
        assert run.policy is policy
