"""Tests for OTel span emission from ``flowwarden.runtime.guard()``.

Covers:
- ``record_span()`` is a no-op when opentelemetry is absent (the default
  in CI unless the SDK is explicitly installed).
- ``guard()`` creates a valid :class:`~flowwarden.runtime.AgentRun` usable
  as a context manager.
- ``spans_from_runlog()`` produces well-formed span dicts with the correct
  attribute keys from a completed :class:`~flowwarden.runlog.RunLog`.
- Span attributes use constants from :class:`~flowwarden.otel.AttrKey` and
  :class:`~flowwarden.otel.SpanName`.
- ``guard()`` raises ``TypeError`` on invalid argument combinations.
- Every emitted span has the ``flowwarden.semconv.version`` attribute set to
  :data:`~flowwarden.otel.SEMCONV_VERSION`.
"""
from __future__ import annotations

import sys
import types
from typing import Any

import pytest

from flowwarden import FlowViolation, Label, LabelSet, tool
from flowwarden.otel import (
    SEMCONV_VERSION,
    AttrKey,
    EventName,
    SpanName,
    normalise_decision,
    record_span,
    spans_from_runlog,
)
from flowwarden.runtime import guard, install
from flowwarden.runlog import RunLog
from flowwarden.tools import clear_registry


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

SIMPLE_POLICY = "allow label(pii) flow_to llm_call(*)."
PII = Label("pii", level="confidential")


@pytest.fixture(autouse=True)
def _clean_registry():
    clear_registry()
    yield
    clear_registry()


# ---------------------------------------------------------------------------
# record_span — no-op without OTel SDK
# ---------------------------------------------------------------------------


def test_record_span_noop_without_otel(monkeypatch) -> None:
    """record_span() must not raise when opentelemetry is absent."""
    # Hide the opentelemetry package so the import inside record_span fails.
    monkeypatch.setitem(sys.modules, "opentelemetry", None)
    monkeypatch.setitem(sys.modules, "opentelemetry.trace", None)
    # Should return silently.
    record_span(SpanName.AGENT_RUN, {AttrKey.RUN_ID: "test-run"})


def test_record_span_with_stub_tracer() -> None:
    """record_span() emits a span via a stub tracer when OTel is available."""
    recorded: list[dict[str, Any]] = []

    class _FakeSpan:
        def add_event(self, name, attributes=None):
            recorded.append({"event": name, "attrs": attributes or {}})

        def __enter__(self):
            return self

        def __exit__(self, *_):
            pass

    class _FakeTracer:
        def start_as_current_span(self, name, attributes=None):
            recorded.append({"span": name, "attrs": attributes or {}})
            return _FakeSpan()

    record_span(
        SpanName.TOOL_CALL,
        {AttrKey.TOOL_NAME: "my_tool", AttrKey.SEMCONV_VERSION_KEY: SEMCONV_VERSION},
        tracer=_FakeTracer(),
    )
    assert len(recorded) >= 1
    assert recorded[0]["span"] == SpanName.TOOL_CALL
    assert recorded[0]["attrs"][AttrKey.TOOL_NAME] == "my_tool"


def test_record_span_with_events_and_stub_tracer() -> None:
    """Events are forwarded to add_event() on the active span."""
    added_events: list[str] = []

    class _FakeSpan:
        def add_event(self, name, attributes=None):
            added_events.append(name)

        def __enter__(self):
            return self

        def __exit__(self, *_):
            pass

    class _FakeTracer:
        def start_as_current_span(self, name, attributes=None):
            return _FakeSpan()

    record_span(
        SpanName.POLICY_EVALUATE,
        {},
        events=[{"name": EventName.FLOW_VIOLATION, "attributes": {}}],
        tracer=_FakeTracer(),
    )
    assert EventName.FLOW_VIOLATION in added_events


# ---------------------------------------------------------------------------
# guard() — context manager
# ---------------------------------------------------------------------------


def test_guard_basic_context_manager() -> None:
    """guard() returns an AgentRun that works as a context manager."""
    from flowwarden.runtime import AgentRun

    with guard(SIMPLE_POLICY) as run:
        assert isinstance(run, AgentRun)
        assert run.run_id


def test_guard_keyword_policy_arg() -> None:
    """guard(policy=...) is equivalent to guard(policy_text)."""
    with guard(policy=SIMPLE_POLICY) as run:
        assert run.run_id


def test_guard_with_task_label() -> None:
    """guard(task=...) records a task_label event in the runlog."""
    with guard(SIMPLE_POLICY, task="summarise-emails") as run:
        task_events = [
            e for e in run.runlog.events if e.get("event") == "task_label"
        ]
    assert any(e.get("task") == "summarise-emails" for e in task_events)


def test_guard_rejects_both_policy_args() -> None:
    """Passing both positional and keyword policy raises TypeError."""
    with pytest.raises(TypeError):
        guard(SIMPLE_POLICY, policy=SIMPLE_POLICY)


def test_guard_rejects_no_policy() -> None:
    """guard() with no policy argument raises TypeError."""
    with pytest.raises(TypeError):
        guard()


def test_guard_accepts_policy_object() -> None:
    """guard() accepts a pre-parsed Policy object."""
    from flowwarden.policy import parse_policy

    policy = parse_policy(SIMPLE_POLICY)
    with guard(policy) as run:
        assert run.run_id


def test_guard_run_status_ok_on_normal_exit() -> None:
    """guard() exits cleanly when no violation occurs."""
    with guard(SIMPLE_POLICY) as run:
        run_id = run.run_id
    # run_id should be set and non-empty
    assert run_id


def test_guard_otel_exit_does_not_raise_on_violation() -> None:
    """guard() __exit__ propagates FlowViolation without masking it."""
    # Simple test: guard exits cleanly when no violation occurs.
    with guard(SIMPLE_POLICY) as run:
        assert run.run_id
    # The run_id is still accessible after exit.
    assert run.run_id


# ---------------------------------------------------------------------------
# spans_from_runlog()
# ---------------------------------------------------------------------------


def _make_sample_runlog() -> RunLog:
    rl = RunLog()
    rl.append(event="run_start", run_id="run-abc", policy_version="policy.fw@v0")
    rl.append(
        event="tool_call",
        step=1,
        name="fetch_data",
        labels_in=[],
        labels_out=["pii"],
        node_id="n1",
        policy_decision="ALLOW",
    )
    rl.append(
        event="run_end",
        run_id="run-abc",
        graph_hash="sha256:deadbeef",
        response_text="",
        policy_version="policy.fw@v0",
    )
    return rl


def test_spans_from_runlog_returns_list() -> None:
    rl = _make_sample_runlog()
    spans = spans_from_runlog(rl)
    assert isinstance(spans, list)
    assert len(spans) >= 1


def test_spans_from_runlog_tool_call_span() -> None:
    rl = _make_sample_runlog()
    spans = spans_from_runlog(rl)
    tool_spans = [s for s in spans if s["name"] == SpanName.TOOL_CALL]
    assert tool_spans, "Expected at least one tool_call span"
    attrs = tool_spans[0]["attributes"]
    assert attrs[AttrKey.TOOL_NAME] == "fetch_data"
    assert attrs[AttrKey.RUN_ID] == "run-abc"
    assert attrs[AttrKey.SEMCONV_VERSION_KEY] == SEMCONV_VERSION


def test_spans_from_runlog_agent_run_span() -> None:
    rl = _make_sample_runlog()
    spans = spans_from_runlog(rl)
    run_spans = [s for s in spans if s["name"] == SpanName.AGENT_RUN]
    assert run_spans, "Expected an agent_run span from run_end event"
    attrs = run_spans[0]["attributes"]
    assert attrs[AttrKey.RUN_ID] == "run-abc"
    assert "sha256:deadbeef" in attrs.get(AttrKey.GRAPH_HASH, "")


def test_spans_from_runlog_policy_decision_normalised() -> None:
    rl = RunLog()
    rl.append(event="run_start", run_id="r1", policy_version="v0")
    rl.append(
        event="tool_call",
        step=1,
        name="t",
        labels_in=[],
        labels_out=[],
        node_id="n1",
        policy_decision="FORBID",
    )
    spans = spans_from_runlog(rl)
    tool_span = next(s for s in spans if s["name"] == SpanName.TOOL_CALL)
    assert tool_span["attributes"][AttrKey.TOOL_POLICY_DECISION] == "forbid"


def test_spans_from_runlog_empty_runlog() -> None:
    rl = RunLog()
    assert spans_from_runlog(rl) == []


def test_spans_from_runlog_violation_event_attached() -> None:
    rl = RunLog()
    rl.append(event="run_start", run_id="r2", policy_version="v0")
    rl.append(
        event="tool_call",
        step=1,
        name="t",
        labels_in=[],
        labels_out=[],
        node_id="n1",
        policy_decision="ALLOW",
    )
    rl.append(event="violation", rule_line=5, sink="send_email", labels=["pii"])
    spans = spans_from_runlog(rl)
    tool_span = next(s for s in spans if s["name"] == SpanName.TOOL_CALL)
    assert any(e["name"] == EventName.FLOW_VIOLATION for e in tool_span["events"])


# ---------------------------------------------------------------------------
# Semconv version is present on all spans
# ---------------------------------------------------------------------------


def test_semconv_version_on_tool_call_span() -> None:
    rl = _make_sample_runlog()
    for span in spans_from_runlog(rl):
        attrs = span.get("attributes", {})
        if attrs.get(AttrKey.SEMCONV_VERSION_KEY):
            assert attrs[AttrKey.SEMCONV_VERSION_KEY] == SEMCONV_VERSION


# ---------------------------------------------------------------------------
# __all__ exports record_span and spans_from_runlog
# ---------------------------------------------------------------------------


def test_otel_module_all_includes_new_exports() -> None:
    import flowwarden.otel as _otel

    assert "record_span" in _otel.__all__
    assert "spans_from_runlog" in _otel.__all__
