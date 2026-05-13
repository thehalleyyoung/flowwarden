"""Tests for the ``telemetry=`` parameter on ``install()`` and ``guard()``.

Verifies that:
- ``install(policy, telemetry=tracer)`` and ``guard(policy, telemetry=tracer)``
  accept an optional OpenTelemetry ``Tracer`` without raising.
- When a stub tracer is provided, ``invoke_tool`` and ``llm_call`` emit spans
  with the expected :class:`~flowwarden.otel.SpanName` and
  :class:`~flowwarden.otel.AttrKey` attributes.
- When ``telemetry=None`` (default) no spans are emitted and no OTel import
  is attempted on the hot path.
- The ``flowwarden.semconv.version`` attribute is present on every emitted span.
- Span emission is robust to tracer errors (does not propagate to the caller).
"""
from __future__ import annotations

import json
from typing import Any

import pytest

from flowwarden import Label, LabelSet, tool
from flowwarden.otel import AttrKey, SpanName, SEMCONV_VERSION
from flowwarden.runtime import AgentRun, guard, install
from flowwarden.tools import clear_registry


# ---------------------------------------------------------------------------
# Helpers / fixtures
# ---------------------------------------------------------------------------

SIMPLE_POLICY = "allow label(pii) flow_to llm_call(*)."
PII = Label("pii", level="confidential")


@pytest.fixture(autouse=True)
def _clean_registry():
    clear_registry()
    yield
    clear_registry()


class _RecordingSpan:
    """Minimal OTel span stub that records add_event calls."""

    def __init__(self, name: str):
        self.name = name
        self.events: list[dict[str, Any]] = []

    def add_event(self, name: str, attributes: dict[str, Any] | None = None) -> None:
        self.events.append({"name": name, "attributes": attributes or {}})

    def __enter__(self) -> "_RecordingSpan":
        return self

    def __exit__(self, *_: object) -> None:
        pass


class _RecordingTracer:
    """Minimal OTel tracer stub that records started spans."""

    def __init__(self) -> None:
        self.spans: list[dict[str, Any]] = []

    def start_as_current_span(
        self, name: str, attributes: dict[str, Any] | None = None
    ) -> _RecordingSpan:
        entry: dict[str, Any] = {"name": name, "attributes": dict(attributes or {})}
        self.spans.append(entry)
        return _RecordingSpan(name)


# ---------------------------------------------------------------------------
# install() — telemetry= parameter
# ---------------------------------------------------------------------------


def test_install_accepts_telemetry_none() -> None:
    """install() works with telemetry=None (default)."""
    run = install(SIMPLE_POLICY)
    assert isinstance(run, AgentRun)
    assert run.telemetry is None


def test_install_accepts_stub_tracer() -> None:
    """install() stores the tracer on the AgentRun."""
    tracer = _RecordingTracer()
    run = install(SIMPLE_POLICY, telemetry=tracer)
    assert run.telemetry is tracer


# ---------------------------------------------------------------------------
# guard() — telemetry= parameter
# ---------------------------------------------------------------------------


def test_guard_accepts_telemetry_none() -> None:
    """guard() works with telemetry=None (default)."""
    with guard(SIMPLE_POLICY) as run:
        assert run.telemetry is None


def test_guard_accepts_stub_tracer() -> None:
    """guard() stores the tracer on the AgentRun."""
    tracer = _RecordingTracer()
    with guard(SIMPLE_POLICY, telemetry=tracer) as run:
        assert run.telemetry is tracer


# ---------------------------------------------------------------------------
# invoke_tool emits spans when telemetry is set
# ---------------------------------------------------------------------------


def test_invoke_tool_emits_span_with_tracer() -> None:
    """A tool call emits a TOOL_CALL span when a tracer is configured."""
    tracer = _RecordingTracer()

    @tool()
    def fetch_data() -> str:
        return "hello"

    from flowwarden.tools import get_tool_registry
    spec = get_tool_registry()["fetch_data"]

    with guard(SIMPLE_POLICY, telemetry=tracer) as run:
        run.invoke_tool(spec, (), {})

    tool_spans = [s for s in tracer.spans if s["name"] == SpanName.TOOL_CALL]
    assert tool_spans, "Expected at least one TOOL_CALL span"
    attrs = tool_spans[0]["attributes"]
    assert attrs[AttrKey.TOOL_NAME] == "fetch_data"
    assert attrs[AttrKey.RUN_ID] == run.run_id
    assert attrs[AttrKey.SEMCONV_VERSION_KEY] == SEMCONV_VERSION


def test_invoke_tool_span_policy_decision() -> None:
    """The TOOL_CALL span includes the (normalised) policy decision."""
    tracer = _RecordingTracer()

    @tool()
    def safe_op() -> str:
        return "ok"

    from flowwarden.tools import get_tool_registry
    spec = get_tool_registry()["safe_op"]

    with guard(SIMPLE_POLICY, telemetry=tracer) as run:
        run.invoke_tool(spec, (), {})

    span = next(s for s in tracer.spans if s["name"] == SpanName.TOOL_CALL)
    assert span["attributes"][AttrKey.TOOL_POLICY_DECISION] in ("allow", "forbid", "redact")


def test_invoke_tool_no_span_without_tracer() -> None:
    """No spans are emitted when telemetry=None."""
    # Just confirm no AttributeError / side-effect occurs.
    @tool()
    def my_tool() -> str:
        return "data"

    from flowwarden.tools import get_tool_registry
    spec = get_tool_registry()["my_tool"]

    with guard(SIMPLE_POLICY) as run:
        result = run.invoke_tool(spec, (), {})
    assert result == "data"


# ---------------------------------------------------------------------------
# llm_call emits spans when telemetry is set
# ---------------------------------------------------------------------------


def test_llm_call_emits_span_with_tracer() -> None:
    """An LLM call emits an LLM_CALL span when a tracer is configured."""
    tracer = _RecordingTracer()

    with guard(SIMPLE_POLICY, telemetry=tracer) as run:
        run.llm_call("hello world", model="stub-model")

    llm_spans = [s for s in tracer.spans if s["name"] == SpanName.LLM_CALL]
    assert llm_spans, "Expected at least one LLM_CALL span"
    attrs = llm_spans[0]["attributes"]
    assert attrs[AttrKey.LLM_MODEL] == "stub-model"
    assert attrs[AttrKey.RUN_ID] == run.run_id
    assert attrs[AttrKey.SEMCONV_VERSION_KEY] == SEMCONV_VERSION


def test_llm_call_span_labels_are_json() -> None:
    """LLM_CALL span label attributes are valid JSON strings."""
    tracer = _RecordingTracer()

    with guard(SIMPLE_POLICY, telemetry=tracer) as run:
        run.llm_call("test prompt", model="stub")

    span = next(s for s in tracer.spans if s["name"] == SpanName.LLM_CALL)
    attrs = span["attributes"]
    # Should be parseable JSON lists.
    assert isinstance(json.loads(attrs[AttrKey.LLM_LABELS_IN]), list)
    assert isinstance(json.loads(attrs[AttrKey.LLM_LABELS_OUT]), list)
    assert isinstance(json.loads(attrs[AttrKey.LLM_MARKERS_IN]), list)
    assert isinstance(json.loads(attrs[AttrKey.LLM_MARKERS_OUT]), list)


def test_llm_call_no_span_without_tracer() -> None:
    """No spans are emitted on llm_call when telemetry=None."""
    with guard(SIMPLE_POLICY) as run:
        result = run.llm_call("hello", model="stub")
    assert isinstance(result, str)


# ---------------------------------------------------------------------------
# Robustness — tracer errors do not propagate
# ---------------------------------------------------------------------------


def test_tracer_error_does_not_propagate() -> None:
    """If the tracer raises, the tool call still succeeds."""

    class _BrokenTracer:
        def start_as_current_span(self, name: str, attributes: Any = None) -> Any:
            raise RuntimeError("tracer broken")

    @tool()
    def safe_fn() -> str:
        return "result"

    from flowwarden.tools import get_tool_registry
    spec = get_tool_registry()["safe_fn"]

    with guard(SIMPLE_POLICY, telemetry=_BrokenTracer()) as run:
        result = run.invoke_tool(spec, (), {})
    assert result == "result"


# ---------------------------------------------------------------------------
# semconv version present on all emitted spans
# ---------------------------------------------------------------------------


def test_all_emitted_spans_have_semconv_version() -> None:
    """Every span emitted by the runtime carries the semconv version attribute."""
    tracer = _RecordingTracer()

    @tool()
    def a_tool() -> str:
        return "x"

    from flowwarden.tools import get_tool_registry
    spec = get_tool_registry()["a_tool"]

    with guard(SIMPLE_POLICY, telemetry=tracer) as run:
        run.invoke_tool(spec, (), {})
        run.llm_call("prompt", model="m")

    for span in tracer.spans:
        assert AttrKey.SEMCONV_VERSION_KEY in span["attributes"], (
            f"span {span['name']!r} is missing semconv.version attribute"
        )
        assert span["attributes"][AttrKey.SEMCONV_VERSION_KEY] == SEMCONV_VERSION
