"""Tests for flowwarden.otel semantic conventions module.

Covers:
- All exported constants are non-empty strings.
- Attribute key names follow the ``flowwarden.*`` namespace.
- Span/metric/event name constants are distinct.
- The module is importable without opentelemetry installed.
- ``normalise_decision`` maps all known spellings correctly.
- ``FlowwardenOTelAdapter`` constructs and behaves gracefully.
- ``spans_from_runlog`` produces well-formed span dicts from a sample runlog.
- Attribute naming convention: only lowercase, dots, underscores — no spaces.
"""
from __future__ import annotations

import json
import re
import sys
import types

import pytest

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_ATTR_KEY_RE = re.compile(r"^flowwarden(\.[a-z0-9_]+)+$")
_SPAN_NAME_RE = re.compile(r"^flowwarden(\.[a-z0-9_]+)+$")
_METRIC_NAME_RE = re.compile(r"^flowwarden(\.[a-z0-9_]+)+$")
_EVENT_NAME_RE = re.compile(r"^flowwarden(\.[a-z0-9_]+)+$")


def _all_string_class_attrs(cls: type) -> list[tuple[str, object]]:
    """Return all class-level attributes that are plain strings (not dunder)."""
    return [
        (name, val)
        for name, val in vars(cls).items()
        if not name.startswith("_") and isinstance(val, str)
    ]


# ---------------------------------------------------------------------------
# Import
# ---------------------------------------------------------------------------


def test_module_importable_without_otel() -> None:
    """The module must import even when opentelemetry is absent."""
    # Temporarily shadow opentelemetry if present so we exercise the fallback.
    _saved = sys.modules.get("opentelemetry")
    _saved_trace = sys.modules.get("opentelemetry.trace")
    sys.modules["opentelemetry"] = None  # type: ignore[assignment]
    sys.modules["opentelemetry.trace"] = None  # type: ignore[assignment]
    try:
        # Force reimport.
        if "flowwarden.otel" in sys.modules:
            del sys.modules["flowwarden.otel"]
        import flowwarden.otel as otel_mod  # noqa: F401

        assert otel_mod.SEMCONV_VERSION
    finally:
        if _saved is None:
            sys.modules.pop("opentelemetry", None)
        else:
            sys.modules["opentelemetry"] = _saved
        if _saved_trace is None:
            sys.modules.pop("opentelemetry.trace", None)
        else:
            sys.modules["opentelemetry.trace"] = _saved_trace
        # Restore canonical module.
        if "flowwarden.otel" in sys.modules:
            del sys.modules["flowwarden.otel"]
        import flowwarden.otel  # noqa: F401


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------


def test_semconv_version_is_semver() -> None:
    from flowwarden.otel import SEMCONV_VERSION

    parts = SEMCONV_VERSION.split(".")
    assert len(parts) == 3
    assert all(p.isdigit() for p in parts)


def test_all_exports_present() -> None:
    from flowwarden import otel

    for name in otel.__all__:
        assert hasattr(otel, name), f"__all__ entry {name!r} not found"


# ---------------------------------------------------------------------------
# SpanName
# ---------------------------------------------------------------------------


def test_span_names_are_non_empty() -> None:
    from flowwarden.otel import SpanName

    for name, val in _all_string_class_attrs(SpanName):
        assert val, f"SpanName.{name} is empty"


def test_span_names_match_convention() -> None:
    from flowwarden.otel import SpanName

    for name, val in _all_string_class_attrs(SpanName):
        assert _SPAN_NAME_RE.match(val), (
            f"SpanName.{name} = {val!r} does not match {_SPAN_NAME_RE.pattern}"
        )


def test_span_names_are_distinct() -> None:
    from flowwarden.otel import SpanName

    values = [val for _, val in _all_string_class_attrs(SpanName)]
    assert len(values) == len(set(values)), "Duplicate span names found"


# ---------------------------------------------------------------------------
# AttrKey
# ---------------------------------------------------------------------------


def test_attr_keys_are_non_empty() -> None:
    from flowwarden.otel import AttrKey

    for name, val in _all_string_class_attrs(AttrKey):
        assert val, f"AttrKey.{name} is empty"


def test_attr_keys_match_namespace() -> None:
    from flowwarden.otel import AttrKey

    for name, val in _all_string_class_attrs(AttrKey):
        assert _ATTR_KEY_RE.match(val), (
            f"AttrKey.{name} = {val!r} does not match {_ATTR_KEY_RE.pattern}"
        )


def test_attr_keys_are_distinct() -> None:
    from flowwarden.otel import AttrKey

    values = [val for _, val in _all_string_class_attrs(AttrKey)]
    assert len(values) == len(set(values)), "Duplicate attribute keys found"


# ---------------------------------------------------------------------------
# MetricName
# ---------------------------------------------------------------------------


def test_metric_names_are_non_empty() -> None:
    from flowwarden.otel import MetricName

    for name, val in _all_string_class_attrs(MetricName):
        assert val, f"MetricName.{name} is empty"


def test_metric_names_match_convention() -> None:
    from flowwarden.otel import MetricName

    for name, val in _all_string_class_attrs(MetricName):
        assert _METRIC_NAME_RE.match(val), (
            f"MetricName.{name} = {val!r} does not match {_METRIC_NAME_RE.pattern}"
        )


def test_metric_names_are_distinct() -> None:
    from flowwarden.otel import MetricName

    values = [val for _, val in _all_string_class_attrs(MetricName)]
    assert len(values) == len(set(values)), "Duplicate metric names found"


# ---------------------------------------------------------------------------
# EventName
# ---------------------------------------------------------------------------


def test_event_names_are_non_empty() -> None:
    from flowwarden.otel import EventName

    for name, val in _all_string_class_attrs(EventName):
        assert val, f"EventName.{name} is empty"


def test_event_names_match_convention() -> None:
    from flowwarden.otel import EventName

    for name, val in _all_string_class_attrs(EventName):
        assert _EVENT_NAME_RE.match(val), (
            f"EventName.{name} = {val!r} does not match {_EVENT_NAME_RE.pattern}"
        )


def test_event_names_are_distinct() -> None:
    from flowwarden.otel import EventName

    values = [val for _, val in _all_string_class_attrs(EventName)]
    assert len(values) == len(set(values)), "Duplicate event names found"


# ---------------------------------------------------------------------------
# Decision normalisation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("allow", "allow"),
        ("ALLOW", "allow"),
        ("forbid", "forbid"),
        ("FORBID", "forbid"),
        ("deny", "forbid"),
        ("DENY", "forbid"),
    ],
)
def test_normalise_decision_known(raw: str, expected: str) -> None:
    from flowwarden.otel import normalise_decision

    assert normalise_decision(raw) == expected


def test_normalise_decision_unknown_raises() -> None:
    from flowwarden.otel import normalise_decision

    with pytest.raises(ValueError, match="Unknown policy decision"):
        normalise_decision("maybe")


# ---------------------------------------------------------------------------
# FlowwardenOTelAdapter — basic construction
# ---------------------------------------------------------------------------


def test_adapter_constructs_without_otel() -> None:
    """Adapter must not raise even when opentelemetry is absent."""
    from flowwarden.otel import FlowwardenOTelAdapter

    adapter = FlowwardenOTelAdapter(enabled=True)
    # otel_available might be True or False depending on install — just no crash.
    assert isinstance(adapter.otel_available, bool)


def test_adapter_disabled_returns_empty_spans() -> None:
    from flowwarden.otel import FlowwardenOTelAdapter

    adapter = FlowwardenOTelAdapter(enabled=False)
    assert adapter.spans_from_runlog(None) == []
    assert adapter.spans_from_runlog(object()) == []


def test_adapter_from_env_disabled(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FLOWWARDEN_OTEL_ENABLED", "0")
    from flowwarden.otel import FlowwardenOTelAdapter

    adapter = FlowwardenOTelAdapter.from_env()
    assert adapter.spans_from_runlog(object()) == []


@pytest.mark.parametrize("val", ["false", "no", "off", ""])
def test_adapter_from_env_all_falsy(monkeypatch: pytest.MonkeyPatch, val: str) -> None:
    monkeypatch.setenv("FLOWWARDEN_OTEL_ENABLED", val)
    from flowwarden.otel import FlowwardenOTelAdapter

    adapter = FlowwardenOTelAdapter.from_env()
    assert adapter.spans_from_runlog(object()) == []


# ---------------------------------------------------------------------------
# spans_from_runlog
# ---------------------------------------------------------------------------


_SAMPLE_EVENTS = [
    {"event": "run_start", "run_id": "run-abc123", "policy_version": "starter.fw@sha256:dead", "ts": 1.0},
    {
        "event": "tool_call",
        "step": 1,
        "node_id": "t1",
        "name": "lookup_customer",
        "labels_in": [],
        "labels_out": ["pii"],
        "policy_decision": "ALLOW",
        "ts": 1.05,
    },
    {
        "event": "llm_call",
        "step": 2,
        "node_id": "l1",
        "model": "gpt-4o-2026-03",
        "labels_in": ["pii"],
        "labels_out": ["pii"],
        "markers_in": ["span-1"],
        "markers_out": ["span-1"],
        "ts": 1.10,
    },
    {
        "event": "violation",
        "step": 3,
        "rule_line": 5,
        "sink": "send_email",
        "labels": ["pii"],
        "ts": 1.15,
    },
    {"event": "run_end", "run_id": "run-abc123", "graph_hash": "sha256:beef", "ts": 1.20},
]


class _FakeRunLog:
    def __init__(self, events: list) -> None:
        self.events = events


def test_spans_from_runlog_returns_list() -> None:
    from flowwarden.otel import FlowwardenOTelAdapter

    adapter = FlowwardenOTelAdapter(enabled=True)
    rl = _FakeRunLog(_SAMPLE_EVENTS)
    spans = adapter.spans_from_runlog(rl)
    assert isinstance(spans, list)
    assert len(spans) >= 1


def test_spans_from_runlog_tool_call_span() -> None:
    from flowwarden.otel import FlowwardenOTelAdapter, SpanName, AttrKey

    adapter = FlowwardenOTelAdapter(enabled=True)
    rl = _FakeRunLog(_SAMPLE_EVENTS)
    spans = adapter.spans_from_runlog(rl)

    tool_spans = [s for s in spans if s["name"] == SpanName.TOOL_CALL]
    assert tool_spans, "No tool.call span produced"
    ts = tool_spans[0]
    attrs = ts["attributes"]
    assert attrs[AttrKey.TOOL_NAME] == "lookup_customer"
    assert attrs[AttrKey.TOOL_POLICY_DECISION] == "allow"  # normalised
    assert attrs[AttrKey.RUN_ID] == "run-abc123"
    labels_out = json.loads(attrs[AttrKey.TOOL_LABELS_OUT])
    assert "pii" in labels_out


def test_spans_from_runlog_llm_call_span() -> None:
    from flowwarden.otel import FlowwardenOTelAdapter, SpanName, AttrKey

    adapter = FlowwardenOTelAdapter(enabled=True)
    rl = _FakeRunLog(_SAMPLE_EVENTS)
    spans = adapter.spans_from_runlog(rl)

    llm_spans = [s for s in spans if s["name"] == SpanName.LLM_CALL]
    assert llm_spans
    attrs = llm_spans[0]["attributes"]
    assert attrs[AttrKey.LLM_MODEL] == "gpt-4o-2026-03"


def test_spans_from_runlog_violation_event_attached() -> None:
    from flowwarden.otel import FlowwardenOTelAdapter, EventName

    adapter = FlowwardenOTelAdapter(enabled=True)
    rl = _FakeRunLog(_SAMPLE_EVENTS)
    spans = adapter.spans_from_runlog(rl)

    all_events = [ev for s in spans for ev in s.get("events", [])]
    violation_events = [ev for ev in all_events if ev["name"] == EventName.FLOW_VIOLATION]
    assert violation_events, "No flow_violation event produced"


def test_spans_from_runlog_agent_run_span() -> None:
    from flowwarden.otel import FlowwardenOTelAdapter, SpanName, AttrKey

    adapter = FlowwardenOTelAdapter(enabled=True)
    rl = _FakeRunLog(_SAMPLE_EVENTS)
    spans = adapter.spans_from_runlog(rl)

    run_spans = [s for s in spans if s["name"] == SpanName.AGENT_RUN]
    assert run_spans, "No agent.run span produced"
    attrs = run_spans[0]["attributes"]
    assert attrs[AttrKey.GRAPH_HASH] == "sha256:beef"


def test_spans_from_runlog_empty_events() -> None:
    from flowwarden.otel import FlowwardenOTelAdapter

    adapter = FlowwardenOTelAdapter(enabled=True)
    spans = adapter.spans_from_runlog(_FakeRunLog([]))
    assert spans == []


def test_spans_from_runlog_semconv_version_attribute() -> None:
    from flowwarden.otel import FlowwardenOTelAdapter, AttrKey, SEMCONV_VERSION

    adapter = FlowwardenOTelAdapter(enabled=True)
    rl = _FakeRunLog(_SAMPLE_EVENTS)
    spans = adapter.spans_from_runlog(rl)
    versioned = [
        s for s in spans if s.get("attributes", {}).get(AttrKey.SEMCONV_VERSION_KEY) == SEMCONV_VERSION
    ]
    assert versioned, "No span carries the semconv.version attribute"
