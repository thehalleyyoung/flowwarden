"""OpenTelemetry semantic conventions for ``agent-flow-trace`` spans.

This module defines the *stable* set of span names, attribute keys, metric
names, and event names that flowwarden uses when emitting OpenTelemetry
telemetry.  All constants live here so that downstream consumers (adapters,
test fixtures, dashboards, OTel collector configs) import from a single
source of truth.

The conventions are designed to be submitted to the OpenTelemetry Semantic
Conventions working group as a domain extension so that flowwarden traces are
interoperable with the wider observability ecosystem.

**Dependency policy**
Importing this module never requires ``opentelemetry-api``.  The optional
:class:`FlowwardenOTelAdapter` is a thin helper that *uses* the API if it is
installed, but silently falls back to no-ops otherwise.  Callers opt in
explicitly::

    from flowwarden.otel import FlowwardenOTelAdapter
    adapter = FlowwardenOTelAdapter.from_env()   # no-op unless OTel SDK present

**Vocabulary**
All decision / status values follow the flowwarden domain vocabulary (not the
internal runlog ALLCAPS form).  Normalisation to lowercase happens at the
boundary (see :func:`normalise_decision`).

  - ``"allow"``  — the policy permitted the flow
  - ``"forbid"`` — the policy forbade the flow (a ``FlowViolation`` was raised)

**Convention version**
:data:`SEMCONV_VERSION` tracks the revision of this file.  Increment it
(semver) whenever span/attribute/metric names change in a breaking way.
"""

from __future__ import annotations

import json
from typing import Any, Final

# ---------------------------------------------------------------------------
# Convention version
# ---------------------------------------------------------------------------

SEMCONV_VERSION: Final = "0.1.0"
"""Semver revision of these semantic conventions."""

# ---------------------------------------------------------------------------
# Span names
# ---------------------------------------------------------------------------


class SpanName:
    """Canonical span names for ``agent-flow-trace`` instrumentation.

    Use these constants as the ``name`` argument when starting a span so that
    OTel backends, dashboards, and alert rules do not need to hardcode strings.
    """

    AGENT_RUN: Final = "flowwarden.agent.run"
    """Top-level span enclosing a full guarded agent run."""

    TOOL_CALL: Final = "flowwarden.tool.call"
    """A single ``@tool``-decorated function invocation."""

    LLM_CALL: Final = "flowwarden.llm.call"
    """A call to any LLM back-end (OpenAI, Anthropic, Bedrock, vLLM …)."""

    POLICY_EVALUATE: Final = "flowwarden.policy.evaluate"
    """Policy evaluation against the current provenance graph."""

    SIDECHANNEL_EMBED: Final = "flowwarden.sidechannel.embed"
    """Injection of ``<fw:span>`` marker tags into an LLM prompt or tool arg."""

    SIDECHANNEL_PARSE: Final = "flowwarden.sidechannel.parse"
    """Extraction and validation of ``<fw:span>`` markers from LLM output."""

    EMBEDDING_ENCODE: Final = "flowwarden.embedding.encode"
    """Embedding-fallback encode step (used when markers are absent)."""

    PROVENANCE_WRITE: Final = "flowwarden.provenance.write"
    """Writing a provenance node or edge to the active store."""

    ATTEST: Final = "flowwarden.attest"
    """Generation of a signed :class:`~flowwarden.provenance.attestation.ProvenanceAttestation`."""

    VERIFY: Final = "flowwarden.verify"
    """Offline verification of a signed attestation bundle."""


# ---------------------------------------------------------------------------
# Attribute keys
# ---------------------------------------------------------------------------


class AttrKey:
    """Canonical attribute keys.

    Applied to spans and events.  High-cardinality attributes (``run.id``,
    ``provenance.node_id``, ``policy.rule_line``) must **not** be attached to
    metrics — see the docstring on each constant.

    Convention for types::

        str   – a human-readable or machine-parseable string
        int   – a non-negative integer count or index
        float – a ratio in [0, 1] or a duration in seconds
        json  – a JSON-serialised value (mark with ``(json)`` in table below)
    """

    # -- Run-level (all spans in a run share these) -------------------------

    RUN_ID: Final = "flowwarden.run.id"
    """Unique run identifier (str, high-cardinality — spans/events only)."""

    RUN_STATUS: Final = "flowwarden.run.status"
    """Outcome of the run: ``"ok"`` | ``"violated"`` | ``"error"`` (str)."""

    GRAPH_HASH: Final = "flowwarden.graph.hash"
    """``sha256:<hex>`` of the serialised provenance graph at run end (str)."""

    SEMCONV_VERSION_KEY: Final = "flowwarden.semconv.version"
    """Version of these semantic conventions in use (str)."""

    # -- Tool call ----------------------------------------------------------

    STEP: Final = "flowwarden.step"
    """Monotonic step counter within the run (int)."""

    TOOL_NAME: Final = "flowwarden.tool.name"
    """Name of the ``@tool``-decorated callable (str)."""

    TOOL_LABELS_IN: Final = "flowwarden.tool.labels_in"
    """JSON-serialised list of input label specs (json-str)."""

    TOOL_LABELS_OUT: Final = "flowwarden.tool.labels_out"
    """JSON-serialised list of output label specs (json-str)."""

    TOOL_POLICY_DECISION: Final = "flowwarden.tool.policy_decision"
    """Policy decision at the tool's sink: ``"allow"`` | ``"forbid"`` (str)."""

    TOOL_ERROR_TYPE: Final = "flowwarden.tool.error_type"
    """Exception class name if the tool raised (str, omitted on success)."""

    # -- LLM call -----------------------------------------------------------

    LLM_MODEL: Final = "flowwarden.llm.model"
    """Model identifier as reported by the back-end (str)."""

    LLM_LABELS_IN: Final = "flowwarden.llm.labels_in"
    """JSON-serialised list of label specs on tokens sent to the model (json-str)."""

    LLM_LABELS_OUT: Final = "flowwarden.llm.labels_out"
    """JSON-serialised list of label specs on tokens received (json-str)."""

    LLM_MARKERS_IN: Final = "flowwarden.llm.markers_in"
    """JSON list of marker span IDs found in the prompt (json-str)."""

    LLM_MARKERS_OUT: Final = "flowwarden.llm.markers_out"
    """JSON list of marker span IDs found in the response (json-str)."""

    LLM_ERROR_TYPE: Final = "flowwarden.llm.error_type"
    """Exception class name if the LLM call failed (str, omitted on success)."""

    # -- Policy -------------------------------------------------------------

    POLICY_CONTENT_URI: Final = "flowwarden.policy.content_uri"
    """``policy.fw@sha256:<hex>`` content-address of the active policy (str)."""

    POLICY_DECISION: Final = "flowwarden.policy.decision"
    """Policy evaluation outcome: ``"allow"`` | ``"forbid"`` (str)."""

    POLICY_RULE_ID: Final = "flowwarden.policy.rule_id"
    """Stable rule identifier (str, e.g. ``"forbid.pii_to_email"``).
    Prefer this over raw rule text for cardinality safety."""

    POLICY_RULE_LINE: Final = "flowwarden.policy.rule_line"
    """Source-file line number of the fired rule (int, spans/events only)."""

    POLICY_EVALUATION_MS: Final = "flowwarden.policy.evaluation_ms"
    """Wall-clock time of the policy evaluation in milliseconds (float)."""

    # -- Label --------------------------------------------------------------

    LABEL_NAME: Final = "flowwarden.label.name"
    """Label name (str), e.g. ``"pii"``."""

    LABEL_LEVEL: Final = "flowwarden.label.level"
    """Label confidentiality level (str): one of
    ``public`` | ``internal`` | ``confidential`` | ``restricted`` | ``secret``."""

    # -- Provenance ---------------------------------------------------------

    PROVENANCE_NODE_ID: Final = "flowwarden.provenance.node_id"
    """Provenance graph node identifier (str, high-cardinality — spans only)."""

    PROVENANCE_BYTES_VIA_MARKER: Final = "flowwarden.provenance.bytes_via_marker"
    """Number of tracked output bytes whose labels came from a parsed marker (int)."""

    PROVENANCE_BYTES_VIA_FALLBACK: Final = "flowwarden.provenance.bytes_via_fallback"
    """Number of tracked output bytes whose labels came from embedding fallback (int)."""

    PROVENANCE_BYTES_UNKNOWN: Final = "flowwarden.provenance.bytes_unknown"
    """Number of output bytes with unknown label provenance (int)."""

    COVERAGE_CONFIDENCE_LOWER_BOUND: Final = "flowwarden.coverage.confidence_lower_bound"
    """90%-confidence lower bound on label-coverage ratio in [0, 1] (float)."""

    # -- Attestation / verification ----------------------------------------

    ATTESTATION_ID: Final = "flowwarden.attestation.id"
    """SHA-256 content address of the attestation bundle (str)."""

    ATTESTATION_RESULT: Final = "flowwarden.attestation.result"
    """Outcome of attestation generation: ``"ok"`` | ``"error"`` (str)."""

    VERIFY_RESULT: Final = "flowwarden.verify.result"
    """Outcome of offline verification: ``"valid"`` | ``"invalid"`` | ``"error"`` (str)."""

    VERIFY_DURATION_MS: Final = "flowwarden.verify.duration_ms"
    """Wall-clock time of the offline verification pass in milliseconds (float)."""


# ---------------------------------------------------------------------------
# Metric names
# ---------------------------------------------------------------------------


class MetricName:
    """Canonical metric names.

    Units follow OTel conventions (all durations in milliseconds as annotated;
    future revisions may migrate to seconds for full OTel unit-system parity).
    Cardinality-safe attributes for each metric are listed in the docstring.

    **Safe metric attributes** (low-cardinality only):

    - :attr:`AttrKey.TOOL_NAME`
    - :attr:`AttrKey.TOOL_POLICY_DECISION`
    - :attr:`AttrKey.POLICY_DECISION`
    - :attr:`AttrKey.LABEL_NAME`
    - :attr:`AttrKey.LABEL_LEVEL`
    - :attr:`AttrKey.LLM_MODEL`
    """

    TOOL_CALLS: Final = "flowwarden.tool.calls"
    """Counter: number of ``@tool`` invocations.
    Recommended attributes: :attr:`AttrKey.TOOL_NAME`,
    :attr:`AttrKey.TOOL_POLICY_DECISION`."""

    POLICY_DECISIONS: Final = "flowwarden.policy.decisions"
    """Counter: number of policy evaluation decisions.
    Recommended attributes: :attr:`AttrKey.POLICY_DECISION`."""

    RUNTIME_OVERHEAD: Final = "flowwarden.runtime.overhead"
    """Histogram: per-call runtime overhead added by flowwarden middleware
    (unit: ms).  Must not include LLM latency."""

    LABEL_COVERAGE_RATIO: Final = "flowwarden.label.coverage_ratio"
    """Gauge: fraction of output bytes whose label provenance is known
    (0.0 = all unknown, 1.0 = fully tracked)."""

    PROVENANCE_NODE_COUNT: Final = "flowwarden.provenance.node_count"
    """UpDown counter: number of nodes in the active provenance graph."""


# ---------------------------------------------------------------------------
# Event names
# ---------------------------------------------------------------------------


class EventName:
    """Canonical event (log record) names emitted as OTel *log events*.

    Events are recorded with :meth:`span.add_event(name, attributes={...})`.
    """

    FLOW_VIOLATION: Final = "flowwarden.flow_violation"
    """A ``FlowViolation`` was raised.
    Attributes: :attr:`AttrKey.POLICY_RULE_ID`, :attr:`AttrKey.POLICY_RULE_LINE`,
    :attr:`AttrKey.TOOL_NAME`, :attr:`AttrKey.LABEL_NAME`."""

    LABEL_REDACTED: Final = "flowwarden.label.redacted"
    """A label-triggered redaction replaced a span with ``[REDACTED:…]``.
    Attributes: :attr:`AttrKey.LABEL_NAME`, ``"flowwarden.label.byte_count"``."""

    MARKER_STRIP_DETECTED: Final = "flowwarden.marker.strip_detected"
    """Adversarial marker-stripping was detected (expected markers absent in output).
    Attributes: :attr:`AttrKey.LLM_MODEL`, ``"flowwarden.marker.missing_ids"``."""

    EMBEDDING_FALLBACK_USED: Final = "flowwarden.embedding.fallback_used"
    """Embedding-based fallback triggered because markers were absent or stripped.
    Attributes: :attr:`AttrKey.LLM_MODEL`, :attr:`AttrKey.LABEL_NAME`."""

    POLICY_GRACEFUL_DEGRADATION: Final = "flowwarden.policy.graceful_degradation"
    """Policy evaluation failed closed due to an error; agent blocked.
    Attributes: ``"flowwarden.policy.error_type"``."""

    PROVENANCE_OOM_SKIP: Final = "flowwarden.provenance.oom_skip"
    """Provenance store skipped a write due to memory pressure.
    Attributes: :attr:`AttrKey.PROVENANCE_NODE_ID`."""


# ---------------------------------------------------------------------------
# Decision vocabulary helpers
# ---------------------------------------------------------------------------

_RUNLOG_DECISION_MAP: dict[str, str] = {
    "allow": "allow",
    "ALLOW": "allow",
    "forbid": "forbid",
    "FORBID": "forbid",
    "deny": "forbid",
    "DENY": "forbid",
}


def normalise_decision(raw: str) -> str:
    """Normalise a policy decision string to OTel vocabulary.

    Maps all spellings used in the internal runlog / evaluator
    (``"ALLOW"``, ``"FORBID"``, ``"DENY"``) to the stable OTel values
    ``"allow"`` or ``"forbid"``.

    Raises :class:`ValueError` for unknown inputs.
    """
    try:
        return _RUNLOG_DECISION_MAP[raw]
    except KeyError:
        raise ValueError(
            f"Unknown policy decision {raw!r}; expected one of "
            f"{sorted(_RUNLOG_DECISION_MAP)}"
        )


# ---------------------------------------------------------------------------
# Optional OTel adapter
# ---------------------------------------------------------------------------


class FlowwardenOTelAdapter:
    """Thin helper that bridges flowwarden runlog events to OTel spans.

    This class **never fails** on import or construction, even when the
    ``opentelemetry-api`` package is not installed.  Callers must check
    :attr:`otel_available` before relying on actual span emission.

    Usage::

        from flowwarden.otel import FlowwardenOTelAdapter
        adapter = FlowwardenOTelAdapter.from_env()
        # ... run agent ...
        spans = adapter.spans_from_runlog(runlog)  # no-op list if OTel absent

    The design is intentionally minimal: record spans from a completed
    :class:`~flowwarden.runlog.RunLog` rather than wiring into the hot path.
    For live instrumentation wire an OTel ``Tracer`` into the runtime directly
    using the constants defined in this module.
    """

    def __init__(self, *, enabled: bool = True) -> None:
        self._enabled = enabled
        self._tracer: Any = None  # opentelemetry.trace.Tracer | None

        if enabled:
            try:
                import opentelemetry.trace as _trace  # type: ignore[import-not-found]

                self._tracer = _trace.get_tracer(
                    instrumenting_module_name="flowwarden",
                    instrumenting_library_version=SEMCONV_VERSION,
                )
            except ImportError:
                pass

    @classmethod
    def from_env(cls) -> "FlowwardenOTelAdapter":
        """Construct, honouring ``FLOWWARDEN_OTEL_ENABLED`` env-var.

        Set ``FLOWWARDEN_OTEL_ENABLED=0`` to disable even when the SDK is
        installed.
        """
        import os

        enabled = os.environ.get("FLOWWARDEN_OTEL_ENABLED", "1").strip() not in (
            "0", "false", "no", "off", "",
        )
        return cls(enabled=enabled)

    @property
    def otel_available(self) -> bool:
        """True iff ``opentelemetry-api`` is installed and a Tracer is ready."""
        return self._tracer is not None

    def spans_from_runlog(self, runlog: Any) -> list[dict[str, Any]]:
        """Convert a :class:`~flowwarden.runlog.RunLog` into a list of span dicts.

        Each dict has the keys expected by OTel SDK exporters
        (``name``, ``attributes``, ``start_time``, ``end_time``, ``events``).
        Returns an empty list when OTel is unavailable or the adapter is
        disabled.

        This is a *best-effort* reconstruction from the completed runlog,
        not live instrumentation.  Use the constants in :class:`SpanName` and
        :class:`AttrKey` to wire live spans into the runtime middleware for
        production use.
        """
        if not self._enabled:
            return []
        events = getattr(runlog, "events", None)
        if not events:
            return []
        return _runlog_to_spans(events)

    def record_from_runlog(self, runlog: Any) -> None:
        """Record spans from *runlog* via the active OTel SDK tracer.

        No-op when :attr:`otel_available` is ``False``.
        """
        if not self.otel_available:
            return
        for span_dict in self.spans_from_runlog(runlog):
            _emit_span_dict(self._tracer, span_dict)


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _runlog_to_spans(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Convert raw runlog event dicts to a flat list of OTel-style span dicts."""
    spans: list[dict[str, Any]] = []
    run_id: str = ""
    policy_uri: str = ""
    run_start_ts: float = 0.0

    for ev in events:
        event_type = ev.get("event", "")
        ts: float = ev.get("ts", 0.0)

        if event_type == "run_start":
            run_id = ev.get("run_id", "")
            policy_uri = ev.get("policy_version", "")
            run_start_ts = ts

        elif event_type == "tool_call":
            decision_raw = ev.get("policy_decision", "")
            decision = normalise_decision(decision_raw) if decision_raw else ""
            span: dict[str, Any] = {
                "name": SpanName.TOOL_CALL,
                "start_time": ts,
                "end_time": ts,
                "attributes": {
                    AttrKey.RUN_ID: run_id,
                    AttrKey.STEP: ev.get("step", 0),
                    AttrKey.TOOL_NAME: ev.get("name", ""),
                    AttrKey.TOOL_LABELS_IN: json.dumps(ev.get("labels_in", [])),
                    AttrKey.TOOL_LABELS_OUT: json.dumps(ev.get("labels_out", [])),
                    AttrKey.PROVENANCE_NODE_ID: ev.get("node_id", ""),
                    AttrKey.SEMCONV_VERSION_KEY: SEMCONV_VERSION,
                },
                "events": [],
            }
            if decision:
                span["attributes"][AttrKey.TOOL_POLICY_DECISION] = decision
            if policy_uri:
                span["attributes"][AttrKey.POLICY_CONTENT_URI] = policy_uri
            spans.append(span)

        elif event_type == "llm_call":
            span = {
                "name": SpanName.LLM_CALL,
                "start_time": ts,
                "end_time": ts,
                "attributes": {
                    AttrKey.RUN_ID: run_id,
                    AttrKey.STEP: ev.get("step", 0),
                    AttrKey.LLM_MODEL: ev.get("model", ""),
                    AttrKey.LLM_LABELS_IN: json.dumps(ev.get("labels_in", [])),
                    AttrKey.LLM_LABELS_OUT: json.dumps(ev.get("labels_out", [])),
                    AttrKey.LLM_MARKERS_IN: json.dumps(ev.get("markers_in", [])),
                    AttrKey.LLM_MARKERS_OUT: json.dumps(ev.get("markers_out", [])),
                    AttrKey.PROVENANCE_NODE_ID: ev.get("node_id", ""),
                    AttrKey.SEMCONV_VERSION_KEY: SEMCONV_VERSION,
                },
                "events": [],
            }
            spans.append(span)

        elif event_type == "violation":
            # Attach as an event on the most recent span, or emit standalone.
            violation_event = {
                "name": EventName.FLOW_VIOLATION,
                "timestamp": ts,
                "attributes": {
                    AttrKey.POLICY_RULE_LINE: ev.get("rule_line", 0),
                    AttrKey.TOOL_NAME: ev.get("sink", ""),
                    AttrKey.LABEL_NAME: json.dumps(ev.get("labels", [])),
                },
            }
            if spans:
                spans[-1]["events"].append(violation_event)

        elif event_type == "run_end":
            run_span: dict[str, Any] = {
                "name": SpanName.AGENT_RUN,
                "start_time": run_start_ts,
                "end_time": ts,
                "attributes": {
                    AttrKey.RUN_ID: run_id,
                    AttrKey.GRAPH_HASH: ev.get("graph_hash", ""),
                    AttrKey.POLICY_CONTENT_URI: policy_uri,
                    AttrKey.SEMCONV_VERSION_KEY: SEMCONV_VERSION,
                },
                "events": [],
            }
            spans.append(run_span)

    return spans


def _emit_span_dict(tracer: Any, span_dict: dict[str, Any]) -> None:
    """Best-effort emission of a span dict via a live OTel tracer."""
    try:
        import opentelemetry.trace as _trace  # type: ignore[import-not-found]

        with tracer.start_as_current_span(
            span_dict["name"],
            attributes=span_dict.get("attributes", {}),
        ) as span:
            for ev in span_dict.get("events", []):
                span.add_event(ev["name"], attributes=ev.get("attributes", {}))
    except Exception:  # noqa: BLE001
        pass


# ---------------------------------------------------------------------------
# __all__
# ---------------------------------------------------------------------------

__all__ = [
    "SEMCONV_VERSION",
    "SpanName",
    "AttrKey",
    "MetricName",
    "EventName",
    "normalise_decision",
    "FlowwardenOTelAdapter",
    "record_span",
    "spans_from_runlog",
]


def record_span(
    name: str,
    attributes: "dict[str, Any] | None" = None,
    *,
    events: "list[dict[str, Any]] | None" = None,
    tracer: "Any" = None,
) -> None:
    """Emit a single OTel span, no-op when ``opentelemetry-api`` is absent.

    This is the low-level building block used by the flowwarden runtime to
    emit spans without requiring callers to manage a :class:`Tracer` object.
    The function is safe to call from any context — if ``opentelemetry-api``
    is not installed, or if the global tracer provider is a no-op (the
    default when no SDK is configured), the call returns immediately with no
    side-effects.

    Args:
        name: Span name.  Use constants from :class:`SpanName`.
        attributes: Span attributes.  Use constants from :class:`AttrKey` as
            keys.  Values must be OTel-compatible scalars (str, int, float,
            bool) or sequences thereof.
        events: Optional list of event dicts, each with ``"name"`` and
            optional ``"attributes"`` keys, added via ``span.add_event()``.
        tracer: Optional explicit ``opentelemetry.trace.Tracer``.  When
            *None*, the global tracer is obtained via
            ``opentelemetry.trace.get_tracer("flowwarden")``.
    """
    try:
        import opentelemetry.trace as _trace  # type: ignore[import-not-found]
    except ImportError:
        if tracer is None:
            return
        _trace = None  # type: ignore[assignment]

    _tracer = tracer
    if _tracer is None:
        try:
            assert _trace is not None
            _tracer = _trace.get_tracer(
                instrumenting_module_name="flowwarden",
                instrumenting_library_version=SEMCONV_VERSION,
            )
        except Exception:  # noqa: BLE001
            return

    try:
        with _tracer.start_as_current_span(
            name,
            attributes=attributes or {},
        ) as span:
            for ev in (events or []):
                span.add_event(
                    ev.get("name", ""),
                    attributes=ev.get("attributes", {}),
                )
    except Exception:  # noqa: BLE001
        pass


def spans_from_runlog(runlog: "Any") -> "list[dict[str, Any]]":
    """Convert a :class:`~flowwarden.runlog.RunLog` into OTel-style span dicts.

    Convenience module-level wrapper around
    :meth:`FlowwardenOTelAdapter.spans_from_runlog`.  Returns an empty list
    when called without *opentelemetry-api* installed — the conversion is
    pure-Python and always works.

    Args:
        runlog: A :class:`~flowwarden.runlog.RunLog` instance (or any object
            with an ``events`` attribute that is a list of event dicts).

    Returns:
        List of span dicts with ``name``, ``attributes``, ``start_time``,
        ``end_time``, and ``events`` keys.
    """
    events = getattr(runlog, "events", None)
    if not events:
        return []
    return _runlog_to_spans(events)
