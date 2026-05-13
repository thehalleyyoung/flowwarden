# OpenTelemetry Semantic Conventions for `agent-flow-trace`

This document defines the OpenTelemetry semantic conventions shipped in
`flowwarden/otel.py` and submitted to the OTel Semantic Conventions working
group as a domain extension for LLM-agent information-flow tracing.

All Python constants are importable from `flowwarden.otel`:

```python
from flowwarden.otel import SpanName, AttrKey, MetricName, EventName, SEMCONV_VERSION
```

Convention version: see `flowwarden.otel.SEMCONV_VERSION` (currently `0.1.0`).

---

## Span Hierarchy

A typical guarded agent run produces the following span tree:

```
flowwarden.agent.run                           (root)
├── flowwarden.tool.call  [step=1, name="lookup_customer"]
├── flowwarden.llm.call   [step=2, model="gpt-4o-2026-03"]
│     └── event: flowwarden.embedding.fallback_used   (if markers stripped)
├── flowwarden.policy.evaluate
│     └── event: flowwarden.flow_violation            (if policy fires)
├── flowwarden.tool.call  [step=3, name="send_email",
│                          tool.policy_decision="forbid"]
│     └── event: flowwarden.label.redacted
└── flowwarden.attest
```

Each child span shares the parent's `flowwarden.run.id` attribute for
correlation back to the provenance graph and runlog.

---

## Span Names

| Constant | Value | Description |
|---|---|---|
| `SpanName.AGENT_RUN` | `flowwarden.agent.run` | Full guarded agent run (root span) |
| `SpanName.TOOL_CALL` | `flowwarden.tool.call` | Single `@tool`-decorated invocation |
| `SpanName.LLM_CALL` | `flowwarden.llm.call` | LLM back-end call (any provider) |
| `SpanName.POLICY_EVALUATE` | `flowwarden.policy.evaluate` | Policy evaluation pass |
| `SpanName.SIDECHANNEL_EMBED` | `flowwarden.sidechannel.embed` | `<fw:span>` marker injection |
| `SpanName.SIDECHANNEL_PARSE` | `flowwarden.sidechannel.parse` | Marker extraction from LLM output |
| `SpanName.EMBEDDING_ENCODE` | `flowwarden.embedding.encode` | Embedding-fallback encode step |
| `SpanName.PROVENANCE_WRITE` | `flowwarden.provenance.write` | Provenance node/edge write |
| `SpanName.ATTEST` | `flowwarden.attest` | Attestation generation |
| `SpanName.VERIFY` | `flowwarden.verify` | Offline attestation verification |

---

## Attribute Keys

### Run-level (all spans in a run)

| Constant | Key | Type | Cardinality | Description |
|---|---|---|---|---|
| `AttrKey.RUN_ID` | `flowwarden.run.id` | string | high | Unique run identifier |
| `AttrKey.RUN_STATUS` | `flowwarden.run.status` | string | low | `"ok"` \| `"violated"` \| `"error"` |
| `AttrKey.GRAPH_HASH` | `flowwarden.graph.hash` | string | high | `sha256:<hex>` of provenance graph |
| `AttrKey.SEMCONV_VERSION_KEY` | `flowwarden.semconv.version` | string | low | Convention version (e.g. `"0.1.0"`) |

### Tool call

| Constant | Key | Type | Cardinality | Description |
|---|---|---|---|---|
| `AttrKey.STEP` | `flowwarden.step` | int | medium | Monotonic step counter within the run |
| `AttrKey.TOOL_NAME` | `flowwarden.tool.name` | string | low | `@tool` callable name |
| `AttrKey.TOOL_LABELS_IN` | `flowwarden.tool.labels_in` | json-str | — | Input label specs (JSON array) |
| `AttrKey.TOOL_LABELS_OUT` | `flowwarden.tool.labels_out` | json-str | — | Output label specs (JSON array) |
| `AttrKey.TOOL_POLICY_DECISION` | `flowwarden.tool.policy_decision` | string | low | `"allow"` \| `"forbid"` |
| `AttrKey.TOOL_ERROR_TYPE` | `flowwarden.tool.error_type` | string | low | Exception class name (omitted on success) |

### LLM call

| Constant | Key | Type | Cardinality | Description |
|---|---|---|---|---|
| `AttrKey.LLM_MODEL` | `flowwarden.llm.model` | string | low | Model identifier |
| `AttrKey.LLM_LABELS_IN` | `flowwarden.llm.labels_in` | json-str | — | Labels on tokens sent |
| `AttrKey.LLM_LABELS_OUT` | `flowwarden.llm.labels_out` | json-str | — | Labels on tokens received |
| `AttrKey.LLM_MARKERS_IN` | `flowwarden.llm.markers_in` | json-str | — | Marker IDs found in prompt |
| `AttrKey.LLM_MARKERS_OUT` | `flowwarden.llm.markers_out` | json-str | — | Marker IDs found in response |
| `AttrKey.LLM_ERROR_TYPE` | `flowwarden.llm.error_type` | string | low | Exception class name |

### Policy

| Constant | Key | Type | Cardinality | Description |
|---|---|---|---|---|
| `AttrKey.POLICY_CONTENT_URI` | `flowwarden.policy.content_uri` | string | low | `policy.fw@sha256:<hex>` |
| `AttrKey.POLICY_DECISION` | `flowwarden.policy.decision` | string | low | `"allow"` \| `"forbid"` |
| `AttrKey.POLICY_RULE_ID` | `flowwarden.policy.rule_id` | string | low | Stable rule identifier |
| `AttrKey.POLICY_RULE_LINE` | `flowwarden.policy.rule_line` | int | medium | Source line of fired rule (**span/event only**) |
| `AttrKey.POLICY_EVALUATION_MS` | `flowwarden.policy.evaluation_ms` | float | — | Evaluation wall-clock (ms) |

### Label

| Constant | Key | Type | Description |
|---|---|---|---|
| `AttrKey.LABEL_NAME` | `flowwarden.label.name` | string | Label name (e.g. `"pii"`) |
| `AttrKey.LABEL_LEVEL` | `flowwarden.label.level` | string | `public` \| `internal` \| `confidential` \| `restricted` \| `secret` |

### Provenance

| Constant | Key | Type | Cardinality | Description |
|---|---|---|---|---|
| `AttrKey.PROVENANCE_NODE_ID` | `flowwarden.provenance.node_id` | string | high | Node ID (**spans only**) |
| `AttrKey.PROVENANCE_BYTES_VIA_MARKER` | `flowwarden.provenance.bytes_via_marker` | int | — | Bytes tracked by marker |
| `AttrKey.PROVENANCE_BYTES_VIA_FALLBACK` | `flowwarden.provenance.bytes_via_fallback` | int | — | Bytes tracked by embedding fallback |
| `AttrKey.PROVENANCE_BYTES_UNKNOWN` | `flowwarden.provenance.bytes_unknown` | int | — | Bytes with unknown provenance |
| `AttrKey.COVERAGE_CONFIDENCE_LOWER_BOUND` | `flowwarden.coverage.confidence_lower_bound` | float | — | 90%-CI lower bound on coverage ratio |

### Attestation / verification

| Constant | Key | Type | Description |
|---|---|---|---|
| `AttrKey.ATTESTATION_ID` | `flowwarden.attestation.id` | string | SHA-256 of the attestation bundle |
| `AttrKey.ATTESTATION_RESULT` | `flowwarden.attestation.result` | string | `"ok"` \| `"error"` |
| `AttrKey.VERIFY_RESULT` | `flowwarden.verify.result` | string | `"valid"` \| `"invalid"` \| `"error"` |
| `AttrKey.VERIFY_DURATION_MS` | `flowwarden.verify.duration_ms` | float | Verification wall-clock (ms) |

---

## Metric Names

| Constant | Value | Kind | Unit | Safe attributes |
|---|---|---|---|---|
| `MetricName.TOOL_CALLS` | `flowwarden.tool.calls` | Counter | calls | `flowwarden.tool.name`, `flowwarden.tool.policy_decision` |
| `MetricName.POLICY_DECISIONS` | `flowwarden.policy.decisions` | Counter | decisions | `flowwarden.policy.decision` |
| `MetricName.RUNTIME_OVERHEAD` | `flowwarden.runtime.overhead` | Histogram | ms | — |
| `MetricName.LABEL_COVERAGE_RATIO` | `flowwarden.label.coverage_ratio` | Gauge | ratio [0, 1] | — |
| `MetricName.PROVENANCE_NODE_COUNT` | `flowwarden.provenance.node_count` | UpDown Counter | nodes | — |

> **Cardinality note** — Do **not** use `flowwarden.run.id`, `flowwarden.provenance.node_id`,
> or `flowwarden.policy.rule_line` as metric attributes. They are high-cardinality and must
> appear on spans or events only.

---

## Event Names

Events are recorded on spans with `span.add_event(name, attributes={...})`.

| Constant | Value | Key attributes |
|---|---|---|
| `EventName.FLOW_VIOLATION` | `flowwarden.flow_violation` | `flowwarden.policy.rule_id`, `flowwarden.policy.rule_line`, `flowwarden.tool.name`, `flowwarden.label.name` |
| `EventName.LABEL_REDACTED` | `flowwarden.label.redacted` | `flowwarden.label.name`, `flowwarden.label.byte_count` |
| `EventName.MARKER_STRIP_DETECTED` | `flowwarden.marker.strip_detected` | `flowwarden.llm.model`, `flowwarden.marker.missing_ids` |
| `EventName.EMBEDDING_FALLBACK_USED` | `flowwarden.embedding.fallback_used` | `flowwarden.llm.model`, `flowwarden.label.name` |
| `EventName.POLICY_GRACEFUL_DEGRADATION` | `flowwarden.policy.graceful_degradation` | `flowwarden.policy.error_type` |
| `EventName.PROVENANCE_OOM_SKIP` | `flowwarden.provenance.oom_skip` | `flowwarden.provenance.node_id` |

---

## Decision vocabulary

All policy decision strings are normalised to **lowercase** OTel vocabulary:

| OTel value | Also accepted (runlog / evaluator) |
|---|---|
| `"allow"` | `"ALLOW"` |
| `"forbid"` | `"FORBID"`, `"deny"`, `"DENY"` |

Use `flowwarden.otel.normalise_decision(raw)` to convert at the boundary.

---

## Optional OTel adapter

`FlowwardenOTelAdapter` converts a completed `RunLog` into OTel spans without
requiring `opentelemetry-api` at import time:

```python
from flowwarden.otel import FlowwardenOTelAdapter

adapter = FlowwardenOTelAdapter.from_env()   # respects FLOWWARDEN_OTEL_ENABLED
print(adapter.otel_available)                # False unless opentelemetry-api installed

# Convert a completed RunLog to a list of span dicts (always works):
spans = adapter.spans_from_runlog(run.log)

# Emit spans through the active SDK tracer (no-op if not available):
adapter.record_from_runlog(run.log)
```

For **live** (low-latency) instrumentation use the constants from `SpanName` and
`AttrKey` directly with your own `Tracer` instance rather than the batch adapter.

---

## OTel submission

A draft YAML specification suitable for submission to the OTel Semantic
Conventions repository is maintained at `specs/otel-agent-flow-trace.yaml`.
