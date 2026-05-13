---
number: 0006
title: Trace Formats v1 — runlog, replay_trace, static_report
status: Accepted
spec_version: fw-ifc-v0.1-draft
breaking_change: false
---

# RFC 0006 — Trace Formats v1 — runlog, replay_trace, static_report

## Summary

Specifies the three trace-family wire-format bundles:
- `runlog` — per-event structured log of an agent run.
- `replay_trace` — deterministic replay bundle (runlog + sidechannel calibration).
- `static_report` — output of `flowwarden static` (forbidden-flow findings + SARIF).

## Motivation

Separating runtime events (`runlog`), replay inputs (`replay_trace`), and static
findings (`static_report`) keeps each format focused and avoids a single
monolithic "everything" format that is hard to version independently.

## Detailed design

### runlog (bundle version 1.0.0)

Schema: `flowwarden/spec/schemas/v1/runlog.schema.json`

Captures the ordered sequence of events during an agent run:

```json
{
  "fw_ifc_bundle": "runlog",
  "bundle_version": "1.0.0",
  "run_id": "<UUID>",
  "events": [
    {
      "seq": 0,
      "ts": "<RFC-3339-UTC>",
      "kind": "tool_call | tool_return | llm_call | llm_response | policy_decision | error",
      "payload": { ... }
    }
  ]
}
```

Events are append-only and immutable once written.  Streaming ingestion
appends events incrementally to avoid OOM on long runs.

### replay_trace (bundle version 1.0.0)

Schema: `flowwarden/spec/schemas/v1/replay_trace.schema.json`

A deterministic replay bundle:

```json
{
  "fw_ifc_bundle": "replay_trace",
  "bundle_version": "1.0.0",
  "run_id": "<UUID>",
  "runlog_digest": "sha256:<hex>",
  "policy_uri": "policy.fw@sha256:<hex>",
  "calibration_digest": "sha256:<hex>",
  "replay_decisions": [ ... ]
}
```

Determinism guarantee: same `runlog` + same `policy_uri` + same `calibration_digest`
→ byte-identical `replay_decisions`.

### static_report (bundle version 1.0.0)

Schema: `flowwarden/spec/schemas/v1/static_report.schema.json`

Output of `flowwarden static`:

```json
{
  "fw_ifc_bundle": "static_report",
  "bundle_version": "1.0.0",
  "schema_version": "1.0.0",
  "findings": [
    {
      "rule_id": "…",
      "severity": "error | warning | info",
      "message": "…",
      "src_pos": { "file": "…", "line": N, "col": N },
      "flow": { "from": "…", "to": "…" }
    }
  ],
  "sarif": { ... }
}
```

The `sarif` field contains a SARIF 2.1.0 document with one `result` per finding.
`flowwarden static --check` exits non-zero iff any finding has `severity: error`.

## Drawbacks

Three separate schemas increase surface area.  A single `trace` bundle was
considered but rejected because the replay and static use cases have orthogonal
consumers (the runtime vs the CI pipeline).

## Alternatives

- OpenTelemetry log format for `runlog` (deferred: OTel semantic conventions
  for agent-flow traces are not yet stable; see Step 109).

## Prior art

- OpenTelemetry structured logs.
- SARIF 2.1.0 (static analysis results).
- NeuroTaint trace format.

## Unresolved questions

- Should `runlog` events reference provenance-graph node IDs for cross-linking?
