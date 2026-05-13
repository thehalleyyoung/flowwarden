---
number: 0004
title: Provenance Graph Wire Format v1
status: Accepted
spec_version: fw-ifc-v0.1-draft
breaking_change: false
---

# RFC 0004 — Provenance Graph Wire Format v1

## Summary

Specifies the `provenance_graph` wire-format bundle (JSON Schema v1), the
content-addressed store format, the DAG invariants, and the byte-range edge model.

## Motivation

A stable on-disk format for the provenance graph enables:
- Offline replay and audit (`flowwarden trace --explain`).
- Cross-run comparison (`flowwarden trace diff`).
- Third-party verifiers that do not import flowwarden.

## Detailed design

### JSON Schema

The canonical schema is at `flowwarden/spec/schemas/v1/provenance_graph.schema.json`.
Bundle version: `1.0.0`.  Compatibility rule: `major-equal`.

Top-level shape:

```json
{
  "fw_ifc_bundle": "provenance_graph",
  "bundle_version": "1.0.0",
  "run_id": "<UUID>",
  "nodes": [ ... ],
  "edges": [ ... ]
}
```

### Node shape

```json
{
  "node_id": "<UUID>",
  "kind": "tool_call | llm_call | sink",
  "tool_name": "…",
  "labels_out": [ "<label_spec>", ... ],
  "byte_ranges": [ {"start": N, "end": N}, ... ]
}
```

### Edge shape

```json
{
  "src": "<node_id>",
  "dst": "<node_id>",
  "labels_in": [ "<label_spec>", ... ],
  "propagation": "marker | embedding | unknown"
}
```

### DAG invariants

Enforced at write time:
1. The graph is acyclic (topological sort must succeed).
2. Every `labels_in` on an edge is a subset of the `labels_out` of the source node.
3. Every `byte_range` is within the bounds of the node's output.

### Byte-range index

Implementations MUST provide O(log n) lookup by output byte position.  The
`ByteRangeIndex` class in `flowwarden.provenance.store` is the reference
implementation.

### On-disk format

The content-addressed store uses the path layout:
`<store_root>/<run_id[:2]>/<run_id>.json` (JSON) or `.cbor` (CBOR encoding,
≥ 4× smaller, see RFC 0004 §CBOR).

## Drawbacks

A byte-range model is complex.  A simpler token-level or chunk-level model
would be easier to implement but would lose fine-grained provenance.

## Alternatives

- W3C PROV-O (rejected: too generic, no LLM-agent semantics).
- OpenLineage (rejected: job-level, not byte-level).

## Prior art

- W3C PROV data model.
- NeuroTaint provenance graph design.

## Unresolved questions

- Should CBOR encoding be a MUST or MAY for v1.1?
