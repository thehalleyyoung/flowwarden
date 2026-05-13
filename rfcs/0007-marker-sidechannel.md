---
number: 0007
title: Marker Sidechannel Grammar v1
status: Accepted
spec_version: fw-ifc-v0.1-draft
breaking_change: false
---

# RFC 0007 — Marker Sidechannel Grammar v1

## Summary

Specifies the `<fw:span>` marker grammar used by the flowwarden sidechannel to
thread label information through LLM rewrites, the codec variants (visible XML
and zero-width steganographic), the HMAC tamper-evidence rule, and the
embedding-fallback protocol.

## Motivation

The marker sidechannel is the key technical idea of flowwarden: it allows labels
to survive LLM paraphrase, summarise, translate, and format-conversion operations
by embedding a structured sideband directly in the text.  A stable grammar
enables:
- Third-party LLM harnesses to preserve markers without importing flowwarden.
- Independent verifiers to strip and parse markers.
- Adversarial testing of marker-stripping attacks.

## Detailed design

### Marker grammar (visible codec)

Defined in `grammar/marker.lark` and implemented in `flowwarden/marker_grammar.py`.

```
<fw:span id="<UUID>" labels="<label_spec>[,<label_spec>]*" hmac="<hex>">
  ... labelled content ...
</fw:span>
```

- `id`: RFC-4122 UUID v4, unique per span.
- `labels`: comma-separated label specs (see RFC 0001).
- `hmac`: HMAC-SHA256 of `id + ":" + labels` under the run's span key, hex-encoded.
  Verifiers MUST reject spans with invalid HMACs (tamper evidence).

### Zero-width steganographic codec

An alternative encoding using Unicode zero-width characters (U+200B, U+200C,
U+200D, U+FEFF) to encode the span header as an invisible prefix.  Selected by
`MarkerCodecSpec.codec = "zero-width"`.  Uses the same HMAC tamper-evidence rule.

### Nesting rules

Spans MAY be nested.  The inner span's labels are a subset of the outer span's
labels (inner ⊆ outer in the lattice sense of RFC 0002).  Verifiers MUST reject
spans where inner labels are strictly more sensitive than outer labels.

### Embedding fallback protocol

When marker-based recovery fails (marker stripped by LLM), the runtime falls back
to embedding-distance comparison.  The threshold θ is per-task and calibrated via
`flowwarden.calibration`.  The decision is recorded in the `propagation` field of
the provenance-graph edge (RFC 0004) as `"embedding"` or `"unknown"`.

### Codec parameters (MarkerCodecSpec)

```python
MarkerCodecSpec(
    codec="xml-visible",          # or "zero-width"
    hmac_algorithm="sha256",
    hmac_key_bytes=32,
    marker_tag="fw:span",
    max_span_depth=8,
)
```

## Drawbacks

The visible XML codec adds noise to LLM responses that some applications may
find aesthetically unacceptable.  The zero-width codec is invisible but harder
to debug.

## Alternatives

- Unicode Private Use Area encoding (rejected: PUA characters are stripped by
  many text processors).
- Out-of-band metadata channel (rejected: requires modifications to every
  adapter's wire format).

## Prior art

- XML information-flow labels (academic).
- Unicode steganography research.
- HMAC-based message authentication (RFC 2104).

## Unresolved questions

- Should marker nesting depth > 8 be a hard error or a soft warning?
- Can the zero-width codec survive emoji normalization in messaging platforms?
