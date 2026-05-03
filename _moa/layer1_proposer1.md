# Proposer 1 — Cryptographic integrity for markers (HMAC-signed spans)

## Target
`flowwarden/sidechannel.py`. Current weakness: although registered ids are
authoritative against `labels=` tampering (see
`test_marker_id_is_authoritative_against_inline_tampering`), `parse_markers`
falls back to the inline `labels=` attribute for **unknown** ids
(`test_unknown_id_falls_back_to_inline_attribute`). An LLM that emits a
hand-crafted `<fw:span id="999" labels="public">leaked-card</fw:span>` can
laundering a `secret` byte stream into a `public`-labelled output.

## Proposal: HMAC-signed marker ids

Add an opt-in `mac="…"` attribute on each marker, computed as
`hmac_sha256(secret, f"{id}|{sorted_label_names}|{body}")[:16]`. The secret
lives on the `Sidechannel` (per-call ephemeral; `secrets.token_bytes(16)`
default). The parser, when `require_signed=True`, rejects every span whose
mac doesn't match — including LLM-fabricated ids.

### API surface added to `flowwarden/sidechannel.py`

- `Sidechannel(secret: bytes | None = None)` — default-generated 128-bit
  secret.
- `Sidechannel.sign(id: str, labels: LabelSet, body: str) -> str` — returns
  a 16-hex-char tag.
- `Sidechannel.verify(span: MarkerSpan) -> bool` — compares stored vs.
  recomputed mac.
- `MarkerSpan.mac: str | None` — populated when present in source text.
- `embed_markers(payload, segments, sidechannel=None, signed: bool = False)`
  — when `signed=True`, emits `mac="…"` on every wrapper.
- `parse_markers(payload, sidechannel, require_signed: bool = False) ->
  list[MarkerSpan]` — when `require_signed=True`, drops failed-mac spans.
- `parse_markers_with_rejections(payload, sc, require_signed=True) ->
  tuple[list[MarkerSpan], list[MarkerSpan]]` — exposes the rejected list
  so the runtime middleware can log a `MarkerForgery` event for the
  policy engine.
- Update `_MARKER_RE` to make `mac="…"` an *optional* third attribute,
  while preserving exact byte-level overhead for the unsigned default
  path (the existing `len(out) == len(text) + 39` assertion must keep
  passing).

### Test additions (numeric)

1. **Round-trip signed**: 3 spans embedded with `signed=True`, then
   parsed with `require_signed=True`, recovers exactly 3 spans.
2. **Forgery rejected**: hand-inject `<fw:span id="42" labels="public"
   mac="0000000000000000">x</fw:span>` into a parse input — `verify()`
   returns False; `parse_markers(..., require_signed=True)` length is
   the original count, not original+1.
3. **Body tamper**: inside a signed span, mutate one body char. Span is
   rejected. Asserts mac is content-binding.
4. **Cross-sidechannel isolation**: payload signed by `sc_a` fails
   `verify` against `sc_b` (different secret). Length of accepted
   spans = 0; rejected = N.
5. **Default-path byte-overhead unchanged**: re-assert
   `len(embed_markers(text, segments)[0]) == len(text) + 39` to pin
   backward compatibility.

## Why this framing

flowwarden's threat model assumes a partly-untrusted LLM in the middle.
The `id`-authoritative defence covers replay/tamper of *known* ids but
leaves a forgery hole. HMAC closes the forgery hole at the cost of one
optional attribute. Approximate recovery (Jaccard fallback) is
unaffected and continues to attribute labels to paraphrased content
where the mac would naturally fail.

## Limitations / non-goals

- Adds ~24 chars per signed span. Default unsigned path unchanged.
- An LLM that paraphrases inside a marker breaks the mac. That is the
  intended behaviour: paraphrased content should fall through to the
  approximate-recovery code path, not inherit the trusted label set.
- A malicious *attacker who reads the secret* (e.g. has access to the
  serialised `Sidechannel`) can forge spans. Sidechannels are
  per-call-ephemeral so the attack window is one call.

## Files

- `flowwarden/sidechannel.py` (+~90 LOC)
- `tests/test_sidechannel.py` (+~70 LOC)
