# Proposer 2 — Robust parser, nested spans, stealth (zero-width) markers

## Target
`flowwarden/sidechannel.py`. The current parser is a single non-greedy
regex `<fw:span id="…" labels="…">.*?</fw:span>` that breaks on:

- **Nested spans**: an LLM that quotes a labelled phrase *inside* another
  labelled phrase (e.g. an `external` document containing a `pii`
  email) — the current `_MARKER_RE` matches the outer open tag with the
  *inner* close tag, dropping the outer span entirely.
- **Attribute-order variation**: `<fw:span labels="pii" id="3">…</fw:span>`
  is silently dropped — the regex hard-codes `id` before `labels`.
- **Whitespace / single-vs-double-quotes**: any LLM that "tidies"
  whitespace or swaps `"` for `'` causes total loss.
- **Visible XML in user-facing output**: tools that pipe LLM output
  straight to a chat UI render the literal `<fw:span …>` tags, leaking
  internals to end-users. There is no "stealth" mode.

## Proposal: state-machine parser + nested support + zero-width markers

### A. Replace regex with a hand-rolled state-machine parser

`_parse_payload(payload) -> list[ParsedTag]` walks left-to-right,
recognising `<fw:span …>` open tags and `</fw:span>` close tags. A
shift-reduce stack supports arbitrary nesting; each parsed
MarkerSpan carries an `inner: list[MarkerSpan]` field for nested
attributions. Attribute parsing is order-independent and accepts
either single or double quotes, with whitespace tolerance around `=`.

### B. Stealth markers (zero-width sidechannel)

Add a `markers="visible" | "stealth"` mode to `embed_markers`.
"stealth" replaces the visible XML wrapper with a zero-width
sentinel sequence:

```
ZERO_WIDTH_OPEN  = "\u2063\u200b"   # ⁣ + ZWSP, invisible to humans
ZERO_WIDTH_CLOSE = "\u2063\u200c"   # ⁣ + ZWNJ
ID_DIGITS        = "\u2060\u2061…"  # base-N digits via word-joiner family
```

`<id>` is encoded as a sequence of zero-width chars (each char one
base-8 digit). Labels travel through the normal `Sidechannel` map
(no inline `labels=` attribute is needed in stealth mode — the id is
authoritative). `parse_markers` recognises the same sentinel sequences
and reconstructs ids.

Stealth mode is orders of magnitude more LLM-survivable in chat
contexts, since a) the LLM sees nothing it would "tidy up" and b) end
users see clean text.

### C. Nested attribution rule

When parsing nested spans:

- Each byte's effective `LabelSet` is the join (lattice ⊔) of every
  enclosing span's labels.
- The outer span's `body` field is the *raw* substring (with inner
  markers removed); the outer span's `inner` field references the
  parsed inner spans for downstream join computation.
- A new helper `label_at(payload, byte_offset, sidechannel) -> LabelSet`
  returns the joined labels for any character in the payload — the
  primitive the policy engine actually wants.

## Test cases

1. **Nested round-trip**: payload with an `external` span containing a
   `pii` span. After parse, outer span's joined labels include both
   names; `label_at` at a position inside the inner span returns
   `{external, pii}`.
2. **Attribute-order tolerance**: `<fw:span labels="x" id="1">…</fw:span>`
   parses identically to the canonical order.
3. **Single-quote tolerance**: `<fw:span id='1' labels='x'>…</fw:span>`
   parses correctly.
4. **Stealth round-trip**: embed two stealth-marked spans; assert
   `strip_markers(out)` returns the original visible-text-only payload
   (no zero-width chars). Parser recovers both.
5. **Stealth invisibility**: assert all chars in the marker bytes are
   in a zero-width Unicode set (per `unicodedata.category(c) in {"Cf",
   "Mn"}` plus the explicit zero-width list).
6. **Mixed-mode**: a payload containing one visible `<fw:span>` plus one
   stealth marker — parser recovers both.

## Files

- `flowwarden/sidechannel.py` (+~150 LOC; replace regex with
  state-machine; add stealth codec)
- `tests/test_sidechannel.py` (+~90 LOC)

## Why this framing

The current model is *fragile* under exactly the LLM behaviours it most
needs to survive: rephrasing, tidying, presenting to a user. A
robustness-first refactor (parser + stealth) is what makes the
existing approximate-recovery code unnecessary in the common case.
