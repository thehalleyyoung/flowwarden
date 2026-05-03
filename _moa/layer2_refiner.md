# Layer 2 refiner — integrated plan

## Cited inputs
- **Structural backbone** taken from `_moa/layer1_proposer2.md` (Proposer 2):
  the state-machine / shift-reduce parser. This is the *root* change because
  several of the other proposals (HMAC attribute parsing, mac-on-stealth,
  recovery boundary localisation) all need attribute-order-tolerant parsing
  and a non-regex tag walker.
- **Cryptographic integrity layer** taken from `_moa/layer1_proposer1.md`
  (Proposer 1): `mac="…"` attribute, per-`Sidechannel` secret, opt-in
  `signed=True` / `require_signed=True`, rejection list with `MarkerForgery`
  semantics.
- **Recovery upgrade** taken from `_moa/layer1_proposer3.md` (Proposer 3):
  char-n-gram similarity (`n=4`), normalisation pass (digits + non-alnum
  collapse), sliding-window span localisation returning real `(start, end)`
  offsets and a `confidence` score.

## Why this layering (and not a flat union)

If we kept the existing regex parser and *added* HMAC and stealth markers
as siblings, we'd carry three half-parsers. Proposer 2's state machine is
the only structure that can host all three (visible + stealth + signed)
attribute schemas without three separate regex pyramids. Once the parser
is structural, Proposer 1's mac is just one extra attribute and Proposer
3's recovery upgrade is independent of the parser entirely. So the
refined design is **P2 backbone + P1 attribute + P3 fallback**.

## Final design (single coherent expansion of `flowwarden/sidechannel.py`)

### 1. State-machine parser (from P2)

Replace the single `_MARKER_RE.finditer` with `_walk_tags(payload) ->
Iterator[OpenTag | CloseTag | StealthOpen | StealthClose]`. A
shift-reduce stack assembles `MarkerSpan` objects with an `inner: list`
field. Attribute parsing accepts:

- arbitrary attribute order (`id` / `labels` / `mac` in any order)
- single or double quotes
- whitespace around `=` and inside the tag
- *unknown* attributes (forward compat)

### 2. Nested attribution (from P2)

`label_at(payload, byte_offset, sidechannel) -> LabelSet` returns the
joined labels (lattice ⊔) of every span enclosing that offset. The
existing flat `parse_markers` keeps its current return shape (no `inner`
expansion) so legacy callers and the existing test suite remain green;
nested data is exposed via the new `parse_markers_tree` helper.

### 3. HMAC integrity (from P1)

```python
class Sidechannel:
    def __init__(self, secret: bytes | None = None):
        self.spans: dict[str, MarkerSpan] = {}
        self._next_id = 1
        self.secret = secret if secret is not None else secrets.token_bytes(16)

    def sign(self, sid: str, labels: LabelSet, body: str) -> str:
        msg = f"{sid}|{','.join(sorted(l.name for l in labels))}|{body}".encode()
        return hmac.new(self.secret, msg, hashlib.sha256).hexdigest()[:16]

    def verify(self, span: MarkerSpan) -> bool:
        return span.mac is not None and hmac.compare_digest(
            span.mac, self.sign(span.id, span.labels, span.body)
        )
```

`embed_markers(..., signed=False)` and `parse_markers(...,
require_signed=False)` keep current defaults. **Crucial backward-compat
constraint**: when `signed=False`, the emitted byte string MUST be
identical (modulo the new attribute-order-tolerant parser also accepting
the legacy form), so the pinned overhead of +39 bytes in
`test_round_trip_marker_preservation` stays exact.

`parse_markers_with_rejections(payload, sc, require_signed=True) ->
tuple[list[MarkerSpan], list[MarkerSpan]]` exposes forgery candidates
for runtime logging.

### 4. Stealth (zero-width) markers (from P2, deferred)

Defer to layer 3 — the visible-XML parser + HMAC + recovery upgrade is
already a sizable single-thematic expansion ("trustworthy + robust
sidechannel"). Stealth is a separate UX-level concern. Layer 3 can
re-evaluate.

### 5. Recovery upgrade (from P3)

- New helpers `_normalise(s)`, `_ngrams(s, n)`, `_ngram_sim(a, b, n)`,
  `_best_window(output, body, threshold, n)`.
- `approximate_label_recovery(..., method="ngram", n=4)`:
  - `method="jaccard"` keeps the existing arithmetic exactly (so
    `test_approximate_recovery_jaccard_arithmetic` keeps passing).
  - `method="ngram"` (NEW DEFAULT? **NO** — keep default `"jaccard"` for
    backward compat with tests that pin specific Jaccard ratios; layer 3
    decides whether to flip the default).
- `RecoverySpan` dataclass with `confidence: float` and real `(start,
  end)` byte offsets.

### 6. Tests added (selecting from each proposer)

- From P1: signed round-trip; forgery rejected; body-tamper rejected;
  cross-sidechannel isolation; default-path overhead unchanged.
- From P2: nested attribution; attribute-order tolerance; single-quote
  tolerance.
- From P3: whitespace robustness via n-grams; sliding-window
  localisation; ngram backward-compat against the existing Jaccard
  thresholds.
- All existing tests in `tests/test_sidechannel.py` MUST stay green
  unmodified.

## What this layer EXPLICITLY drops vs. proposers

- **Stealth zero-width markers** (P2 §B): defer to layer 3; reason
  above.
- **Digit-run normalisation** (P3 §C): keep as a follow-up; can be
  added in layer 3 if word-budget allows. Mid-priority because the
  n-gram + non-alnum-collapse already absorbs the
  `4111-1111-1111-1234` ↔ `4111 1111 1111 1234` case.
- **`label_at` byte-level query** (P2 §C): keep, it's cheap and the
  nested-test asserts on it.

## Single thematic improvement

> *Make the marker sidechannel both **tamper-evident** and **structurally
> robust to LLM-side rephrasing**, with quantitatively better fallback
> recovery when markers are dropped entirely.*

This is one coherent theme (sidechannel hardening), spanning ~250 LOC
production + ~200 LOC tests, satisfying CONSTITUTION rule 1 and rule 2.
