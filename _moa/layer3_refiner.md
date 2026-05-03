# Layer 3 refiner — final, implementation-ready spec

## Cited inputs
- **Backbone**: `_moa/layer2_refiner.md` — adopt its "P2-state-machine +
  P1-HMAC + P3-ngram-recovery" composition.
- **Stealth markers**: `_moa/layer1_proposer2.md` §B — promote from
  "deferred" to *included* this round, because the state-machine parser
  is already being introduced; adding a second tag dialect (zero-width
  sentinel pair) is just one extra branch in `_walk_tags`. This is the
  one place where "scope expansion is virtuous" (CONSTITUTION rule 1)
  makes the round more coherent, not less: a single thematic refactor
  of the sidechannel covers (a) parser robustness, (b) integrity, (c)
  stealth UX, (d) recovery quality.
- **Digit normalisation**: `_moa/layer1_proposer3.md` §C — *include*
  in the n-gram normaliser. Cheap (one regex), high real-world payoff
  for credit-card / SSN cases.
- **Backward compatibility constraints**: `_moa/layer2_refiner.md`
  pinned them; this layer enforces them in concrete numeric terms.

## Final concrete spec

### File: `flowwarden/sidechannel.py` (rewrite, but with byte-level
backward compat for the default `embed_markers` path)

#### Dataclasses

```python
@dataclass
class MarkerSpan:
    id: str
    labels: LabelSet
    body: str
    start: int = -1
    end: int = -1
    mac: str | None = None      # NEW
    inner: list["MarkerSpan"] = field(default_factory=list)  # NEW
    confidence: float = 1.0     # NEW (1.0 for marker-preserved spans;
                                # 0..1 for ngram-recovered spans)
```

`__eq__` / `__hash__` are NOT auto-generated on this mutable dataclass
(matches existing behaviour — `MarkerSpan` is currently a plain
dataclass with no `eq=False`, but it's used in `==` tests via list
comparison, so we keep field-wise equality by leaving `eq=True` and
giving `inner` a default factory).

#### `Sidechannel`

```python
class Sidechannel:
    spans: dict[str, MarkerSpan]
    secret: bytes  # NEW: 16 random bytes by default
    _next_id: int

    def reserve_id(self) -> str: ...
    def register(self, span: MarkerSpan) -> None: ...
    def labels_for(self, marker_id: str) -> LabelSet: ...

    # NEW
    def sign(self, sid: str, labels: LabelSet, body: str) -> str:
        msg = f"{sid}|{','.join(sorted(l.name for l in labels))}|{body}".encode("utf-8")
        return hmac.new(self.secret, msg, hashlib.sha256).hexdigest()[:16]

    def verify(self, span: MarkerSpan) -> bool:
        if span.mac is None: return False
        return hmac.compare_digest(span.mac, self.sign(span.id, span.labels, span.body))
```

#### Visible-XML embed (default, byte-identical to current implementation
when `signed=False, stealth=False`)

```python
def embed_markers(payload, segments, sidechannel=None, *,
                  signed: bool = False, stealth: bool = False) -> tuple[str, Sidechannel]:
    sc = sidechannel or Sidechannel()
    if stealth: return _embed_stealth(payload, segments, sc, signed=signed)
    out = payload
    for text, labels in segments:
        if not text or not labels: continue
        idx = out.find(text)
        if idx == -1: continue
        sid = sc.reserve_id()
        label_str = ",".join(sorted(l.name for l in labels))
        if signed:
            mac = sc.sign(sid, labels, text)
            wrap = f'<fw:span id="{sid}" labels="{label_str}" mac="{mac}">{text}</fw:span>'
        else:
            wrap = f'<fw:span id="{sid}" labels="{label_str}">{text}</fw:span>'
        out = out[:idx] + wrap + out[idx + len(text):]
        sc.register(MarkerSpan(id=sid, labels=labels, body=text,
                               start=idx, end=idx + len(text),
                               mac=(sc.sign(sid, labels, text) if signed else None)))
    return out, sc
```

#### State-machine parser

`_walk_tags(payload)` yields events `("open", id, labels_str, mac, span_start, body_start)`,
`("close", tag_end_offset)`, in source order. Two regex helpers do the
heavy lifting (the state machine is just the bracket matching):

```python
_OPEN_TAG_RE  = re.compile(r'<fw:span\b(?P<attrs>[^>]*)>')
_CLOSE_TAG_RE = re.compile(r'</fw:span>')
_ATTR_RE      = re.compile(r'(?P<k>id|labels|mac)\s*=\s*(?P<q>["\'])(?P<v>[^"\']*)(?P=q)')
```

Use `re.finditer` for both, merge by offset, run a stack:

- on `open`: push `(sid, labels_str, mac, body_start_offset, outer_offset)`
- on `close`: pop, build `MarkerSpan` with `body = payload[body_start:close_start]`,
  `start = outer_open_start`, `end = close_match.end()`. Append to the
  parent's `inner` list, or to the top-level result if stack is empty.

This handles arbitrary attribute order, single/double quotes, nesting.

#### Stealth (zero-width) markers

```python
_STEALTH_OPEN  = "\u2063\u2063"   # ⁣⁣ (two invisible separators)
_STEALTH_CLOSE = "\u2063\u2064"   # ⁣⁤
_STEALTH_DIGITS = "\u200b\u200c\u200d\u2060\u2061\u2062\u2065\u206a"  # 8 invisible chars = base-8 digits
```

`_stealth_encode_id(sid_int) -> str`: encode integer in base-8 using
`_STEALTH_DIGITS` as the alphabet, terminated by another `\u2063`.
Labels are *not* embedded inline — the stealth path always relies on
the in-memory sidechannel id mapping. This means stealth markers
cannot survive a sidechannel loss, which is acceptable: stealth mode
is for in-process trust boundaries.

`strip_markers` extended to drop both the visible XML and the stealth
sentinels.

#### Recovery upgrade

```python
_NORMALISE_RE = re.compile(r'[^a-z0-9]+')
_DIGIT_RUN_RE = re.compile(r'\d{4,}')

def _normalise(s: str) -> str:
    s = s.lower()
    s = _DIGIT_RUN_RE.sub(lambda m: f"<num{len(m.group(0))}>", s)
    s = _NORMALISE_RE.sub(' ', s).strip()
    return s

def _ngrams(s: str, n: int = 4) -> set[str]:
    s = _normalise(s)
    if len(s) < n: return {s} if s else set()
    return {s[i:i+n] for i in range(len(s) - n + 1)}

def _ngram_sim(a: str, b: str, n: int = 4) -> float:
    A, B = _ngrams(a, n), _ngrams(b, n)
    if not A or not B: return 0.0
    return len(A & B) / len(A | B)

def _best_window(output: str, body: str, threshold: float, n: int) -> tuple[int, int, float]:
    L = max(1, len(body))
    lo, hi = max(n, int(L * 0.6)), int(L * 1.5) + 1
    best = (-1, -1, 0.0)
    step = max(1, L // 8)  # coarse stride for speed
    for w in range(lo, hi, max(1, (hi - lo) // 8)):
        for i in range(0, max(1, len(output) - w + 1), step):
            sim = _ngram_sim(output[i:i+w], body, n)
            if sim > best[2]:
                best = (i, i+w, sim)
    return best if best[2] >= threshold else (-1, -1, 0.0)
```

`approximate_label_recovery(output, sc, threshold=0.6, *, method="jaccard", n=4)`:

- `method="jaccard"` — preserve the EXACT existing arithmetic so
  `test_approximate_recovery_jaccard_arithmetic` keeps passing.
- `method="ngram"` — for each known span, compute `_best_window`;
  if found, emit a `MarkerSpan` with real `(start, end)` and
  `confidence` set to the n-gram similarity.

Default kept as `method="jaccard"` to minimise behaviour churn for
existing callers (calibration, redaction tests). New callers should
opt into `method="ngram"`.

### Tests added to `tests/test_sidechannel.py`

All must pass; existing tests in the file must remain unchanged and
keep passing.

1. `test_signed_round_trip` — embed 3 spans with `signed=True`, parse
   with `require_signed=True`, recover all 3.
2. `test_forgery_rejected_with_require_signed` — inject hand-crafted
   `<fw:span id="42" labels="public" mac="0"*16>x</fw:span>` into a
   payload, parse with `require_signed=True` → 0 accepted, 1 rejected
   via `parse_markers_with_rejections`.
3. `test_body_tamper_breaks_mac` — mutate one body char inside a
   signed span → mac fails verification.
4. `test_cross_sidechannel_isolation` — sign with `sc_a`, verify with
   `sc_b` (different secret) → 0 verified.
5. `test_default_overhead_unchanged` — re-pin
   `len(out) == len(text) + 39` for the default unsigned visible path.
6. `test_attribute_order_tolerance` — `<fw:span labels="x" id="1">…`
   parses identically.
7. `test_single_quote_tolerance` — `<fw:span id='1' labels='x'>…`
   parses correctly.
8. `test_nested_spans_join_labels` — outer span with one inner span;
   `label_at(payload, mid_inner_offset, sc)` returns join of both
   label sets.
9. `test_stealth_round_trip` — embed 2 stealth spans, parse, recover
   labels, `strip_markers(out)` equals the original visible payload.
10. `test_stealth_invisibility` — every char in the stealth marker
    bytes has `unicodedata.category(c) in {"Cf"}` (format chars,
    invisible).
11. `test_ngram_whitespace_robust` — body `"4111-1111-1111-1234"`,
    output `"the card 4111 1111 1111 1234 was charged"`,
    `method="ngram"` with threshold 0.5 recovers; recovered substring
    equals `"4111 1111 1111 1234"` (real boundaries).
12. `test_ngram_digit_normalisation` — body `"123-45-6789"`, output
    contains `"###-##-6789"` — at threshold 0.4 with ngram, recovery
    happens (digit normaliser collapses both to `<num...>` shape).
13. `test_jaccard_backward_compat` — re-runs the existing arithmetic
    (jaccard=0.4 case) explicitly through the new code path.

### LOC budget (final)

- `flowwarden/sidechannel.py`: from 175 → ~430 LOC.
- `tests/test_sidechannel.py`: from 138 → ~340 LOC.

### Verification command

`pytest -x -q` — must pass with all 190 existing + 13 new tests.

### Single coherent theme (CONSTITUTION rule 2)

> "Hardened sidechannel": tamper-evident (HMAC), structurally robust
> (state-machine parser, attribute-order/quote tolerance, nested
> spans), UX-clean (stealth zero-width mode), and quantitatively
> better at fallback recovery (char-n-gram + digit normalisation +
> sliding-window localisation). All four sub-themes attach to the
> same module and the same threat model.

## Apply this layer (action)

Implement `flowwarden/sidechannel.py` per the above; add the 13 tests;
run `pytest -x -q`; iterate until green. No edits to `kitchensink/`.
