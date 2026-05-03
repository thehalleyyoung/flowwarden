# Proposer 3 — Better fallback recovery: char-n-gram + sliding-window localisation

## Target
`flowwarden/sidechannel.py`, function `approximate_label_recovery`. The
current Jaccard-of-words heuristic has two weaknesses:

1. **Coarse localisation**: when a span is recovered, its `body` field is
   set to the longest common *single token*, which loses the actual
   span boundaries. A downstream redactor that wants to mask the
   inherited-PII region has nothing to redact.
2. **Brittle on light paraphrase**: word-set Jaccard fails on
   `"4111-1111-1111-1234"` ↔ `"4111 1111 1111 1234"` (whitespace
   reformat) and on `"jane@example.com"` ↔ `"jane (at) example dot com"`
   (semantic equivalence). The token Jaccard score collapses to ~0.

## Proposal: char-n-gram similarity + sliding-window span localisation + numeric digit normalisation

### A. Replace token Jaccard with char-n-gram similarity (default n=4)

```
def _ngrams(s: str, n: int = 4) -> set[str]:
    s = _normalise(s)
    return {s[i:i+n] for i in range(len(s) - n + 1)} if len(s) >= n else {s}

def _ngram_sim(a: str, b: str, n: int = 4) -> float:
    A, B = _ngrams(a, n), _ngrams(b, n)
    if not A or not B: return 0.0
    return len(A & B) / len(A | B)
```

`_normalise(s)` lowercases and collapses runs of non-alphanumeric chars to
a single space. This makes `"4111-1111-1111-1234"` and `"4111 1111 1111
1234"` indistinguishable (both normalise to `"4111 1111 1111 1234"`,
identical 4-grams).

### B. Sliding-window span localisation

Instead of returning a single-token anchor, scan windows of length
`len(span.body) ± 25%` over the output text and return the window with
the highest n-gram similarity, *if* it exceeds threshold:

```
def _best_window(output: str, body: str, threshold: float, n: int) -> tuple[int, int, float]:
    L = len(body)
    lo, hi = max(4, int(L * 0.75)), int(L * 1.25) + 1
    best = (-1, -1, 0.0)
    for w in range(lo, hi):
        for i in range(0, len(output) - w + 1):
            sim = _ngram_sim(output[i:i+w], body, n)
            if sim > best[2]:
                best = (i, i+w, sim)
    return best if best[2] >= threshold else (-1, -1, 0.0)
```

Returns *actual* span boundaries; downstream redaction can mask
`output[start:end]` directly.

### C. Digit-normalisation pass

Normalise all digit runs (length ≥ 4) to a placeholder before the
n-gram comparison: `"4111111111111234"` and `"#### #### #### 1234"` both
collapse to a `<NUM16>` token. Catches the common LLM behaviour of
"redact this card" emitting `XXXX-XXXX-XXXX-1234` while still demanding
that flowwarden inherit the original `pii` label on the new bytes.

### D. Public API additions

- `approximate_label_recovery(..., method: Literal["jaccard", "ngram"] =
  "ngram", n: int = 4)` — keep "jaccard" as the legacy code path so
  existing tests/calibration thresholds keep meaning.
- `RecoverySpan` dataclass extending `MarkerSpan` with a `confidence: float`
  (the n-gram sim score). Useful for the policy engine to gate on a
  per-span confidence.

## Test cases (all numeric)

1. **Whitespace robustness**: `"4111-1111-1111-1234"` body, output text
   `"the card 4111 1111 1111 1234 was charged"`. With n=4 ngram, sim
   ≥ 0.6. Recovered span boundaries point exactly at `"4111 1111 1111
   1234"` (start, end checked).
2. **Digit-normalisation**: body `"123-45-6789"`, output `"SSN ###-##-6789
   recorded"`. With digit-normalisation on, recovered with confidence
   ≥ 0.4.
3. **Jaccard backward compat**: `method="jaccard"` reproduces the exact
   ratios pinned in `test_approximate_recovery_jaccard_arithmetic`.
4. **Window localisation**: recovered `body` substring is exactly
   `output[start:end]`, length within ±25% of original body length.
5. **No false positive on unrelated text**: body `"alpha beta gamma"`,
   output `"the weather today is sunny"` → sim < 0.1 → no recovery.

## Files

- `flowwarden/sidechannel.py` (+~120 LOC)
- `tests/test_sidechannel.py` (+~80 LOC)

## Why this framing

The marker-preservation path is the happy path; the recovery path is
the *failure path that decides whether flowwarden's labels survive
across LLM calls in the real world*. Investing recovery quality buys
end-to-end soundness even when the model is uncooperative or the
prompt template was lost. This is the proposal that improves the
*statistical* power of the system rather than its surface area.
