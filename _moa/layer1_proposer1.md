# Proposer 1 — IDF-Weighted Sentence Embedding (statistical framing)

## Target module
`flowwarden/embedding.py` — the semantic-propagation fallback used when
markers are stripped by an LLM rewrite.

## One-line thesis
The current backend gives every n-gram equal weight. That hurts
precision (common English n-grams like `" the"`, `"tion"`, `"ing "`
inflate cosine on unrelated text) AND recall (label-bearing rare
tokens like `sk-live-9f3a2b1c8d7e` carry the same weight as `" of "`).
**Add corpus-derived IDF weighting and a calibration utility.**

## What changes

1. **`flowwarden/embedding.py`** — additive surface, no breaking change:
   - New `fit_idf(documents: Iterable[str]) -> dict[int, float]` —
     compute log((N+1)/(df+1))+1 per hash bucket.
   - New `embed(text, *, idf: Mapping[int,float] | None = None)`
     parameter; default `None` preserves behaviour.
   - New `embedding_label_recovery(..., idf=None)` & `hits(..., idf=None)`.
   - Constant `_DEFAULT_IDF` lazily loaded from the bundled corpus.

2. **`flowwarden/calibration.py`** (new) —
   - `sweep(corpus, thresholds=...) -> list[CalibrationPoint]` returns
     precision/recall/F1 per θ.
   - `recommend_threshold(corpus, target_recall=0.92) -> float` picks
     the highest-precision θ meeting the recall floor.
   - `CalibrationReport` dataclass with `.best_f1`, `.best_for_recall`.

3. **CLI** — new subcommand `flowwarden calibrate-semantic`
   reusing the bench corpus, prints JSON sweep, optionally writes
   `--write-results path.json`.

4. **Tests** — `tests/test_calibration.py`:
   - sweep monotonicity (recall non-increasing as θ rises);
   - `recommend_threshold` returns a θ where actual recall ≥ floor;
   - IDF embedding gives strictly higher precision than uniform on
     the bundled corpus when paired with the same recall floor;
   - CLI returns JSON with `best_f1`, `points: [...]`.

## Why this framing

Information-flow taint is fundamentally a **rare-token** problem —
the things that matter (account numbers, API keys, SSNs, internal
codenames) are rare in general English but dense in tainted
fragments. IDF inverts the frequency prior so those rare tokens
dominate cosine, exactly the inductive bias we want.

## Risks & mitigations
- IDF over a 25-row corpus is noisy → fit IDF over both rewrites
  AND tool_outputs; floor df at 1.
- Could destabilise existing thresholds → keep `idf=None` default;
  only opt-in callers see the new behaviour; pin existing tests.

## Files touched (estimated)
- `flowwarden/embedding.py` (+~80 LOC additive)
- `flowwarden/calibration.py` (new, ~120 LOC)
- `flowwarden/cli.py` (+~50 LOC, new subcommand)
- `flowwarden/__init__.py` (+~10 LOC exports)
- `tests/test_calibration.py` (new, ~150 LOC)
