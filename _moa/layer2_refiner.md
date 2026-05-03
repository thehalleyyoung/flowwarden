# Layer-2 refiner — adopt P3's structure, integrate P1 and P2

## Decision

I take **Proposer 3's framing as the load-bearing structure**: the
operator-facing pain point is "which backend + threshold should I
deploy?" and the contribution that actually moves that needle is the
`select_backend` selector. P1 and P2's individual backends are real
improvements but their value is multiplied when the selector can
*pick among them*.

## Integrated plan

A single, coherent thematic improvement with three layers, all in
`flowwarden/embedding.py` and `flowwarden/calibration.py`:

1. **From P1**: add `TokenTfIdfBackend` (word-token + light suffix
   stemmer + sublinear-TF + corpus-fitted IDF, projected into the
   shared `EMBED_DIM` so it composes with everything else). Lift P1's
   helpers `_stem`, `fit_token_idf`, `default_token_idf`.

2. **From P2**: add `EnsembleBackend` whose `embed(text)` concatenates
   per-member unit vectors scaled by `sqrt(weight)` so the resulting
   cosine equals the weighted-average cosine of children — zero
   changes to call sites. P2's `dim` calculation (sum of children) is
   correct: cosine only requires equal length between the two vectors
   being compared, never against the protocol's fixed `EMBED_DIM`.
   *Caveat from re-reading P2*: I add a runtime assertion in
   `EnsembleBackend.__post_init__` that all weights are `> 0` and
   `members` is non-empty, which P2 omitted.

3. **From P3**: add `select_backend(candidates, corpus,
   target_recall) -> BackendSelection` plus the
   `--select` CLI flag. Tie-break order
   `(precision desc, f1 desc, fp asc, threshold desc)` is good — keep
   it. Extend the registry of named backends to include the two new
   ones from P1 and P2 so the CLI flag can name them:
   `token-tfidf`, `ensemble:hashed-ngram+hashed-ngram-idf`.

## Why this composition

* P1 alone improves accuracy on word-swap paraphrases but doesn't
  help operators discover that.
* P2 alone gives a knob but no candidates to tune over.
* P3 alone gives a selector with only the two existing
  hashed-ngram variants — small win.
* All three together: a selector that can pick between
  `hashed-ngram`, `hashed-ngram-idf`, `token-tfidf`, and a default
  `ensemble` of all three, calibrated against the operator's own
  corpus.

## Test plan (carry forward into L3)

* Token-stem and unit-norm tests from P1 (test 1, 2).
* Ensemble algebraic identity from P2 (test 1).
* Selector tie-break and infeasible-recall tests from P3 (test 1, 3).
* New end-to-end test: `select_backend` over all four named
  candidates returns *some* `BackendSelection` whose
  `point.f1 >= 0.85` on the bundled corpus, and the selected
  backend.name matches the CLI registry entry it came from.

## Risks resolved by L3

L3 should commit:
* Exact suffix list for `_stem` (drop "es" before "s" to avoid double
  strips; handle len < 4).
* Exact CLI argument format and JSON schema of `--select`.
* Default candidate registry entries.

## Lineage

* P1 → `TokenTfIdfBackend`, `_stem`, `fit_token_idf`,
  `default_token_idf`.
* P2 → `EnsembleBackend` with sqrt-weight concatenation trick.
* P3 → `BackendSelection` dataclass, `select_backend`, `--select` CLI
  flag, tie-break order.
