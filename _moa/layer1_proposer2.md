# Proposer 2 — `EnsembleBackend` over multiple embedding backends

## Framing

Different embedding families fail on different paraphrase shapes:

* `HashedNGramBackend` — strong on lexical overlap, weak on
  word-replacement paraphrases.
* (Hypothetical) token-level backend — strong on word swaps with
  shared stems, weak on heavy reorderings of common words.

Instead of forcing the operator to pick *one* backend, add an
`EnsembleBackend` that **linearly combines the cosines of N child
backends** with caller-supplied weights. This is a structural change:
the ensemble adapts to whatever backends are available now and
later.

## Concrete deliverable

New class `EnsembleBackend(EmbeddingBackend)` in
`flowwarden/embedding.py`:

```python
@dataclass
class EnsembleBackend:
    members: tuple[tuple[EmbeddingBackend, float], ...]   # (backend, weight)
    name: str = "ensemble"
    dim: int = EMBED_DIM
    default_threshold: float = 0.40

    def embed(self, text: str) -> tuple[float, ...]:
        # Concatenate per-member unit vectors scaled by sqrt(weight),
        # then renormalise. cosine(ens(a), ens(b)) =
        # sum_i w_i * cosine(b_i(a), b_i(b)) / sum_i w_i.
        ...
```

Why this trick: cosine over the concatenation of two unit vectors
scaled by `sqrt(w_i)` equals the weighted average cosine, so we get
the full convex combination *without* changing the call signature
(`embed -> tuple[float, ...]`). All existing call sites
(`embedding_label_recovery`, `hits`, `sweep`, `_score_row`) keep
working because they only call `cosine(embed(a), embed(b))`.

The ensemble's `dim` becomes `sum(m.dim for m, _ in members)` — small
break of the "256-everywhere" invariant, but the only constraint
callers have is "two vectors are equal-length", which holds.

## Tests (`tests/test_ensemble_backend.py`)

1. **Algebraic identity**: with two identical members at weight 1.0,
   `cosine(ens.embed(a), ens.embed(b))` ≈ `cosine(child.embed(a),
   child.embed(b))` (within 1e-6).
2. **Weight monotonicity**: an ensemble with `[(A, 0.9), (B, 0.1)]`
   produces a cosine closer to A's cosine than to B's on a
   case-by-case test.
3. **Calibration integration**: `sweep(load_corpus(),
   backend=EnsembleBackend(((HashedNGramBackend(), 1.0),
   (HashedNGramBackend(idf=default_idf_weights()), 1.0))))` returns a
   `CalibrationReport` whose `best_f1.f1` ≥ either child alone.
4. **Recovery smoke test**: ensemble flows through
   `embedding_label_recovery` with no exceptions.

## Out of scope

No new individual backends in this proposer — ensemble is the
contribution. The benchmark in test 3 uses the existing IDF and
non-IDF hashed-ngram backends as the two members.
