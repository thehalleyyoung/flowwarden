# Proposer 1 — `TokenTfIdfBackend` for the embedding module

## Framing

The current default backend `HashedNGramBackend` (in
`flowwarden/embedding.py`) is a *character-level* hashed feature
extractor. Character n-grams are robust to inflection but lose a lot
of signal on paraphrases that swap whole words while keeping
information units intact (e.g. "rotated" → "we rotated"). On the
bundled benchmark corpus the IDF-weighted variant already helps, but
the lexical channel is still character-only.

Add a **complementary token-level TF-IDF backend** — the canonical
information-retrieval embedding — and wire it through every existing
extension point so calibration, recovery, and chunking treat it like
any other backend.

## Concrete deliverable

New class `TokenTfIdfBackend` in `flowwarden/embedding.py`:

* tokeniser: `_WORD_RE` (already exists) plus stems `_stem(tok)` —
  strip a small fixed set of suffixes (`s`, `es`, `ed`, `ing`) so that
  "rotates", "rotated", "rotating" land in the same bucket.
* per-document TF: sublinear `1 + log(count)` (standard scikit-learn
  default; suppresses common-word dominance without zeroing them).
* corpus IDF: reuse `fit_idf` shape but key on `(stem)` strings rather
  than hash bucket indices, then project into the same `EMBED_DIM`
  via the existing `_hash_index` so the vector lives in the same
  geometry as `HashedNGramBackend` (callers can mix them).
* `default_threshold = 0.50` — token vectors are sparser than
  char-ngrams so cosines on true paraphrases peak higher; calibration
  will refine this.
* `name = "token-tfidf"`, `dim = EMBED_DIM`.

Public helpers:

* `fit_token_idf(documents) -> dict[str, float]` — analogue of
  `fit_idf`.
* `default_token_idf() -> dict[str, float]` — lazily fit over
  `benchmarks/semantic-propagation/corpus.jsonl`, cached via
  `lru_cache(1)`.

## Tests (`tests/test_token_backend.py`)

1. **Stemming sanity**: `_stem("rotated") == _stem("rotating") ==
   "rotat"`.
2. **Round-trip**: `TokenTfIdfBackend().embed("hello world")` returns
   a 256-tuple, unit-norm (within 1e-6).
3. **Beats char-ngram on a paraphrase**: for a hand-picked corpus row
   (case-002 from the bundled corpus), the cosine between
   tool_output and rewrite under `TokenTfIdfBackend` is ≥ the cosine
   under `HashedNGramBackend()`.
4. **Calibration integration**: `sweep(load_corpus(),
   backend=TokenTfIdfBackend())` returns a `CalibrationReport` whose
   `best_f1.f1 >= 0.85` on the bundled corpus.
5. **Recovery integration**: `embedding_label_recovery(text, sc,
   backend=TokenTfIdfBackend(), threshold=0.40)` returns at least one
   `MarkerSpan` for an obvious paraphrase.

## Out of scope

No CLI changes, no calibration API changes — just add the backend
class and let it slot into the existing `EmbeddingBackend` Protocol.
