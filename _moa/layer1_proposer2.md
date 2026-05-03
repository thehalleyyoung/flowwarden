# Proposer 2 — Multi-Resolution N-Gram Mixture (signal-engineering framing)

## Target module
`flowwarden/embedding.py`

## One-line thesis
A single 4-gram window forces a sharp accuracy/recall trade-off. Rare
identifiers (`sk-live-...`, `4001-5523`) are best matched by long
character n-grams (6-8) which preserve the literal substring, while
paraphrases need short n-grams (2-3) and word-token overlap to find
shared content words. **Use a *mixture* embedding that concatenates
multiple n-gram resolutions in fixed sub-bands of the vector**, with
per-band L2 normalisation so no band dominates.

## What changes

1. **`flowwarden/embedding.py`**
   - Replace single-window `_ngrams` with `_multi_ngrams(text, ns=(3,4,6))`.
   - Partition the 256-dim vector into bands: `[0:96)` for 3-grams,
     `[96:160)` for 4-grams, `[160:256)` for 6-grams.
   - Normalise each band independently, then concat.
   - Word tokens kept (they live in the 4-gram band, slot via a
     separate hash domain so they don't collide with char n-grams).
   - **Pin `NGRAM_N=4` constant for the existing test, but expose a
     new `NGRAM_NS=(3,4,6)` tuple constant.**
   - Add a new boolean kwarg `multi_resolution: bool = True` to
     `embed()`. Default flips to True only AFTER calibration on the
     corpus passes the existing recall/precision gates.

2. **`flowwarden/embedding.py` — span chunking**
   - Currently a single span body is embedded as one vector. For long
     tool outputs (>200 chars) this dilutes any one rare identifier.
   - Add `_chunk_span(body, max_chars=120)` that emits sliding windows
     and keeps a `body_vecs: list[tuple]`. Recovery picks the max
     cosine across chunks, which strictly improves recall on long
     spans without increasing FP rate.

3. **Numerical stability**
   - Replace `sum(...)` cosine with kahan compensated sum for vectors
     with > 4 bands; pin to ULP-stable cosine in tests.

4. **Tests** — `tests/test_embedding_multires.py`:
   - 6-gram band pulls `sk-live-9f3a2b1c8d7e` cosine to ≥ 0.5 even
     with a long surrounding paragraph;
   - banded normalisation: shuffling the order of bands does not
     change cosine (i.e. each band has unit norm);
   - chunking: a 400-char body containing one tainted sentence still
     recovers at θ=0.4;
   - existing `test_corpus_recall_meets_default_threshold` still
     passes (regression guard).

## Why this framing

The taint problem is two problems in a trench-coat: literal-string
recall (account numbers, keys) and semantic recall (rephrased PHI).
Different n-gram windows are the right tool for each. A single
mixture embedding is cheaper than running both and picking the max.

## Risks
- Band partitioning is hash-collision sensitive at small dims → hash
  into per-band sub-domains using `blake2b(..., person=band_tag)`.
- Chunk explosion on huge spans → cap chunks at 16 per span.

## Files touched
- `flowwarden/embedding.py` (~120 LOC restructure, additive flag)
- `tests/test_embedding_multires.py` (new, ~100 LOC)
- `flowwarden/__init__.py` (+5 LOC exports)
