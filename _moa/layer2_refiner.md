# Layer 2 Refiner — Synthesis

## Citations
- **Take primary structure from Proposer 1** (`_moa/layer1_proposer1.md`):
  IDF-weighted hashed-n-gram embedding + new `flowwarden/calibration.py`
  module + `calibrate-semantic` CLI subcommand. Proposer 1 is the most
  *measurable* framing — it produces a precision/recall sweep we can
  assert against numerically, which the bench gates love.
- **Borrow span chunking from Proposer 2** (`_moa/layer1_proposer2.md`):
  long-span dilution is real; a sliding-window `_chunk_span` over span
  bodies strictly improves recall on long tool outputs and pairs
  cleanly with IDF (each chunk independently IDF-weighted).
- **Borrow backend protocol from Proposer 3** (`_moa/layer1_proposer3.md`)
  in *minimal* form: a tiny `EmbeddingBackend` Protocol + module-level
  `get_default_backend()` so we can route IDF-weighted vs uniform
  through the same call site without an `idf=` kwarg sprawl. We do NOT
  ship the SentenceTransformerBackend in this round (out of scope, no
  hard dep allowed); but the Protocol clears the runway for it.
- **Skip from Proposer 2:** multi-resolution n-gram band partitioning
  — too speculative; IDF + chunking already addresses the
  rare-identifier recall problem. We keep `NGRAM_N=4` to honour the
  pinned-constant test.
- **Skip from Proposer 3:** `CompositeBackend`, env-var selection, and
  policy DSL `config embedding_backend` field — pure architecture, no
  measurable accuracy win this round.

## Final design (deeper than any single proposer)

### 1. `flowwarden/embedding.py` — additive

- New `EmbeddingBackend` Protocol (Proposer 3) with `name`, `dim`,
  `default_threshold`, `embed(text)`.
- Existing free `embed()` becomes a thin wrapper around the active
  backend; default backend = `HashedNGramBackend()`.
- `HashedNGramBackend` accepts optional `idf: Mapping[int,float]`.
- `fit_idf(documents)` (Proposer 1) returns `dict[int, float]` over
  hash buckets using smoothed log-IDF.
- `embedding_label_recovery` & `hits` accept `backend=None` and
  `chunk_chars: int | None = 160` (Proposer 2). When set, span bodies
  longer than `chunk_chars` are sliding-windowed (stride = chunk/2,
  cap 16 chunks) and recovery picks max cosine across chunks.
- New module-level `DEFAULT_IDF` lazily fitted from
  `benchmarks/semantic-propagation/corpus.jsonl` on first use (cached).
- New `IDF_DEFAULT_THRESHOLD = 0.32` (TBD — set after measurement,
  lower than uniform 0.40 because IDF tightens the cosine distribution).

### 2. `flowwarden/calibration.py` — new

- `@dataclass CalibrationPoint(threshold, recall, precision, f1, tp, fp, fn, tn)`
- `@dataclass CalibrationReport(points, best_f1, best_for_recall, backend_name)`
- `sweep(corpus, backend=None, thresholds=None) -> CalibrationReport`
- `recommend_threshold(corpus, target_recall, backend=None) -> float`
- `load_corpus(path) -> list[dict]` thin loader for the JSONL format.

### 3. `flowwarden/cli.py` — new subcommand

- `flowwarden calibrate-semantic [--corpus PATH] [--backend NAME]
   [--use-idf] [--target-recall 0.92] [--write-results PATH] [--cases]`
- Prints JSON: `{"backend": ..., "best_f1": {...}, "best_for_recall":
  {...}, "points": [...]}`.

### 4. Tests — `tests/test_calibration.py`

- `test_sweep_returns_monotonically_non_increasing_recall` — recall
  must not increase as threshold rises.
- `test_recommend_threshold_meets_floor` — chosen θ achieves
  recall ≥ floor on the same corpus.
- `test_idf_strictly_improves_precision_at_recall_floor` — at the
  recall floor (0.92), IDF-weighted backend's precision ≥ uniform
  backend's precision (Proposer 1 main claim).
- `test_chunking_recovers_long_span` — synthetic 400-char span with
  one tainted sentence is recovered via chunked recovery; not
  recovered without chunking.
- `test_calibrate_semantic_cli_writes_report` — CLI runs end to end,
  emits JSON with required fields.
- `test_calibrate_semantic_cli_target_recall_gate` — when target
  recall is unreachable, the CLI exits non-zero.

### 5. Regression invariants
- All 108 existing tests still pass.
- `test_corpus_recall_meets_default_threshold` (uses uniform default)
  unchanged.
- Existing `embed()` / `cosine()` signatures unchanged.

## Estimated LOC
- embedding.py: +120 (additive, no deletions)
- calibration.py: +180 (new)
- cli.py: +60 (new subcommand)
- __init__.py: +12
- tests/test_calibration.py: +220 (new)
- Total ≈ +590 LOC
