# Layer 3 Refiner — Implementation-Ready Spec

## Citations
- **Primary structure:** Layer 2 refiner (`_moa/layer2_refiner.md`),
  which itself selected Proposer 1's IDF + calibration framing
  (`_moa/layer1_proposer1.md`).
- **Span chunking** integrated from Proposer 2 (`_moa/layer1_proposer2.md`).
- **Backend protocol** integrated, in minimal form, from Proposer 3
  (`_moa/layer1_proposer3.md`).
- **Adjustments at this layer** (deeper than L2):
  1. Add a *concrete* threshold-search algorithm (not just a sweep)
     for `recommend_threshold` — bisection on a sorted unique-cosine
     candidate set, not a fixed grid (more accurate, no need to
     guess granularity).
  2. Move bench-corpus loading into `calibration.load_corpus` and
     reuse it from BOTH `cli.bench-semantic` and `cli.calibrate-semantic`
     (de-dup).
  3. Use `functools.lru_cache` on `_default_idf_weights()` so the
     bundled-corpus IDF is computed at most once per process.
  4. Expose `EmbeddingBackend`, `HashedNGramBackend`, `fit_idf`,
     `CalibrationReport`, `CalibrationPoint`, `sweep`,
     `recommend_threshold` from `flowwarden/__init__.py`.

## Concrete API (to be implemented verbatim)

### `flowwarden/embedding.py` additions
```python
class EmbeddingBackend(Protocol):
    name: str
    dim: int
    default_threshold: float
    def embed(self, text: str) -> tuple[float, ...]: ...

@dataclass(frozen=True)
class HashedNGramBackend:
    name: str = "hashed-ngram"
    dim: int = EMBED_DIM
    default_threshold: float = DEFAULT_THRESHOLD
    idf: Mapping[int, float] | None = None
    def embed(self, text: str) -> tuple[float, ...]: ...

def fit_idf(documents: Iterable[str]) -> dict[int, float]:
    """Smoothed log-IDF per hash bucket: log((N+1)/(df+1)) + 1."""

def _default_idf_weights() -> dict[int, float]:
    """Lazily-fitted IDF over the bundled benchmark corpus (cached)."""

# embedding_label_recovery / hits gain:
#   backend: EmbeddingBackend | None = None,
#   chunk_chars: int | None = 160,
# Defaults preserve existing behaviour exactly.
```

### `flowwarden/calibration.py` (new)
```python
@dataclass(frozen=True)
class CalibrationPoint:
    threshold: float
    tp: int; fp: int; fn: int; tn: int
    @property
    def recall(self) -> float: ...
    @property
    def precision(self) -> float: ...
    @property
    def f1(self) -> float: ...
    def to_dict(self) -> dict: ...

@dataclass(frozen=True)
class CalibrationReport:
    backend_name: str
    points: tuple[CalibrationPoint, ...]
    @property
    def best_f1(self) -> CalibrationPoint: ...
    def best_for_recall(self, floor: float) -> CalibrationPoint | None: ...
    def to_dict(self) -> dict: ...

def load_corpus(path: str | Path | None = None) -> list[dict]: ...

def _candidate_thresholds(corpus, backend) -> list[float]:
    """Unique sentence-vs-span cosines, sorted descending — exact
    Pareto frontier with no grid-quantisation error."""

def sweep(corpus, backend=None, thresholds=None) -> CalibrationReport: ...

def recommend_threshold(
    corpus, target_recall=0.92, backend=None
) -> tuple[float, CalibrationPoint]:
    """Highest-precision threshold on the Pareto frontier whose
    recall meets the floor. Raises ValueError if unreachable."""
```

### `flowwarden/cli.py` — `calibrate-semantic` subcommand
```
flowwarden calibrate-semantic
  [--corpus PATH]            default = bundled
  [--backend NAME]           default = "hashed-ngram"
  [--use-idf]                fit IDF from corpus (or use bundled-default)
  [--target-recall FLOAT]    default = 0.92
  [--write-results PATH]
  [--cases]                  include per-case detail
Exit 0 on success, 1 if target unreachable.
Stdout: JSON {"backend": ..., "best_f1": {...}, "recommended": {...},
              "points": [...], "cases": [...] (optional)}
```

## Implementation order
1. Add `EmbeddingBackend` Protocol + `HashedNGramBackend` dataclass to
   `embedding.py`. Refactor module-level `embed()` to delegate.
2. Add `fit_idf` + cached `_default_idf_weights`.
3. Add `chunk_chars` + chunking logic to `embedding_label_recovery`
   and `hits`.
4. Create `flowwarden/calibration.py` with the API above.
5. Wire `calibrate-semantic` CLI subcommand.
6. Update `flowwarden/__init__.py` exports.
7. Add `tests/test_calibration.py` with the six tests from L2 plus
   one additional test pinning `recommend_threshold`'s exact behaviour
   on the bundled corpus (regression anchor for future tuning).
8. Run full test suite — must pass green.

## Acceptance gates
- `pytest -x -q` → all tests pass.
- New CLI subcommand returns recall ≥ 0.92 with default settings.
- IDF-weighted backend gives `precision_at_recall_092_idf >=
  precision_at_recall_092_uniform` on the bundled corpus.
- No deletions in `embedding.py`; no API regressions.
