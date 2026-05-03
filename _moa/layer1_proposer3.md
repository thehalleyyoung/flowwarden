# Proposer 3 — Auto-select the best embedding backend for an operator

## Framing

The operator-facing pain point isn't "I wish there were more
backends." It is "given the corpus my agent actually produces, which
backend + threshold should I deploy?" Today the operator must run
`flowwarden calibrate-semantic` once per backend, eyeball
precision/recall reports, and pick — error-prone and undocumented.

The contribution is a **one-call selector**:

```python
selection = select_backend(
    candidates=[HashedNGramBackend(),
                HashedNGramBackend(idf=default_idf_weights())],
    corpus=load_corpus(),
    target_recall=0.92,
)
# -> BackendSelection(backend=..., threshold=..., point=...)
```

It calibrates every candidate via `sweep`, picks the one whose
`best_for_recall(target_recall)` has the highest precision (ties
broken by F1, then by fewer false positives), and returns the chosen
backend plus the calibrated threshold.

## Concrete deliverable

Add to `flowwarden/calibration.py`:

```python
@dataclass(frozen=True)
class BackendSelection:
    backend: EmbeddingBackend
    threshold: float
    point: CalibrationPoint
    report: CalibrationReport
    runners_up: tuple[tuple[str, CalibrationPoint], ...]

def select_backend(
    candidates: Iterable[EmbeddingBackend],
    corpus: Iterable[dict] | None = None,
    target_recall: float = 0.92,
) -> BackendSelection:
    ...
```

Tie-break order: `(precision desc, f1 desc, fp asc, threshold desc)`
— prefer the most precise, then most balanced, then strictest
operating point.

CLI surface: extend `flowwarden calibrate-semantic` with a
`--select` flag that accepts a comma-separated list of backend names
(`hashed-ngram`, `hashed-ngram-idf`) and prints the chosen backend
plus its operating point as JSON.

## Tests (`tests/test_select_backend.py`)

1. **Single candidate**: `select_backend([HashedNGramBackend()],
   load_corpus(), target_recall=0.9)` returns that backend and a
   threshold equal to `recommend_threshold(load_corpus(), 0.9)[0]`.
2. **Picks the better of two**: with both hashed-ngram and
   hashed-ngram-idf, the selector picks one of them and the chosen
   point's precision is `>=` either alone at the same recall floor.
3. **Infeasible recall**: requesting `target_recall=1.001` raises
   `ValueError`.
4. **CLI smoke**: invoking `flowwarden calibrate-semantic --select
   hashed-ngram,hashed-ngram-idf` exits 0 and emits valid JSON with
   keys `backend`, `threshold`, `precision`, `recall`, `f1`.

## Out of scope

No new backends in this proposer. The selector is generic — wired
through the existing `EmbeddingBackend` Protocol, it picks up any
backend introduced later (including those in proposers 1 and 2).
