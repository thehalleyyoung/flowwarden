# Proposer 2 — Per-kind / stratified analysis framing

## Target module
`flowwarden/calibration.py`.

## Problem
The corpus contains rows tagged with `kind` (e.g. `paraphrase`,
`summarise`, `translate`). The current `sweep()` collapses them all
into one PR curve. An operator who deploys flowwarden to an agent
that mostly *summarises* tool outputs cannot tell:

1. What the per-kind precision/recall is at the picked threshold.
2. Whether one kind is dragging the overall F1 down.
3. Whether the threshold should be a *function of kind*.

The `_RowScore.kind` field is already populated but never consumed.

## Proposed surface

```python
@dataclass(frozen=True)
class StratifiedReport:
    overall: CalibrationReport
    by_kind: dict[str, CalibrationReport]   # kind -> sub-report
    n_kinds: int

    def best_per_kind(self) -> dict[str, CalibrationPoint]:
        """Best F1 point inside each kind."""

def stratified_sweep(
    corpus: Iterable[dict],
    *,
    backend: EmbeddingBackend | None = None,
) -> StratifiedReport:
    """Run sweep() globally AND per kind, sharing a common candidate
    threshold grid so the per-kind points are comparable."""

@dataclass(frozen=True)
class KindThresholdMap:
    """Threshold per kind + a fallback for unknown kinds."""
    per_kind: dict[str, float]
    fallback: float

    def threshold_for(self, kind: str | None) -> float: ...

def fit_kind_thresholds(
    corpus: Iterable[dict],
    *,
    backend: EmbeddingBackend | None = None,
    target_recall: float = 0.92,
) -> KindThresholdMap:
    """Per-kind recommend_threshold; fallback = global recommendation."""
```

## Tests
- Stratified sweep: `report.by_kind.keys()` matches distinct kinds.
- `stratified_sweep` per-kind PR is consistent — sum of per-kind
  TP equals overall TP at any common threshold.
- `fit_kind_thresholds` always returns a fallback even if a kind has
  zero positive examples (skips kind with `should_recover` all False).

## Why this framing
The per-kind dimension is structural: paraphrase is intrinsically
easier than translation. A single global threshold over-shoots one
and under-shoots the other. This is the highest-leverage extension
because it directly informs runtime behaviour (the runtime can pick a
threshold per call given the LLM's declared rewrite kind).
