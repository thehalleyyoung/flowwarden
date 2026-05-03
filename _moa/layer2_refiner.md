# Layer 2 refiner

## Selected base structure
**Proposer 2** (stratified / per-kind). It's the highest-leverage
because it produces a `KindThresholdMap` the runtime can actually
consume per call. Statistical and cost dimensions become *modifiers*
on top of stratification.

## Integration plan

Take Proposer 2's `StratifiedReport` / `KindThresholdMap` as the
spine. Fold in:

- **From Proposer 1**: attach `ConfidenceInterval` to every
  `CalibrationPoint` exposed in `to_dict()`. Implement
  `wilson_interval` once, re-use it for precision and recall.
  Bootstrap CI is for the *aggregate* threshold to keep cost low —
  resampling each kind separately is too expensive at low row counts.
- **From Proposer 3**: add `CostModel` and `min_cost_threshold`, but
  also make `fit_kind_thresholds` accept a `CostModel` so per-kind
  thresholds minimise cost rather than just hit a recall floor.
  PR-AUC is added at the report level — useful for backend
  comparison even when no operating point is fixed.

## Final API surface (delta on `flowwarden/calibration.py`)

```python
@dataclass(frozen=True)
class ConfidenceInterval:
    lower: float
    point: float
    upper: float
    level: float

def wilson_interval(successes: int, n: int, level: float = 0.95) -> ConfidenceInterval

@dataclass(frozen=True)
class CostModel:
    fp_cost: float = 1.0
    fn_cost: float = 1.0
    def total(self, point: CalibrationPoint) -> float

def min_cost_threshold(
    corpus, cost, *, backend=None
) -> tuple[float, CalibrationPoint]

def pr_auc(report: CalibrationReport) -> float

@dataclass(frozen=True)
class StratifiedReport:
    overall: CalibrationReport
    by_kind: dict[str, CalibrationReport]
    def best_per_kind(self) -> dict[str, CalibrationPoint]
    def to_dict(self) -> dict        # includes per-kind CIs

def stratified_sweep(corpus, *, backend=None) -> StratifiedReport

@dataclass(frozen=True)
class KindThresholdMap:
    per_kind: dict[str, float]
    fallback: float
    def threshold_for(self, kind: str | None) -> float
    def to_dict(self) -> dict

def fit_kind_thresholds(
    corpus,
    *,
    backend=None,
    target_recall: float = 0.92,
    cost: CostModel | None = None,    # if given, minimise cost not floor
) -> KindThresholdMap
```

## Open risks (deferred to L3)

1. **Wilson math**: spec the formula with z=1.96 for 0.95 to keep
   tests deterministic. Source: scipy.stats reference.
2. **Stratification with empty kinds**: a kind with all
   `should_recover=False` has undefined recall — `best_for_recall`
   returns None — `fit_kind_thresholds` falls back to global.
3. **Bootstrap determinism**: use `random.Random(seed)` not
   `np.random` to avoid a numpy dependency for calibration.
4. **PR-AUC ordering**: report points sorted by *threshold ascending*
   give recall *descending*; trapezoidal AUC must walk recall
   monotonically — sort by recall before integrating.

## Tests planned
- Wilson on n=100, p=0.9 ≈ (0.825, 0.945).
- Stratified sweep returns one sub-report per kind in shipped corpus
  (≥ 2 kinds).
- KindThresholdMap.threshold_for(unknown) == fallback.
- min_cost_threshold with fn_cost ≫ fp_cost picks lowest threshold.
- pr_auc on perfect separator = 1.0; on inverted = 0 (or low).
- `fit_kind_thresholds(cost=CostModel(1, 100))` selects looser
  thresholds than the default recall-floor variant.

Lineage: structure from Proposer 2; CIs from Proposer 1 §"Wilson"; cost &
PR-AUC from Proposer 3 §"CostModel" / §"pr_auc".
