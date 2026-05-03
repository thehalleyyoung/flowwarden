# Layer 3 refiner — final, executable plan

I keep L2's structure (stratified spine + Wilson CIs + cost model +
PR-AUC) and resolve the open risks L2 deferred. Lineage cited inline.

## Resolutions to L2's deferred risks

1. **Wilson formula** — explicit, vendored:
   ```
   z = 1.959963984540054   # for level=0.95, fixed
   p_hat = successes / n
   denom = 1 + z*z/n
   center = (p_hat + z*z/(2*n)) / denom
   half = z * sqrt((p_hat*(1-p_hat) + z*z/(4*n))/n) / denom
   ```
   For other levels, derive `z` via `math.sqrt(2)*erfcinv(1-level)` —
   but keep a hardcoded table for {0.90, 0.95, 0.99} so that
   stdlib-only math (no scipy) suffices. n=0 → return (0,0,1,level).

2. **Stratification with empty / one-class kinds**:
   `stratified_sweep` keeps every kind in `by_kind`. A kind with zero
   positives → recall undefined; `best_for_recall` returns None.
   `fit_kind_thresholds` then *omits* that kind from `per_kind`
   (caller falls back via `threshold_for`).

3. **Bootstrap is OUT of L3 scope.** L2's bootstrap_threshold added
   complexity (resampling thresholds → re-running sweep N times) for
   limited operator value vs. the simpler Wilson CI on the picked
   point. We ship Wilson now; bootstrap is a follow-up.

4. **PR-AUC ordering**: sort sweep points by recall ascending,
   integrate trapezoidally on (recall, precision). When recall ties,
   keep the higher precision (i.e., dedupe on recall → max precision).

## Final code delta — `flowwarden/calibration.py`

Append (after existing `__all__`, before re-exports). New imports:
`math`, `statistics` already present implicitly via `math`.

### New types/functions (full signatures)

```python
@dataclass(frozen=True)
class ConfidenceInterval:
    lower: float
    point: float
    upper: float
    level: float

    def to_dict(self) -> dict:
        return {"lower": round(self.lower,4), "point": round(self.point,4),
                "upper": round(self.upper,4), "level": self.level}

_Z_TABLE = {0.90: 1.6448536269514722, 0.95: 1.959963984540054, 0.99: 2.5758293035489004}

def wilson_interval(successes: int, n: int, level: float = 0.95) -> ConfidenceInterval

def point_with_ci(point: CalibrationPoint, level: float = 0.95) -> dict
    # returns dict with {threshold, tp, fp, fn, tn,
    #                    precision_ci, recall_ci, f1}

@dataclass(frozen=True)
class CostModel:
    fp_cost: float = 1.0
    fn_cost: float = 1.0
    def total(self, point: CalibrationPoint) -> float:
        return point.fp * self.fp_cost + point.fn * self.fn_cost

def min_cost_threshold(corpus, cost, *, backend=None) -> tuple[float, CalibrationPoint]

def pr_auc(report: CalibrationReport) -> float

@dataclass(frozen=True)
class StratifiedReport:
    overall: CalibrationReport
    by_kind: Mapping[str, CalibrationReport]

    @property
    def n_kinds(self) -> int
    def best_per_kind(self) -> dict[str, CalibrationPoint]
    def to_dict(self) -> dict

def stratified_sweep(corpus, *, backend=None) -> StratifiedReport

@dataclass(frozen=True)
class KindThresholdMap:
    per_kind: Mapping[str, float]
    fallback: float
    def threshold_for(self, kind: str | None) -> float
    def to_dict(self) -> dict

def fit_kind_thresholds(
    corpus, *, backend=None, target_recall: float = 0.92,
    cost: CostModel | None = None,
) -> KindThresholdMap
```

### Algorithmic specifics

- `min_cost_threshold` returns the sweep point minimising `cost.total`,
  ties broken by lower threshold (recall-favouring).
- `fit_kind_thresholds(cost=...)` uses `min_cost_threshold` per kind;
  without `cost`, uses `recommend_threshold` semantics; fallback is
  computed once over the *whole* corpus by the same rule.
- `stratified_sweep` re-uses the global candidate threshold grid
  (union of per-row max-similarities) for every kind, so per-kind
  PR points are aligned and `sum(by_kind.tp@thr) == overall.tp@thr`.
- `pr_auc` emits 0.0 for an empty report; for one point, returns
  `precision*recall` (degenerate width-0 trapezoid → just the point).

### Re-exports

`flowwarden/__init__.py` exports new public names:
`ConfidenceInterval, wilson_interval, point_with_ci, CostModel,
min_cost_threshold, pr_auc, StratifiedReport, stratified_sweep,
KindThresholdMap, fit_kind_thresholds`.

## Test plan (`tests/test_calibration_v3.py`, new file)

| # | Test | Pin |
|---|------|-----|
| 1 | wilson_interval(90,100,0.95) | lower≈0.825, upper≈0.945, ±0.005 |
| 2 | wilson_interval(0,0) | (0.0,0.0,1.0,0.95) |
| 3 | wilson_interval(50,50,0.95) | upper==1.0, lower<1.0 |
| 4 | point_with_ci returns precision_ci with proper order | lo≤point≤up |
| 5 | CostModel(1,1).total = fp+fn | identity |
| 6 | CostModel(1,1000) → min-cost threshold = lowest sweep thr | ≤ all others |
| 7 | CostModel(1000,1) → min-cost threshold = highest sweep thr | ≥ all others |
| 8 | pr_auc on perfect separator (synthetic corpus) | == 1.0 |
| 9 | pr_auc on shipped corpus, default backend | > 0.5 |
| 10 | stratified_sweep on shipped corpus | by_kind has 4 keys (paraphrase, summarize, format_convert, unrelated) |
| 11 | stratified_sweep TP-conservation: ∃ thr where sum kind TPs = overall TP | invariant holds for thr=0.0 |
| 12 | best_per_kind keys ⊆ by_kind keys (only kinds with positives) | subset |
| 13 | KindThresholdMap.threshold_for("zzz") == fallback | identity |
| 14 | fit_kind_thresholds default returns map with paraphrase entry | "paraphrase" in per_kind |
| 15 | fit_kind_thresholds(cost=CostModel(1,1000)) per-kind ≤ default | per-kind looser |

## Apply order
1. Edit `flowwarden/calibration.py` — append new code, update `__all__`.
2. Edit `flowwarden/__init__.py` — import & re-export.
3. Create `tests/test_calibration_v3.py`.
4. Run `pytest -x -q`. Fix until green.

Lineage:
- Spine & per-kind / KindThresholdMap → **L1 Proposer 2**.
- Wilson CI / `ConfidenceInterval` → **L1 Proposer 1**.
- `CostModel` / `min_cost_threshold` / `pr_auc` → **L1 Proposer 3**.
- Stratification × cost composition (cost-aware per-kind fit) → **L2**.
- Risk resolution (z-table, AUC ordering, no-bootstrap) → **L3 (this)**.
