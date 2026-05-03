# Proposer 3 — Cost-aware / decision-theoretic framing

## Target module
`flowwarden/calibration.py`.

## Problem
`recommend_threshold` and `select_backend` use a *recall floor* as the
only operator knob. In production, FP and FN have very different
costs:

- An FN (label-recovery missed) means a tainted span flows through an
  LLM rewrite untracked → silent policy bypass.
- An FP (over-recovery) means a benign sentence inherits a label →
  spurious policy denial, agent halts.

For a regulated agent, FN cost ≫ FP cost; for a developer-loop agent
FP is what kills usability. There is no API for either.

## Proposed surface

```python
@dataclass(frozen=True)
class CostModel:
    fp_cost: float = 1.0
    fn_cost: float = 1.0

    def total(self, point: CalibrationPoint) -> float:
        return point.fp * self.fp_cost + point.fn * self.fn_cost

def min_cost_threshold(
    corpus: Iterable[dict],
    cost: CostModel,
    *,
    backend: EmbeddingBackend | None = None,
) -> tuple[float, CalibrationPoint]:
    """Return the threshold minimising weighted cost."""

def expected_loss_curve(
    report: CalibrationReport, cost: CostModel
) -> list[tuple[float, float]]:
    """(threshold, total_cost) for each sweep point."""

# Plus: an AUC summary of the report
def pr_auc(report: CalibrationReport) -> float:
    """Trapezoidal precision-recall AUC."""
```

Add a CLI flag `--cost-fn 5 --cost-fp 1` to `calibrate-semantic` so
operators set the cost ratio directly rather than picking a recall
floor by feel.

## Tests
- `CostModel(1,1).total(p)` equals `p.fp + p.fn`.
- `min_cost_threshold` with `fn_cost=1000` always returns the lowest
  threshold (recall=1).
- PR-AUC on a perfect-separator synthetic corpus equals 1.0; on a
  random-label corpus is ≈ base rate.

## Why this framing
Recall floor is one specific cost ratio. Operator-set costs are
strictly more general and let flowwarden honestly answer "this
backend has 2× the expected loss of that one for your deployment".
