# Proposer 1 — Statistical rigor framing

## Target module
`flowwarden/calibration.py`.

## Problem
The current sweep returns point estimates only. An operator picking a
threshold from a 200-row corpus has no idea whether the chosen
operating point is meaningful or noise. There is no way to:

1. Report a confidence interval on precision/recall at the picked
   threshold.
2. Detect when the corpus is too small to discriminate two backends.
3. Compare two `BackendSelection`s as "significantly different".

## Proposed surface

Add to `flowwarden/calibration.py`:

```python
@dataclass(frozen=True)
class ConfidenceInterval:
    lower: float
    point: float
    upper: float
    level: float  # e.g. 0.95

def wilson_interval(successes: int, n: int, level: float = 0.95) -> ConfidenceInterval:
    """Wilson score interval for a binomial proportion."""

def point_with_ci(point: CalibrationPoint, level: float = 0.95) -> dict:
    """Return precision / recall / F1 with Wilson 95% CIs as dict."""

def bootstrap_threshold(
    corpus: Iterable[dict],
    *,
    backend: EmbeddingBackend | None = None,
    target_recall: float = 0.92,
    n_resamples: int = 200,
    rng_seed: int = 0,
) -> ConfidenceInterval:
    """Bootstrap a CI for the recommended threshold by resampling rows."""
```

Rationale: Wilson over Wald — narrow corpora produce tp+fp small, and
Wald collapses to (0,1) or worse goes negative. Bootstrap over
threshold uses deterministic seed for reproducibility.

## Tests
- Wilson interval on n=100, p=0.9 ≈ (0.825, 0.945). Pin to
  ±0.01 tolerance.
- Bootstrap CI on the shipped corpus narrows as `n_resamples` grows.
- `point_with_ci(p)` returns dict with `recall_ci` keys etc.

## Why this framing
Calibration is fundamentally a statistics problem. Adding confidence
intervals turns the existing point-estimate API into one that
operators can actually trust at the boundary of the corpus size.
