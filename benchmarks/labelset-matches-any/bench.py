"""Micro-benchmark for ``LabelSet.matches_any``.

Sweep set sizes, time ``matches_any`` per call, fit a log-log slope,
and emit a CSV. Step 25 of ``docs/100_STEPS.md``.

Run with ``python benchmarks/labelset-matches-any/bench.py`` from the
repo root.
"""
from __future__ import annotations

import argparse
import csv
import math
import statistics
import sys
import time
from pathlib import Path

# Make the benchmark runnable as a script without installing the package.
_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from flowwarden.labels import Label, LabelSet  # noqa: E402


def _build_set(n: int) -> LabelSet:
    """Build an n-element LabelSet whose last entry matches the test pattern."""
    items = [Label(name=f"tag_{i}", attrs=(("idx", str(i)),)) for i in range(n - 1)]
    items.append(Label(name="hit", attrs=(("tenant", "acme"), ("region", "eu"))))
    return LabelSet(items)


def _time_call(fn, reps: int) -> float:
    """Return the median wall-clock seconds of ``reps`` calls of ``fn()``."""
    samples: list[float] = []
    for _ in range(reps):
        t0 = time.perf_counter()
        fn()
        samples.append(time.perf_counter() - t0)
    return statistics.median(samples)


def _slope_log_log(xs: list[int], ys: list[float]) -> float:
    """Least-squares slope of log(y) vs log(x)."""
    lx = [math.log(x) for x in xs]
    ly = [math.log(max(y, 1e-12)) for y in ys]
    mx = sum(lx) / len(lx)
    my = sum(ly) / len(ly)
    num = sum((a - mx) * (b - my) for a, b in zip(lx, ly))
    den = sum((a - mx) ** 2 for a in lx)
    return num / den if den else float("nan")


def run(base: int, steps: int, reps: int) -> tuple[list[dict], float, float]:
    sizes = [base * (2 ** i) for i in range(steps)]
    rows: list[dict] = []
    hit_times: list[float] = []
    miss_times: list[float] = []

    for n in sizes:
        s = _build_set(n)
        # Inner loop count amortises clock granularity at small n.
        inner = max(1, 2000 // max(1, int(math.log2(n))))

        def _hit(s=s, inner=inner) -> None:
            for _ in range(inner):
                s.matches_any("hit")

        def _miss(s=s, inner=inner) -> None:
            for _ in range(inner):
                s.matches_any("never_present")

        thit = _time_call(_hit, reps) / inner
        tmiss = _time_call(_miss, reps) / inner
        rows.append({"n": n, "hit_seconds": thit, "miss_seconds": tmiss, "inner": inner})
        hit_times.append(thit)
        miss_times.append(tmiss)
        print(
            f"n={n:>8}  hit={thit*1e6:8.3f} µs  miss={tmiss*1e6:8.3f} µs  "
            f"(inner={inner}, reps={reps})",
            flush=True,
        )

    hit_slope = _slope_log_log(sizes, hit_times)
    miss_slope = _slope_log_log(sizes, miss_times)
    return rows, hit_slope, miss_slope


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--base", type=int, default=1024, help="smallest set size")
    p.add_argument("--steps", type=int, default=5, help="number of doublings")
    p.add_argument("--reps", type=int, default=5, help="median over this many reps")
    p.add_argument(
        "--max-slope",
        type=float,
        default=1.4,
        help="fail if either log-log slope exceeds this (1.0 = linear)",
    )
    p.add_argument(
        "--csv",
        type=Path,
        default=Path(__file__).with_name("last.csv"),
        help="where to write the per-size CSV",
    )
    args = p.parse_args(argv)

    rows, hit_slope, miss_slope = run(args.base, args.steps, args.reps)
    print(f"\nlog-log slope (hit pattern):  {hit_slope:.3f}")
    print(f"log-log slope (miss pattern): {miss_slope:.3f}")

    args.csv.parent.mkdir(parents=True, exist_ok=True)
    with args.csv.open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=["n", "hit_seconds", "miss_seconds", "inner"])
        w.writeheader()
        for row in rows:
            w.writerow(row)
    print(f"wrote {args.csv}")

    bad = max(hit_slope, miss_slope)
    if bad > args.max_slope:
        print(
            f"FAIL: empirical slope {bad:.3f} > {args.max_slope:.3f}; "
            "matches_any does not look linear in n",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
