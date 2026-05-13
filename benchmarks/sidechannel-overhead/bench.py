"""Sidechannel runtime middleware overhead benchmark.

Step 64 of ``docs/100_STEPS.md`` and the README's "Performance / accuracy
targets" line *Runtime per-call overhead < 8 ms p99 on top of the LLM
call*: this script measures the per-call wall-clock cost the
flowwarden runtime adds to a tool invocation that goes through the
full sidechannel pipeline (label propagation, marker injection, policy
evaluation, provenance graph append, runlog write).

It is the *included* sidechannel benchmark referenced in the README.
The bench drives a representative two-tool fixture (``_src`` ->
``_sink``) under :func:`flowwarden.install`, records nanosecond-precise
wall-clock samples for each tool call, computes p50/p95/p99/max, and
emits both a single-line JSON report on stdout and a CSV next to this
script (``last.csv``) so the perf dashboard (Step 98) can track
regressions over time.

The script's exit code is ``1`` if the measured p99 exceeds the budget
(default 8 ms, the README target); otherwise ``0``.

Run directly:

    python benchmarks/sidechannel-overhead/bench.py

or with a custom budget / iter count:

    python benchmarks/sidechannel-overhead/bench.py --iters 500 --budget-ms 8.0
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
import time
from pathlib import Path

# Make the benchmark runnable as a script without installing the package.
_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from flowwarden import Label, install, tool  # noqa: E402


def _percentile(sorted_ns: list[int], p: float) -> float:
    """Return the ``p``-th percentile (0..1) of ``sorted_ns`` in ms."""
    if not sorted_ns:
        return float("nan")
    idx = min(len(sorted_ns) - 1, int(len(sorted_ns) * p))
    return sorted_ns[idx] / 1e6


def run(iters: int, warmup: int = 50) -> dict:
    """Run the sidechannel overhead bench and return a summary dict."""
    PII = Label("pii")

    @tool(returns=PII)
    def _src(x: str) -> str:
        return f"data-{x}"

    @tool(accepts={"body": "external"})
    def _sink(body: str) -> None:
        return None

    pol_text = (
        "allow label(pii) flow_to tool(_sink).\n"
        "config embedding_theta = 0.78.\n"
    )

    # Baseline: raw function call (no middleware) so the report can
    # quote the *delta* the runtime adds over a no-op tool body.
    base: list[int] = []
    for _ in range(iters):
        t0 = time.perf_counter_ns()
        _ = "data-c"
        base.append(time.perf_counter_ns() - t0)

    samples_ns: list[int] = []
    with install(pol_text) as run_ctx:  # noqa: F841 (context only)
        for _ in range(min(warmup, iters)):
            r = _src("warm")
            _sink(body=r)
        for _ in range(iters):
            t0 = time.perf_counter_ns()
            r = _src("c")
            _sink(body=r)
            samples_ns.append(time.perf_counter_ns() - t0)

    samples_ns.sort()
    base.sort()
    base_p50 = base[len(base) // 2] / 1e6 if base else float("nan")

    return {
        "iters": iters,
        "warmup": warmup,
        "baseline_p50_ms": round(base_p50, 6),
        "p50_ms": round(_percentile(samples_ns, 0.50), 6),
        "p95_ms": round(_percentile(samples_ns, 0.95), 6),
        "p99_ms": round(_percentile(samples_ns, 0.99), 6),
        "max_ms": round(samples_ns[-1] / 1e6, 6),
        "samples_ns": samples_ns,
    }


def _write_csv(path: Path, summary: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["metric", "value_ms"])
        for key in ("baseline_p50_ms", "p50_ms", "p95_ms", "p99_ms", "max_ms"):
            w.writerow([key, summary[key]])
        w.writerow(["iters", summary["iters"]])


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--iters", type=int, default=500, help="sample count")
    p.add_argument("--warmup", type=int, default=50, help="warmup iterations")
    p.add_argument(
        "--budget-ms",
        type=float,
        default=8.0,
        help="p99 budget in ms; exit 1 if exceeded",
    )
    p.add_argument(
        "--csv",
        type=Path,
        default=Path(__file__).with_name("last.csv"),
        help="where to write the summary CSV",
    )
    p.add_argument(
        "--json-out",
        type=Path,
        default=None,
        help="optional path to also write the summary JSON",
    )
    args = p.parse_args(argv)

    summary = run(args.iters, args.warmup)
    public = {k: v for k, v in summary.items() if k != "samples_ns"}
    public["budget_ms"] = args.budget_ms
    public["within_budget"] = summary["p99_ms"] <= args.budget_ms

    print(json.dumps(public, indent=2))
    _write_csv(args.csv, summary)
    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(public, indent=2), encoding="utf-8")

    if summary["p99_ms"] > args.budget_ms:
        print(
            f"FAIL: p99 {summary['p99_ms']:.4f} ms > budget {args.budget_ms} ms",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
