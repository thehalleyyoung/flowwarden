#!/usr/bin/env python3
"""Benchmark the Rust ``evaluate_graph`` entry point (100_STEPS.md §60).

Measures wall-clock time for ``flowwarden_core.evaluate_graph`` on a
100-node linear provenance graph with 2 policy rules.  Reports p50,
p95, p99, and max latency in milliseconds and saves results to
``benchmarks/policy-eval/last.csv``.

Usage::

    python3 benchmarks/policy-eval/bench.py

Requirements:
    flowwarden_core must be installed (maturin develop).

Exit code 0 if p99 < 1 ms, 1 otherwise.
"""
from __future__ import annotations

import csv
import sys
import time
from pathlib import Path
from statistics import quantiles

# Ensure the repo root is on sys.path so flowwarden_core is importable.
_REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

try:
    import flowwarden_core as fc
except ImportError:
    print(
        "ERROR: flowwarden_core is not installed.\n"
        "Run: maturin develop --manifest-path flowwarden-core/python/pyproject.toml",
        file=sys.stderr,
    )
    sys.exit(2)

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

N_NODES = 100          # Number of nodes in the graph (README target)
N_POLICY_RULES = 2     # Number of policy rules
N_WARMUP = 50          # Warm-up iterations (not measured)
N_ITERATIONS = 2_000   # Measured iterations
P99_BUDGET_MS = 1.0    # README target: p99 < 1 ms


def _build_graph(n_nodes: int) -> fc.ProvenanceGraph:
    """Build a linear chain of *n_nodes* nodes.

    The first node carries the ``pii`` label; edges propagate it along
    the chain so the graph exercises both node-label and edge-label paths
    in the evaluator.
    """
    nodes = [
        fc.ProvenanceNode(
            f"n{i}", "tool_call", f"tool_{i}", ["pii", "secret"] if i == 0 else []
        )
        for i in range(n_nodes)
    ]
    edges = [
        fc.ProvenanceEdge(f"n{i}", f"n{i + 1}", ["pii"])
        for i in range(n_nodes - 1)
    ]
    return fc.ProvenanceGraph("bench-run", nodes, edges)


def main() -> int:
    # Build objects once — outside the timed section.
    policy_text = (
        "rule deny-pii if pii effect deny\n"
        "rule audit-secret if secret effect audit\n"
    )
    policy, errors = fc.parse_skeleton_policy(policy_text)
    if errors:
        print(f"Policy parse errors: {errors}", file=sys.stderr)
        return 2

    graph = _build_graph(N_NODES)

    # Warm-up — not recorded.
    for _ in range(N_WARMUP):
        fc.evaluate_graph(policy, graph)

    # Timed section.
    samples: list[float] = []
    for _ in range(N_ITERATIONS):
        t0 = time.perf_counter()
        fc.evaluate_graph(policy, graph)
        samples.append((time.perf_counter() - t0) * 1_000)  # → ms

    qs = quantiles(samples, n=100)
    p50 = qs[49]
    p95 = qs[94]
    p99 = qs[98]
    p_max = max(samples)

    print(
        f"evaluate_graph ({N_NODES}-node graph, {N_POLICY_RULES} rules, "
        f"{N_ITERATIONS} iterations)"
    )
    print(f"  p50  = {p50:.4f} ms")
    print(f"  p95  = {p95:.4f} ms")
    print(f"  p99  = {p99:.4f} ms")
    print(f"  max  = {p_max:.4f} ms")
    print(f"  budget: {P99_BUDGET_MS} ms  status: {'PASS' if p99 < P99_BUDGET_MS else 'FAIL'}")

    # Write CSV — must succeed even on subsequent runs.
    out_path = Path(__file__).parent / "last.csv"
    with open(out_path, "w", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(["metric", "value_ms"])
        writer.writerow(["n_nodes", N_NODES])
        writer.writerow(["n_rules", N_POLICY_RULES])
        writer.writerow(["n_iterations", N_ITERATIONS])
        writer.writerow(["p50_ms", f"{p50:.4f}"])
        writer.writerow(["p95_ms", f"{p95:.4f}"])
        writer.writerow(["p99_ms", f"{p99:.4f}"])
        writer.writerow(["max_ms", f"{p_max:.4f}"])
        writer.writerow(["budget_ms", P99_BUDGET_MS])
        writer.writerow(["status", "PASS" if p99 < P99_BUDGET_MS else "FAIL"])
    print(f"\nResults written to {out_path}")

    return 0 if p99 < P99_BUDGET_MS else 1


if __name__ == "__main__":
    sys.exit(main())
