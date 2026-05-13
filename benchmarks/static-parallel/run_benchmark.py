#!/usr/bin/env python3
"""Benchmark: serial vs parallel static analysis on the 200-tool fixture.

Usage::

    python3 benchmarks/static-parallel/run_benchmark.py

Writes results to ``benchmarks/static-parallel/last.csv``.
"""
from __future__ import annotations

import csv
import os
import sys
import tempfile
import time
from pathlib import Path

# Allow running from the repo root.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))

from flowwarden.static import analyse_flows


def write_fixture(root: Path, *, modules: int = 40, tools_per_module: int = 5) -> int:
    pkg = root / "agent_pkg"
    pkg.mkdir(parents=True, exist_ok=True)
    (pkg / "__init__.py").write_text(
        "from flowwarden import Label\nPII = Label('pii')\nEXTERNAL = 'external'\n"
    )
    total = 0
    for m in range(modules):
        lines = [
            "from flowwarden import tool, Label",
            "",
            "PII = Label('pii')",
            "EXTERNAL = 'external'",
            "",
        ]
        for t in range(tools_per_module):
            total += 1
            name = f"tool_m{m:03d}_t{t}"
            if t % 2 == 0:
                lines += [f"@tool(returns=PII)", f"def {name}(x: str) -> str:", f'    return "row=" + x', ""]
            else:
                lines += [f'@tool(accepts={{"body": EXTERNAL}})', f"def {name}(body: str) -> None:", "    return None", ""]
        lines += [
            f"def driver_m{m:03d}(seed: str) -> None:",
            f"    rec = tool_m{m:03d}_t0(seed)",
            f'    tool_m{m:03d}_t1(body="hi " + rec)',
            "",
        ]
        (pkg / f"mod_{m:03d}.py").write_text("\n".join(lines))
    return total


def _time_run(root: Path, workers: int, warmup: int = 1) -> float:
    for _ in range(warmup):
        analyse_flows(root, workers=workers)
    times = []
    for _ in range(3):
        t0 = time.perf_counter()
        analyse_flows(root, workers=workers)
        times.append(time.perf_counter() - t0)
    return min(times)


def main() -> None:
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        n = write_fixture(root, modules=40, tools_per_module=5)
        assert n == 200, n
        print(f"Fixture: {n} tools, {40} modules")
        cpu = os.cpu_count() or 1
        print(f"CPUs: {cpu}")

        serial = _time_run(root, workers=1)
        print(f"serial (workers=1): {serial:.3f}s")

        results = [("workers", "time_s", "speedup")]
        results.append(("1", f"{serial:.4f}", "1.00"))

        for w in [2, 4]:
            if w > cpu:
                print(f"Skipping workers={w} (only {cpu} CPUs)")
                continue
            t = _time_run(root, workers=w)
            speedup = serial / t if t > 0 else 0
            print(f"parallel (workers={w}): {t:.3f}s  speedup={speedup:.2f}x")
            results.append((str(w), f"{t:.4f}", f"{speedup:.2f}"))

    out = Path(__file__).parent / "last.csv"
    with out.open("w", newline="") as fh:
        csv.writer(fh).writerows(results)
    print(f"Results written to {out}")


if __name__ == "__main__":
    main()
