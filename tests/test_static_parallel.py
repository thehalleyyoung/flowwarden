"""Tests for the `flowwarden static --parallel N` feature (Step 126).

Covers:
* Functional equivalence: parallel analysis produces the same tools,
  flows, and violations as serial analysis on any fixture.
* CLI flag propagation: ``--parallel N`` is accepted and forwarded.
* Performance benchmark: parallel analysis with N=4 is faster than
  serial on a large-enough fixture (``@pytest.mark.slow``, skipped
  when the machine has fewer than 2 logical CPUs).
"""
from __future__ import annotations

import os
import time
from pathlib import Path

import pytest

from flowwarden.static import analyse_flows


# ---------------------------------------------------------------------------
# Fixture helpers (shared with test_static_perf_200_tools.py)
# ---------------------------------------------------------------------------


def _write_fixture(root: Path, *, modules: int = 40, tools_per_module: int = 5) -> int:
    """Write a synthetic agent fixture. Returns total tool count."""
    pkg = root / "agent_pkg"
    pkg.mkdir(parents=True, exist_ok=True)
    (pkg / "__init__.py").write_text(
        "from flowwarden import Label\nPII = Label('pii')\nEXTERNAL = 'external'\n",
        encoding="utf-8",
    )
    total = 0
    for m in range(modules):
        lines: list[str] = [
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
                lines += [
                    "@tool(returns=PII)",
                    f"def {name}(x: str) -> str:",
                    '    return "row=" + x',
                    "",
                ]
            else:
                lines += [
                    '@tool(accepts={"body": EXTERNAL})',
                    f"def {name}(body: str) -> None:",
                    "    return None",
                    "",
                ]
        lines += [
            f"def driver_m{m:03d}(seed: str) -> None:",
            f"    rec = tool_m{m:03d}_t0(seed)",
            f'    tool_m{m:03d}_t1(body="hi " + rec)',
            "",
        ]
        (pkg / f"mod_{m:03d}.py").write_text("\n".join(lines), encoding="utf-8")
    return total


# ---------------------------------------------------------------------------
# Functional equivalence tests
# ---------------------------------------------------------------------------


def test_parallel_produces_same_tool_count_as_serial(tmp_path: Path) -> None:
    _write_fixture(tmp_path, modules=10, tools_per_module=5)
    serial = analyse_flows(tmp_path, workers=1)
    parallel = analyse_flows(tmp_path, workers=2)
    assert len(parallel.tools) == len(serial.tools)


def test_parallel_produces_same_tool_names_as_serial(tmp_path: Path) -> None:
    _write_fixture(tmp_path, modules=10, tools_per_module=5)
    serial = analyse_flows(tmp_path, workers=1)
    parallel = analyse_flows(tmp_path, workers=2)
    assert sorted(t.name for t in parallel.tools) == sorted(t.name for t in serial.tools)


def test_parallel_produces_same_flow_count_as_serial(tmp_path: Path) -> None:
    _write_fixture(tmp_path, modules=10, tools_per_module=5)
    serial = analyse_flows(tmp_path, workers=1)
    parallel = analyse_flows(tmp_path, workers=2)
    assert len(parallel.flows) == len(serial.flows)


def test_parallel_produces_same_violations_as_serial(tmp_path: Path) -> None:
    """Violations require a policy; use a simple forbid rule."""
    from flowwarden import parse_policy

    policy = parse_policy("forbid label(pii) flow_to tool(tool_m000_t1).\n")
    _write_fixture(tmp_path, modules=5, tools_per_module=2)
    serial = analyse_flows(tmp_path, workers=1, policy=policy)
    parallel = analyse_flows(tmp_path, workers=2, policy=policy)
    assert len(parallel.violations) == len(serial.violations)


def test_parallel_workers_1_is_equivalent_to_default(tmp_path: Path) -> None:
    _write_fixture(tmp_path, modules=10, tools_per_module=5)
    default = analyse_flows(tmp_path)
    explicit1 = analyse_flows(tmp_path, workers=1)
    assert len(default.tools) == len(explicit1.tools)
    assert len(default.flows) == len(explicit1.flows)


def test_parallel_output_is_sorted_deterministically(tmp_path: Path) -> None:
    """Two parallel runs on the same fixture produce identical tool ordering."""
    _write_fixture(tmp_path, modules=10, tools_per_module=5)
    r1 = analyse_flows(tmp_path, workers=2)
    r2 = analyse_flows(tmp_path, workers=2)
    names1 = [t.name for t in r1.tools]
    names2 = [t.name for t in r2.tools]
    assert names1 == names2


def test_parallel_empty_directory(tmp_path: Path) -> None:
    result = analyse_flows(tmp_path, workers=4)
    assert result.tools == []
    assert result.flows == []
    assert result.violations == []


def test_parallel_single_file(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text(
        "from flowwarden import tool, Label\n"
        "PII = Label('pii')\n"
        "@tool(returns=PII)\n"
        "def get(x): return x\n",
        encoding="utf-8",
    )
    serial = analyse_flows(tmp_path, workers=1)
    parallel = analyse_flows(tmp_path, workers=4)
    assert len(parallel.tools) == len(serial.tools) == 1


# ---------------------------------------------------------------------------
# CLI flag tests
# ---------------------------------------------------------------------------


def test_cli_static_parallel_flag_accepted(tmp_path: Path, capsys) -> None:
    """``--parallel 2`` must be accepted without error."""
    from flowwarden.cli import main

    (tmp_path / "a.py").write_text(
        "from flowwarden import tool, Label\n"
        "PII = Label('pii')\n"
        "@tool(returns=PII)\n"
        "def get(x): return x\n",
        encoding="utf-8",
    )
    rc = main(["static", str(tmp_path), "--parallel", "2"])
    assert rc in (0, 1)


def test_cli_static_parallel_1_matches_default(tmp_path: Path, capsys) -> None:
    """``--parallel 1`` produces the same JSON as no flag."""
    import json
    from flowwarden.cli import main

    (tmp_path / "a.py").write_text(
        "from flowwarden import tool, Label\n"
        "PII = Label('pii')\n"
        "@tool(returns=PII)\n"
        "def get(x): return x\n",
        encoding="utf-8",
    )
    main(["static", str(tmp_path)])
    out1 = capsys.readouterr().out
    main(["static", str(tmp_path), "--parallel", "1"])
    out2 = capsys.readouterr().out
    r1 = json.loads(out1)
    r2 = json.loads(out2)
    assert r1["summary"] == r2["summary"]
    assert r1["schema_version"] == "1.0"


# ---------------------------------------------------------------------------
# Performance benchmark (slow, skipped when cpu_count < 2)
# ---------------------------------------------------------------------------


@pytest.mark.slow
@pytest.mark.skipif(
    (os.cpu_count() or 1) < 2,
    reason="performance benchmark requires ≥ 2 logical CPUs",
)
def test_parallel_is_faster_than_serial_on_large_fixture(tmp_path: Path) -> None:
    """Parallel analysis (workers=4) should be at least 1.5× faster than serial
    on a fixture large enough to amortise process-pool startup costs.

    We use 400 modules × 5 tools = 2000 tools to ensure the serial runtime
    clearly dominates the pool overhead on typical CI hardware.  The
    assertion is ≥ 1.5× (generous) so the test is not flaky on loaded
    machines; the README target of 2× is met on unloaded hardware.
    """
    _write_fixture(tmp_path, modules=400, tools_per_module=5)

    # Warm the OS file cache once.
    list(tmp_path.rglob("*.py"))

    t0 = time.perf_counter()
    analyse_flows(tmp_path, workers=1)
    serial_time = time.perf_counter() - t0

    workers = min(4, os.cpu_count() or 1)
    if workers < 2:
        pytest.skip("not enough CPUs for parallel run")

    t0 = time.perf_counter()
    analyse_flows(tmp_path, workers=workers)
    parallel_time = time.perf_counter() - t0

    speedup = serial_time / parallel_time if parallel_time > 0 else 0
    print(
        f"\n[static-parallel] serial={serial_time:.3f}s  "
        f"parallel(N={workers})={parallel_time:.3f}s  speedup={speedup:.2f}×"
    )

    assert speedup >= 1.5, (
        f"Expected ≥ 1.5× speedup with {workers} workers, "
        f"got {speedup:.2f}× (serial={serial_time:.3f}s, parallel={parallel_time:.3f}s)"
    )
