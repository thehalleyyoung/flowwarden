"""Wire the included sidechannel-overhead benchmark into the test
suite so the README "p99 < 8 ms" target (Step 65 of
``100_STEPS.md``) is regression-checked on every CI run.

The bench script lives at ``benchmarks/sidechannel-overhead/bench.py``
and is invoked directly (rather than imported) so the test exercises
the same code path a developer or CI runner would use.

The ``flowwarden bench-overhead`` CLI command is also exercised to
verify field-name parity with bench.py and that ``--fail-over-budget``
exits non-zero when the budget is blown.
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
BENCH = REPO_ROOT / "benchmarks" / "sidechannel-overhead" / "bench.py"


def _run_bench(tmp_path: Path, *, iters: int, budget_ms: float,
               extra: list[str] | None = None) -> tuple[int, dict, str]:
    json_out = tmp_path / "summary.json"
    csv_out = tmp_path / "last.csv"
    args = [
        sys.executable, str(BENCH),
        "--iters", str(iters),
        "--budget-ms", str(budget_ms),
        "--csv", str(csv_out),
        "--json-out", str(json_out),
    ]
    if extra:
        args.extend(extra)
    proc = subprocess.run(args, capture_output=True, text=True, cwd=REPO_ROOT)
    summary = json.loads(json_out.read_text()) if json_out.exists() else {}
    return proc.returncode, summary, proc.stderr


def _run_cli(tmp_path: Path, *, iters: int, budget_ms: float,
             extra: list[str] | None = None) -> tuple[int, dict, str]:
    """Run the ``flowwarden bench-overhead`` CLI command."""
    json_out = tmp_path / "cli-summary.json"
    csv_out = tmp_path / "cli-last.csv"
    args = [
        sys.executable, "-m", "flowwarden",
        "bench-overhead",
        "--iters", str(iters),
        "--budget-ms", str(budget_ms),
        "--write-results", str(json_out),
        "--csv", str(csv_out),
    ]
    if extra:
        args.extend(extra)
    proc = subprocess.run(args, capture_output=True, text=True, cwd=REPO_ROOT)
    summary = json.loads(json_out.read_text()) if json_out.exists() else {}
    return proc.returncode, summary, proc.stderr


def test_bench_script_exists_and_is_executable_module():
    assert BENCH.exists(), f"missing sidechannel bench: {BENCH}"
    assert BENCH.is_file()


def test_bench_reports_p99_within_8ms_budget(tmp_path):
    code, summary, stderr = _run_bench(tmp_path, iters=300, budget_ms=8.0)
    assert code == 0, stderr
    for key in ("p50_ms", "p95_ms", "p99_ms", "max_ms",
                "baseline_p50_ms", "within_budget", "iters"):
        assert key in summary, summary
    # README target.
    assert summary["p99_ms"] < 8.0, summary
    # Sanity: p95 should be well below the budget on any modern CPU.
    assert summary["p95_ms"] < 5.0, summary
    assert summary["within_budget"] is True


def test_bench_writes_csv_and_json(tmp_path):
    code, summary, stderr = _run_bench(tmp_path, iters=200, budget_ms=8.0)
    assert code == 0, stderr
    csv_path = tmp_path / "last.csv"
    assert csv_path.exists()
    body = csv_path.read_text()
    for metric in ("p50_ms", "p95_ms", "p99_ms", "max_ms", "iters"):
        assert metric in body, (metric, body)
    assert summary["iters"] == 200


def test_bench_fails_when_budget_blown(tmp_path):
    code, _summary, stderr = _run_bench(
        tmp_path, iters=80, budget_ms=0.0,
    )
    assert code == 1, stderr
    assert "FAIL" in stderr


# ---------------------------------------------------------------------------
# CLI parity tests (flowwarden bench-overhead)
# ---------------------------------------------------------------------------


def test_cli_bench_overhead_within_budget(tmp_path):
    """CLI ``bench-overhead`` should report p99 < 8 ms and write valid output."""
    code, summary, stderr = _run_cli(tmp_path, iters=200, budget_ms=8.0)
    assert code == 0, stderr
    # Field names must be consistent with bench.py.
    for key in ("p50_ms", "p95_ms", "p99_ms", "max_ms",
                "baseline_p50_ms", "within_budget", "iters"):
        assert key in summary, f"missing key {key!r} in CLI output: {summary}"
    assert summary["p99_ms"] < 8.0, summary
    assert summary["within_budget"] is True


def test_cli_bench_overhead_writes_csv(tmp_path):
    """CLI ``--csv`` flag writes canonical CSV compatible with last.csv format."""
    code, _summary, stderr = _run_cli(tmp_path, iters=150, budget_ms=8.0)
    assert code == 0, stderr
    csv_path = tmp_path / "cli-last.csv"
    assert csv_path.exists(), "CLI did not write CSV"
    body = csv_path.read_text()
    for metric in ("p50_ms", "p95_ms", "p99_ms", "max_ms", "iters"):
        assert metric in body, (metric, body)


def test_cli_bench_overhead_fail_over_budget(tmp_path):
    """CLI ``--fail-over-budget`` must exit 1 when p99 exceeds budget."""
    code, _summary, stderr = _run_cli(
        tmp_path, iters=80, budget_ms=0.0,
        extra=["--fail-over-budget"],
    )
    assert code == 1, "expected non-zero exit when budget blown"
    assert "FAIL" in stderr

