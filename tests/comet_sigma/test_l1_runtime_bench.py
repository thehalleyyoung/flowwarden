"""Tests for step #6 of COMET_SIGMA_1000.md.

Benchmark L1 emission latency for flowwarden/runtime/__init__.py runtime
middleware and add p50/p95/p99 to bench-results.

We don't assert tight wall-clock budgets here (CI noise) — instead we
cover:

* the bench script imports cleanly and exposes ``run`` / ``main`` /
  ``build_provenance_artifact``;
* a small ``run(...)`` invocation produces all required p50/p95/p99
  metrics for each phase and they are non-negative monotonic in
  percentile;
* ``--write-results`` writes a JSON file containing the percentile
  fields and a Comet-Σ ``provenance`` block carrying ``src_sha256``;
* the CSV emitted next to the script lists every headline metric.
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest


_BENCH = Path(__file__).resolve().parents[2] / "benchmarks" / "comet-sigma-l1-runtime" / "bench.py"


def test_bench_module_importable():
    spec = __import__("importlib").util.spec_from_file_location(
        "_l1_bench", _BENCH,
    )
    mod = __import__("importlib").util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert callable(mod.run)
    assert callable(mod.main)
    assert callable(mod.build_provenance_artifact)


def _load_bench_module():
    spec = __import__("importlib").util.spec_from_file_location(
        "_l1_bench", _BENCH,
    )
    mod = __import__("importlib").util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_run_emits_required_percentiles():
    mod = _load_bench_module()
    summary = mod.run(
        iters=200,
        warmup=20,
        projection_iters=20,
        artifact_iters=10,
    )
    for label in ("observe_event", "feature_vector", "to_auditable_artifact"):
        for pct in ("p50", "p95", "p99", "max"):
            key = f"{label}_{pct}_ms"
            assert key in summary, f"missing {key}"
            assert summary[key] >= 0.0, f"{key} must be non-negative"
        # Percentiles must be monotonic non-decreasing.
        assert summary[f"{label}_p50_ms"] <= summary[f"{label}_p95_ms"]
        assert summary[f"{label}_p95_ms"] <= summary[f"{label}_p99_ms"]
        assert summary[f"{label}_p99_ms"] <= summary[f"{label}_max_ms"] + 1e-9
        # Sample counts make sense.
        assert summary[f"{label}_n"] >= 1
    # Bench grids match the temporal_basis spec.
    assert summary["windows_seconds"] == [1.0, 10.0, 60.0, 600.0]
    # 11 base features × 4 windows × 7 aggregates = 308.
    assert summary["feature_vector_size"] == 308


def test_run_provenance_artifact_has_src_sha256():
    mod = _load_bench_module()
    summary = mod.run(
        iters=50, warmup=5, projection_iters=5, artifact_iters=5,
    )
    artifact = mod.build_provenance_artifact(summary)
    # Either the upstream AuditableArtifact or the local fallback —
    # both must expose src_sha256 + a provenance chain entry tagged L1.
    assert "src_sha256" in artifact and isinstance(artifact["src_sha256"], str)
    assert len(artifact["src_sha256"]) == 64
    assert "provenance" in artifact and artifact["provenance"]
    assert artifact["provenance"][0]["layer"] == "L1"
    assert "flowwarden.runtime.temporal_basis" in artifact["provenance"][0]["module"]


def test_cli_writes_results_json_and_csv(tmp_path):
    out = tmp_path / "bench-results" / "bench-comet-sigma-l1-runtime.json"
    csv_path = tmp_path / "summary.csv"
    proc = subprocess.run(
        [
            sys.executable, str(_BENCH),
            "--iters", "100",
            "--warmup", "10",
            "--projection-iters", "10",
            "--artifact-iters", "5",
            "--write-results", str(out),
            "--csv", str(csv_path),
        ],
        capture_output=True, text=True, timeout=60,
    )
    assert proc.returncode == 0, proc.stderr
    assert out.is_file(), proc.stdout
    payload = json.loads(out.read_text())
    for key in (
        "observe_event_p50_us",
        "observe_event_p95_us",
        "observe_event_p99_us",
        "feature_vector_p50_ms",
        "feature_vector_p95_ms",
        "feature_vector_p99_ms",
        "to_auditable_artifact_p50_ms",
        "to_auditable_artifact_p95_ms",
        "to_auditable_artifact_p99_ms",
    ):
        assert key in payload, key
    # Provenance is embedded inside the JSON report.
    assert "provenance" in payload
    prov = payload["provenance"]
    assert prov["src_sha256"] and len(prov["src_sha256"]) == 64
    # CSV exists and lists the headline metrics.
    assert csv_path.is_file()
    csv_text = csv_path.read_text()
    for needle in ("observe_event_p99_us", "feature_vector_p99_ms",
                   "to_auditable_artifact_p99_ms"):
        assert needle in csv_text


def test_cli_budget_failure_exits_nonzero(tmp_path):
    """A deliberately-impossible budget must fail the bench."""
    out = tmp_path / "bench.json"
    proc = subprocess.run(
        [
            sys.executable, str(_BENCH),
            "--iters", "50",
            "--warmup", "5",
            "--projection-iters", "5",
            "--artifact-iters", "5",
            "--observe-budget-us", "0.0",  # impossible
            "--write-results", str(out),
            "--csv", str(tmp_path / "x.csv"),
        ],
        capture_output=True, text=True, timeout=60,
    )
    assert proc.returncode == 1
    assert "FAIL" in proc.stderr
