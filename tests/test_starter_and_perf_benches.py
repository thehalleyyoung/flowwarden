"""Tests for the m4 starter policy + bench-overhead + bench-attestation
CLI subcommands. These are the highest-leverage feature gap called out
in GROUNDING.md rows 13, 14, and 15.

End-to-end fixture-style: each test invokes the actual CLI subcommand
as a subprocess against a real artifact (the bundled starter policy or
a real synthetic agent run) and asserts numeric thresholds — not
vacuous existence checks.
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from flowwarden import (
    load_starter_policy,
    starter_policy_path,
    parse_policy,
    Policy,
)


REPO_ROOT = Path(__file__).resolve().parent.parent


# ---------------------------------------------------------------------------
# m4: 20-rule starter ruleset (GROUNDING.md row 15)
# ---------------------------------------------------------------------------


def test_starter_policy_file_ships_in_package():
    p = starter_policy_path()
    assert p.exists(), f"starter policy missing: {p}"
    assert p.suffix == ".fw"
    text = p.read_text(encoding="utf-8")
    assert len(text) > 200


def test_starter_policy_parses_to_at_least_20_rules():
    pol = load_starter_policy()
    assert isinstance(pol, Policy)
    assert len(pol.rules) >= 20, f"starter ships only {len(pol.rules)} rules"


def test_starter_policy_covers_required_categories():
    """Category coverage check: PII/PHI/secret/tenant/audit/llm-hygiene
    must each have at least one rule. The starter is meant to give
    *baseline* coverage out of the box."""
    pol = load_starter_policy()
    rule_text = "\n".join(str(r) for r in pol.rules).lower()
    for category in ("pii", "phi", "secret", "tenant", "audit", "llm_call"):
        assert category in rule_text, f"starter missing category: {category}"


def test_starter_policy_blocks_pii_to_send_email_e2e():
    """The starter, when installed, must actually block PII -> send_email."""
    from flowwarden import install, tool, Label, FlowViolation

    PII = Label("pii")

    @tool(returns=PII)
    def lookup_customer(_x: str) -> str:
        return "customer ssn=123-45-6789"

    @tool(accepts={"body": "external"})
    def send_email(body: str) -> None:
        return None

    pol = load_starter_policy()
    with install(pol) as run:
        rec = lookup_customer("c")
        rew = run.llm_call(f"Summary: {rec}")
        with pytest.raises(FlowViolation):
            send_email(body=rew)


def test_starter_policy_lints_via_cli():
    out = subprocess.run(
        [sys.executable, "-m", "flowwarden", "policy", "lint",
         str(starter_policy_path())],
        capture_output=True, text=True, cwd=REPO_ROOT,
    )
    assert out.returncode == 0, out.stderr
    assert "OK" in out.stdout or "rules" in out.stdout.lower() or out.stdout.strip()


# ---------------------------------------------------------------------------
# bench-overhead (GROUNDING.md row 14)
# ---------------------------------------------------------------------------


def test_bench_overhead_cli_reports_p99_within_budget():
    out = subprocess.run(
        [sys.executable, "-m", "flowwarden", "bench-overhead",
         "--iters", "300", "--budget-ms", "8.0"],
        capture_output=True, text=True, cwd=REPO_ROOT,
    )
    assert out.returncode == 0, out.stderr
    report = json.loads(out.stdout)
    for key in ("middleware_p50_ms", "middleware_p95_ms",
                "middleware_p99_ms", "middleware_max_ms",
                "baseline_p50_ms", "within_budget"):
        assert key in report
    # The README target is 8 ms p99; the implementation should be
    # *well* under that on any modern CPU. We assert a generous 8 ms
    # p99 (the target itself) and a tighter 5 ms p95 sanity bound.
    assert report["middleware_p99_ms"] < 8.0, report
    assert report["middleware_p95_ms"] < 5.0, report
    assert report["within_budget"] is True


def test_bench_overhead_writes_results_file(tmp_path):
    out_path = tmp_path / "overhead.json"
    out = subprocess.run(
        [sys.executable, "-m", "flowwarden", "bench-overhead",
         "--iters", "200",
         "--write-results", str(out_path)],
        capture_output=True, text=True, cwd=REPO_ROOT,
    )
    assert out.returncode == 0, out.stderr
    assert out_path.exists()
    data = json.loads(out_path.read_text())
    assert data["iters"] == 200


def test_bench_overhead_fail_over_budget_flag_returns_nonzero_when_blown():
    # A 0-ms budget is impossible to meet, exercising the fail path.
    out = subprocess.run(
        [sys.executable, "-m", "flowwarden", "bench-overhead",
         "--iters", "100", "--budget-ms", "0.0",
         "--fail-over-budget"],
        capture_output=True, text=True, cwd=REPO_ROOT,
    )
    assert out.returncode == 1, out.stdout + out.stderr
    assert "FAIL" in out.stderr


# ---------------------------------------------------------------------------
# bench-attestation (GROUNDING.md row 13)
# ---------------------------------------------------------------------------


def test_bench_attestation_large_response_under_4pct():
    out = subprocess.run(
        [sys.executable, "-m", "flowwarden", "bench-attestation",
         "--sizes", "65536,262144"],
        capture_output=True, text=True, cwd=REPO_ROOT,
    )
    assert out.returncode == 0, out.stderr
    report = json.loads(out.stdout)
    assert len(report["rows"]) == 2
    for row in report["rows"]:
        assert row["response_bytes"] >= 65536
        assert 0.0 < row["ratio"] < 0.04, row


def test_bench_attestation_small_response_blows_budget():
    """Demonstrates the per-attestation overhead floor: tiny responses
    DO NOT fit under 4%. Documenting this asymmetry is the point."""
    out = subprocess.run(
        [sys.executable, "-m", "flowwarden", "bench-attestation",
         "--sizes", "64"],
        capture_output=True, text=True, cwd=REPO_ROOT,
    )
    assert out.returncode == 0, out.stderr
    report = json.loads(out.stdout)
    assert report["all_within_4pct"] is False
    assert report["rows"][0]["ratio"] > 0.04


def test_bench_attestation_require_within_budget_flag_fails_on_small():
    out = subprocess.run(
        [sys.executable, "-m", "flowwarden", "bench-attestation",
         "--sizes", "32",
         "--require-within-budget"],
        capture_output=True, text=True, cwd=REPO_ROOT,
    )
    assert out.returncode == 1, out.stdout + out.stderr


def test_bench_attestation_writes_results(tmp_path):
    out_path = tmp_path / "att.json"
    out = subprocess.run(
        [sys.executable, "-m", "flowwarden", "bench-attestation",
         "--sizes", "8192",
         "--write-results", str(out_path)],
        capture_output=True, text=True, cwd=REPO_ROOT,
    )
    assert out.returncode == 0, out.stderr
    data = json.loads(out_path.read_text())
    assert data["sizes"] == [8192]
    assert len(data["rows"]) == 1
