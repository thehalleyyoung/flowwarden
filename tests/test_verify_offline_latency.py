"""CI gate for the ``flowwarden verify`` offline-path performance target.

Step 93 of 100_STEPS.md: ``flowwarden verify`` on a single attestation
(no graph fetch) must complete in **< 50 ms** p99.

This test:

1. Verifies the *live* code path (``verify_attestation`` and
   ``verify_attestation_ed25519``) meets the 50 ms budget by measuring a
   small corpus inline — no file I/O required.

2. Checks that ``benchmarks/verify/last.csv`` exists and that its
   recorded p99 values are both within the 50 ms budget, so a regression
   in the benchmark script itself breaks CI.

3. Verifies the benchmark script itself can be imported without error.

The test uses only stdlib + flowwarden (no network, no hypothesis, no
pytest-benchmark plugin).
"""

from __future__ import annotations

import csv
import hashlib
import secrets
import sys
import time
from pathlib import Path

import pytest

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------

REPO_ROOT = Path(__file__).resolve().parent.parent
BENCH_CSV = REPO_ROOT / "benchmarks" / "verify" / "last.csv"
BENCH_SCRIPT = REPO_ROOT / "benchmarks" / "verify" / "bench.py"

# README target
P99_BUDGET_MS = 50.0
# Inline sample count — enough for a stable estimate without slowing CI.
_N_INLINE = 100
_WARMUP = 10
_CORPUS = 5


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _percentile(sorted_ns: list[int], p: float) -> float:
    if not sorted_ns:
        return float("nan")
    idx = min(len(sorted_ns) - 1, int(len(sorted_ns) * p))
    return sorted_ns[idx] / 1_000_000  # ns → ms


# ---------------------------------------------------------------------------
# Imports from flowwarden
# ---------------------------------------------------------------------------

from flowwarden.provenance.attestation import (
    ProvenanceAttestation,
    sign_attestation,
    verify_attestation,
    verify_attestation_ed25519,
)
from flowwarden.provenance.signing import SignerKey


# ---------------------------------------------------------------------------
# Corpus factory
# ---------------------------------------------------------------------------

def _make_att(i: int) -> ProvenanceAttestation:
    return ProvenanceAttestation(
        run_id=f"run-ci-{i:03d}",
        response_hash="sha256:" + hashlib.sha256(f"r{i}".encode()).hexdigest(),
        provenance_graph_hash="sha256:" + hashlib.sha256(f"g{i}".encode()).hexdigest(),
        label_inheritance=[{"node": f"n{j}", "label": "pii"} for j in range(i % 4 + 1)],
        policy_version=f"starter@sha256:{'ab' * 32}",
        policy_decisions=[{"rule": "r0", "decision": "allow"}],
        signer="did:key:flowwarden-ci",
    )


# ---------------------------------------------------------------------------
# Live timing tests
# ---------------------------------------------------------------------------

class TestVerifyOfflineLatency:
    """Measure verify latency inline to catch regressions before they land."""

    def _hmac_corpus(self) -> list[tuple[ProvenanceAttestation, bytes]]:
        corpus = []
        for i in range(_CORPUS):
            att = _make_att(i)
            secret = secrets.token_bytes(32)
            sign_attestation(att, secret)
            corpus.append((att, secret))
        return corpus

    def _ed25519_corpus(self) -> list[ProvenanceAttestation]:
        key = SignerKey.generate(b"\x11" * 32)
        corpus = []
        for i in range(_CORPUS):
            att = _make_att(_CORPUS + i)
            att.add_ed25519_signature(key)
            corpus.append(att)
        return corpus

    def test_hmac_verify_p99_within_budget(self) -> None:
        corpus = self._hmac_corpus()
        n = len(corpus)
        for i in range(_WARMUP):
            att, secret = corpus[i % n]
            verify_attestation(att, secret)
        samples_ns: list[int] = []
        for i in range(_N_INLINE):
            att, secret = corpus[i % n]
            t0 = time.perf_counter_ns()
            result = verify_attestation(att, secret)
            samples_ns.append(time.perf_counter_ns() - t0)
            assert result, "HMAC verification must return True for correctly signed attestation"
        samples_ns.sort()
        p99_ms = _percentile(samples_ns, 0.99)
        assert p99_ms < P99_BUDGET_MS, (
            f"HMAC verify p99 {p99_ms:.3f} ms exceeds < {P99_BUDGET_MS} ms budget "
            f"(README offline-path target)"
        )

    def test_ed25519_verify_p99_within_budget(self) -> None:
        corpus = self._ed25519_corpus()
        n = len(corpus)
        for i in range(_WARMUP):
            verify_attestation_ed25519(corpus[i % n])
        samples_ns: list[int] = []
        for i in range(_N_INLINE):
            att = corpus[i % n]
            t0 = time.perf_counter_ns()
            result = verify_attestation_ed25519(att)
            samples_ns.append(time.perf_counter_ns() - t0)
            assert result, "Ed25519 verify must return True for correctly signed attestation"
        samples_ns.sort()
        p99_ms = _percentile(samples_ns, 0.99)
        assert p99_ms < P99_BUDGET_MS, (
            f"Ed25519 verify p99 {p99_ms:.3f} ms exceeds < {P99_BUDGET_MS} ms budget "
            f"(README offline-path target)"
        )

    def test_verify_returns_false_for_tampered_hmac(self) -> None:
        """Verify that a tampered sig fails verification (correctness gate)."""
        att = _make_att(99)
        secret = b"deadbeef" * 4
        sign_attestation(att, secret)
        att.response_hash = "sha256:" + "0" * 64  # tamper
        assert not verify_attestation(att, secret), (
            "verify_attestation must return False for tampered attestation"
        )

    def test_verify_returns_false_for_tampered_ed25519(self) -> None:
        """Verify that a tampered body fails Ed25519 chain verification."""
        key = SignerKey.generate(b"\x22" * 32)
        att = _make_att(98)
        att.add_ed25519_signature(key)
        att.policy_version = "tampered"  # tamper after signing
        assert not verify_attestation_ed25519(att), (
            "verify_attestation_ed25519 must return False for body tampered after signing"
        )


# ---------------------------------------------------------------------------
# Benchmark CSV gate
# ---------------------------------------------------------------------------

class TestVerifyBenchmarkCSV:
    """Assert that the stored benchmark results are within budget."""

    def test_bench_csv_exists(self) -> None:
        assert BENCH_CSV.exists(), (
            f"benchmarks/verify/last.csv not found at {BENCH_CSV}. "
            "Run: python3 benchmarks/verify/bench.py"
        )

    def test_bench_csv_hmac_p99_within_budget(self) -> None:
        assert BENCH_CSV.exists(), pytest.skip("last.csv not found; skipping CSV gate")
        rows = _read_csv(BENCH_CSV)
        hmac_p99 = rows.get("hmac_p99_ms")
        assert hmac_p99 is not None, "hmac_p99_ms row missing from benchmarks/verify/last.csv"
        assert float(hmac_p99) < P99_BUDGET_MS, (
            f"Recorded HMAC p99 {hmac_p99} ms exceeds budget {P99_BUDGET_MS} ms. "
            "Re-run: python3 benchmarks/verify/bench.py"
        )

    def test_bench_csv_ed25519_p99_within_budget(self) -> None:
        assert BENCH_CSV.exists(), pytest.skip("last.csv not found; skipping CSV gate")
        rows = _read_csv(BENCH_CSV)
        ed25519_p99 = rows.get("ed25519_p99_ms")
        assert ed25519_p99 is not None, (
            "ed25519_p99_ms row missing from benchmarks/verify/last.csv"
        )
        assert float(ed25519_p99) < P99_BUDGET_MS, (
            f"Recorded Ed25519 p99 {ed25519_p99} ms exceeds budget {P99_BUDGET_MS} ms. "
            "Re-run: python3 benchmarks/verify/bench.py"
        )


def _read_csv(path: Path) -> dict[str, str]:
    with path.open(newline="") as fh:
        reader = csv.DictReader(fh)
        return {row["metric"]: row["value_ms"] for row in reader}


# ---------------------------------------------------------------------------
# Benchmark script importability
# ---------------------------------------------------------------------------

def test_bench_script_importable() -> None:
    """The bench script must be importable (no syntax errors, no side effects)."""
    import importlib.util

    spec = importlib.util.spec_from_file_location("_verify_bench", BENCH_SCRIPT)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    # The script checks for __main__ before running main(); importing it
    # must not run the benchmark.
    assert spec.loader is not None
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    # Verify the public API the test above relies on is present.
    assert callable(getattr(mod, "run", None)), "bench.py must expose a run() function"
    assert callable(getattr(mod, "main", None)), "bench.py must expose a main() function"
