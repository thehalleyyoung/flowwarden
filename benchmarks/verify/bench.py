"""Benchmark ``flowwarden verify`` offline-path (Step 93 of 100_STEPS.md).

README target: ``flowwarden verify`` on a single attestation (no graph
fetch) must complete in **< 50 ms** (wall-clock).

This script measures the per-attestation cost of:

* HMAC-SHA256 verification (``verify_attestation``), and
* Ed25519 signature-chain verification (``verify_attestation_ed25519``)

across a corpus of 20 synthetic attestations (10 HMAC + 10 Ed25519
single-signer + optional multi-signer variants) that are representative
of what ``flowwarden attest`` produces.

Exit code 0 if **both** p99 values are within the 50 ms budget.
Exit code 1 if any p99 exceeds the budget.

Usage::

    python3 benchmarks/verify/bench.py

Optional arguments::

    python3 benchmarks/verify/bench.py --iters 500 --budget-ms 50.0 --csv benchmarks/verify/last.csv
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import secrets
import sys
import time
from pathlib import Path

# Make the benchmark runnable without installing the package.
_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from flowwarden.provenance.attestation import (  # noqa: E402
    ProvenanceAttestation,
    sign_attestation,
    verify_attestation,
    verify_attestation_ed25519,
)
from flowwarden.provenance.signing import SignerKey  # noqa: E402


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

CORPUS_SIZE = 20          # Number of attestations in the test corpus
N_WARMUP = 50             # Warm-up iterations (not timed)
N_ITERATIONS = 500        # Measured iterations per attestation
P99_BUDGET_MS = 50.0      # README target: < 50 ms p99


# ---------------------------------------------------------------------------
# Corpus builder
# ---------------------------------------------------------------------------

def _make_attestation(index: int) -> ProvenanceAttestation:
    """Return a synthetic ProvenanceAttestation with realistic-size fields."""
    # Vary label_inheritance and policy_decisions length to exercise the
    # canonical-JSON path under different payload sizes.
    n_labels = (index % 8) + 1
    return ProvenanceAttestation(
        run_id=f"run-{index:04d}-" + secrets.token_hex(8),
        response_hash="sha256:" + hashlib.sha256(f"response-{index}".encode()).hexdigest(),
        provenance_graph_hash="sha256:" + hashlib.sha256(f"graph-{index}".encode()).hexdigest(),
        label_inheritance=[
            {"node": f"n{j}", "label": f"pii[level=confidential,tenant=t{j}]"}
            for j in range(n_labels)
        ],
        policy_version=f"starter.fw@sha256:{'a' * 64}",
        policy_decisions=[
            {"rule": f"rule_{j}", "decision": "allow", "node": f"n{j}"}
            for j in range(n_labels)
        ],
        signer="did:key:flowwarden-test",
    )


def _build_hmac_corpus(n: int) -> list[tuple[ProvenanceAttestation, bytes]]:
    """Return (signed_att, secret) pairs for HMAC-path verification."""
    corpus = []
    for i in range(n):
        att = _make_attestation(i)
        secret = secrets.token_bytes(32)
        sign_attestation(att, secret)
        corpus.append((att, secret))
    return corpus


def _build_ed25519_corpus(n: int) -> list[ProvenanceAttestation]:
    """Return Ed25519-signed attestations (single signer each)."""
    key = SignerKey.generate(b"\x42" * 32)  # deterministic key for bench corpus
    corpus = []
    for i in range(n):
        att = _make_attestation(n + i)
        att.add_ed25519_signature(key)
        corpus.append(att)
    return corpus


# ---------------------------------------------------------------------------
# Timing helpers
# ---------------------------------------------------------------------------

def _percentile(sorted_ns: list[int], p: float) -> float:
    """Return the *p*-th percentile (0..1) of ``sorted_ns`` in milliseconds."""
    if not sorted_ns:
        return float("nan")
    idx = min(len(sorted_ns) - 1, int(len(sorted_ns) * p))
    return sorted_ns[idx] / 1_000_000


def _run_hmac(corpus: list[tuple[ProvenanceAttestation, bytes]], iters: int, warmup: int) -> list[int]:
    """Return per-call timing samples (ns) for HMAC verification."""
    n = len(corpus)
    # warmup
    for i in range(warmup):
        att, secret = corpus[i % n]
        verify_attestation(att, secret)
    samples: list[int] = []
    for i in range(iters):
        att, secret = corpus[i % n]
        t0 = time.perf_counter_ns()
        verify_attestation(att, secret)
        samples.append(time.perf_counter_ns() - t0)
    return samples


def _run_ed25519(corpus: list[ProvenanceAttestation], iters: int, warmup: int) -> list[int]:
    """Return per-call timing samples (ns) for Ed25519 chain verification."""
    n = len(corpus)
    for i in range(warmup):
        verify_attestation_ed25519(corpus[i % n])
    samples: list[int] = []
    for i in range(iters):
        att = corpus[i % n]
        t0 = time.perf_counter_ns()
        verify_attestation_ed25519(att)
        samples.append(time.perf_counter_ns() - t0)
    return samples


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def run(iters: int = N_ITERATIONS, warmup: int = N_WARMUP) -> dict:
    hmac_corpus = _build_hmac_corpus(CORPUS_SIZE)
    ed25519_corpus = _build_ed25519_corpus(CORPUS_SIZE)

    hmac_ns = sorted(_run_hmac(hmac_corpus, iters, warmup))
    ed25519_ns = sorted(_run_ed25519(ed25519_corpus, iters, warmup))

    return {
        "iters": iters,
        "corpus_size": CORPUS_SIZE,
        "hmac_p50_ms":     round(_percentile(hmac_ns, 0.50), 6),
        "hmac_p95_ms":     round(_percentile(hmac_ns, 0.95), 6),
        "hmac_p99_ms":     round(_percentile(hmac_ns, 0.99), 6),
        "hmac_max_ms":     round(hmac_ns[-1] / 1_000_000, 6),
        "ed25519_p50_ms":  round(_percentile(ed25519_ns, 0.50), 6),
        "ed25519_p95_ms":  round(_percentile(ed25519_ns, 0.95), 6),
        "ed25519_p99_ms":  round(_percentile(ed25519_ns, 0.99), 6),
        "ed25519_max_ms":  round(ed25519_ns[-1] / 1_000_000, 6),
    }


def _write_csv(path: Path, summary: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["metric", "value_ms"])
        for key in (
            "hmac_p50_ms", "hmac_p95_ms", "hmac_p99_ms", "hmac_max_ms",
            "ed25519_p50_ms", "ed25519_p95_ms", "ed25519_p99_ms", "ed25519_max_ms",
        ):
            w.writerow([key, summary[key]])
        w.writerow(["iters", summary["iters"]])
        w.writerow(["corpus_size", summary["corpus_size"]])


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--iters", type=int, default=N_ITERATIONS, help="sample count")
    p.add_argument("--warmup", type=int, default=N_WARMUP, help="warmup iterations")
    p.add_argument(
        "--budget-ms",
        type=float,
        default=P99_BUDGET_MS,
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
        help="optional path to write summary JSON",
    )
    args = p.parse_args(argv)

    summary = run(args.iters, args.warmup)
    summary["budget_ms"] = args.budget_ms

    hmac_pass = summary["hmac_p99_ms"] <= args.budget_ms
    ed25519_pass = summary["ed25519_p99_ms"] <= args.budget_ms
    summary["within_budget"] = hmac_pass and ed25519_pass

    print(json.dumps({k: v for k, v in summary.items()}, indent=2))
    _write_csv(args.csv, summary)
    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    failed = []
    if not hmac_pass:
        failed.append(
            f"HMAC p99 {summary['hmac_p99_ms']:.4f} ms > budget {args.budget_ms} ms"
        )
    if not ed25519_pass:
        failed.append(
            f"Ed25519 p99 {summary['ed25519_p99_ms']:.4f} ms > budget {args.budget_ms} ms"
        )
    if failed:
        for msg in failed:
            print(f"FAIL: {msg}", file=sys.stderr)
        return 1

    print(
        f"PASS: HMAC p99 {summary['hmac_p99_ms']:.4f} ms, "
        f"Ed25519 p99 {summary['ed25519_p99_ms']:.4f} ms "
        f"(budget {args.budget_ms} ms)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
