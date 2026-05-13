"""Comet-Σ L1 ``temporal_basis`` emission-latency microbenchmark.

Implements step #6 of ``COMET_SIGMA_1000.md``:

    Benchmark L1 emission latency for flowwarden/runtime/__init__.py
    runtime middleware and add p50/p95/p99 to bench-results.

The benchmark drives :class:`flowwarden.comet_sigma.l1_runtime.RuntimeTemporalBasisEmitter`
directly with a representative mix of ``RunLog`` event shapes (the same
shapes the runtime middleware feeds the emitter when
``COMET_SIGMA_L1_TEMPORAL`` is on) and measures three latencies in
nanosecond resolution:

* ``observe_event_*`` — hot-path per-event ingestion cost. This is the
  number that bounds runtime overhead introduced by L1 when the flag is
  enabled.
* ``feature_vector_*`` — full dense projection over the configured
  window grid (1s/10s/1m/10m × 7 aggregates × 11 base-features by
  default — 308 floats). Called at sample/checkpoint cadence, not per
  event, so it can be heavier.
* ``to_auditable_artifact_*`` — building the
  :class:`comet_sigma.audit.AuditableArtifact` (or local fallback)
  including the projection payload. This is the cost paid each time L1
  state is persisted into the audit pack (step #3 / #4 / #7).

We also build one final ``AuditableArtifact`` (with a real Comet-Σ
provenance chain when the upstream package is on ``sys.path``) covering
the bench config + summary statistics, so the bench is itself a signed,
auditable artifact and the JSON output ships its ``src_sha256``.

Run directly:

    python benchmarks/comet-sigma-l1-runtime/bench.py

with options:

    python benchmarks/comet-sigma-l1-runtime/bench.py \\
        --iters 20000 --observe-budget-us 5 \\
        --write-results bench-results/bench-comet-sigma-l1-runtime.json

Honors per-sublayer flags (the default ``COMET_SIGMA_L1_TEMPORAL=off``
is fine — the bench drives the emitter directly and does not require
any flag to be set).
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
import time
from pathlib import Path
from typing import Any, Callable

# Make the benchmark runnable as a script without installing the package.
_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from flowwarden.comet_sigma.l1_runtime import (  # noqa: E402
    BASE_FEATURE_NAMES,
    DEFAULT_WINDOWS_SECONDS,
    RuntimeTemporalBasisEmitter,
)


# ---------------------------------------------------------------------------
# Event mix — mirrors the events the runtime middleware emits.
# ---------------------------------------------------------------------------

# The runtime middleware feeds the emitter via observe_event(). The mix
# below keeps every base-feature path warm in roughly the proportions a
# realistic agent run produces (mostly tool/llm calls + decisions, with
# occasional violations / redactions).
_EVENT_MIX: tuple[dict[str, Any], ...] = (
    {"event": "tool_call", "tool": "search"},
    {"event": "llm_call", "model": "gpt-4o"},
    {"event": "decision", "decision": "ALLOW"},
    {"event": "tool_call", "tool": "fetch"},
    {"event": "decision", "decision": "REDACT"},
    {"event": "agent_event", "kind": "step"},
    {"event": "decision", "decision": "FORBID"},
    {"event": "redaction", "by": "policy"},
    {"event": "violation", "policy": "starter"},
    {"event": "decision", "decision": "REQUIRE_FAIL"},
)


def _percentile(sorted_ns: list[int], p: float) -> float:
    """Return the ``p``-th percentile (0..1) of ``sorted_ns`` in *ms*."""
    if not sorted_ns:
        return float("nan")
    idx = min(len(sorted_ns) - 1, int(len(sorted_ns) * p))
    return sorted_ns[idx] / 1e6


def _percentile_us(sorted_ns: list[int], p: float) -> float:
    """Return the ``p``-th percentile (0..1) of ``sorted_ns`` in *µs*."""
    if not sorted_ns:
        return float("nan")
    idx = min(len(sorted_ns) - 1, int(len(sorted_ns) * p))
    return sorted_ns[idx] / 1e3


def _summarize(label: str, samples_ns: list[int]) -> dict[str, float]:
    """Return p50/p95/p99/max in both ms and µs for ``samples_ns``."""
    samples_ns.sort()
    return {
        f"{label}_p50_ms": round(_percentile(samples_ns, 0.50), 9),
        f"{label}_p95_ms": round(_percentile(samples_ns, 0.95), 9),
        f"{label}_p99_ms": round(_percentile(samples_ns, 0.99), 9),
        f"{label}_max_ms": round(samples_ns[-1] / 1e6, 9),
        f"{label}_p50_us": round(_percentile_us(samples_ns, 0.50), 6),
        f"{label}_p95_us": round(_percentile_us(samples_ns, 0.95), 6),
        f"{label}_p99_us": round(_percentile_us(samples_ns, 0.99), 6),
        f"{label}_max_us": round(samples_ns[-1] / 1e3, 6),
        f"{label}_n": len(samples_ns),
    }


def _measure(fn: Callable[[], Any], iters: int) -> list[int]:
    """Run ``fn`` ``iters`` times and return per-iteration durations (ns)."""
    out: list[int] = []
    pcn = time.perf_counter_ns
    for _ in range(iters):
        t0 = pcn()
        fn()
        out.append(pcn() - t0)
    return out


# ---------------------------------------------------------------------------
# Core bench
# ---------------------------------------------------------------------------

def run(
    *,
    iters: int,
    warmup: int = 200,
    projection_iters: int = 200,
    artifact_iters: int = 100,
    windows_seconds: tuple[float, ...] = DEFAULT_WINDOWS_SECONDS,
    base_feature_names: tuple[str, ...] = BASE_FEATURE_NAMES,
) -> dict[str, Any]:
    """Drive the L1 emitter end-to-end and return a bench-results dict.

    The emitter is fed ``iters`` events of ``observe_event``, then the
    projection cost is sampled ``projection_iters`` times, then the
    AuditableArtifact emission cost is sampled ``artifact_iters`` times.
    Each phase is independently sampled so the JSON report can attribute
    cost to the right part of the L1 surface.
    """
    emitter = RuntimeTemporalBasisEmitter(
        windows_seconds=windows_seconds,
        base_feature_names=base_feature_names,
    )

    mix = _EVENT_MIX
    n = len(mix)

    # Warm-up — JIT caches, dict resizing, deque allocation.
    for i in range(warmup):
        emitter.observe_event(mix[i % n])

    # Phase 1 — observe_event hot-path. Re-create emitter so the warm-up
    # samples don't dominate the deque tails.
    hot = RuntimeTemporalBasisEmitter(
        windows_seconds=windows_seconds,
        base_feature_names=base_feature_names,
    )
    for i in range(warmup):
        hot.observe_event(mix[i % n])

    observe_ns: list[int] = []
    pcn = time.perf_counter_ns
    for i in range(iters):
        ev = mix[i % n]
        t0 = pcn()
        hot.observe_event(ev)
        observe_ns.append(pcn() - t0)

    # Phase 2 — projection cost (after the deque is hot).
    projection_ns = _measure(lambda: hot.feature_vector(), projection_iters)

    # Phase 3 — AuditableArtifact emission cost.
    artifact_ns = _measure(
        lambda: hot.to_auditable_artifact(run_id="bench"),
        artifact_iters,
    )

    summary: dict[str, Any] = {
        "iters": iters,
        "warmup": warmup,
        "projection_iters": projection_iters,
        "artifact_iters": artifact_iters,
        "windows_seconds": list(windows_seconds),
        "n_base_features": len(base_feature_names),
        "feature_vector_size": len(hot.feature_vector()),
        "events_observed": int(hot._events_observed),
    }
    summary.update(_summarize("observe_event", list(observe_ns)))
    summary.update(_summarize("feature_vector", list(projection_ns)))
    summary.update(_summarize("to_auditable_artifact", list(artifact_ns)))
    return summary


# ---------------------------------------------------------------------------
# Output writers
# ---------------------------------------------------------------------------

_CSV_METRICS = (
    "observe_event_p50_us",
    "observe_event_p95_us",
    "observe_event_p99_us",
    "observe_event_max_us",
    "feature_vector_p50_ms",
    "feature_vector_p95_ms",
    "feature_vector_p99_ms",
    "feature_vector_max_ms",
    "to_auditable_artifact_p50_ms",
    "to_auditable_artifact_p95_ms",
    "to_auditable_artifact_p99_ms",
    "to_auditable_artifact_max_ms",
)


def _write_csv(path: Path, summary: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["metric", "value"])
        for key in _CSV_METRICS:
            w.writerow([key, summary[key]])
        w.writerow(["iters", summary["iters"]])
        w.writerow(["feature_vector_size", summary["feature_vector_size"]])


# ---------------------------------------------------------------------------
# Provenance — wrap the bench config + summary in an AuditableArtifact.
# ---------------------------------------------------------------------------

def build_provenance_artifact(summary: dict[str, Any]) -> dict[str, Any]:
    """Return a serialized AuditableArtifact dict for the bench result.

    Uses :func:`comet_sigma.audit.new_artifact` when the upstream
    package is importable, otherwise falls back to a local dict shaped
    like :meth:`AuditableArtifact.to_dict`. The resulting dict is
    embedded in the bench JSON output under ``provenance``.
    """
    src = (
        "# benchmarks/comet-sigma-l1-runtime/bench.py — Comet-Σ L1\n"
        "# temporal_basis emission-latency bench.\n"
        f"WINDOWS_SECONDS = {tuple(summary['windows_seconds'])!r}\n"
        f"N_BASE_FEATURES = {summary['n_base_features']}\n"
        f"FEATURE_VECTOR_SIZE = {summary['feature_vector_size']}\n"
        f"ITERS = {summary['iters']}\n"
    )
    payload = {
        "bench": "comet_sigma.l1_runtime.emission_latency",
        "summary": {k: v for k, v in summary.items()},
    }
    name = "flowwarden_comet_sigma_l1_runtime_bench"
    doc = (
        "Comet-Σ L1 temporal_basis emission-latency benchmark for "
        "flowwarden runtime middleware (step #6 of "
        "COMET_SIGMA_1000.md). Reports observe_event / "
        "feature_vector / to_auditable_artifact p50/p95/p99 latency."
    )
    receipt_schema = {
        "id": "flowwarden_comet_sigma_l1_runtime_bench_v1",
        "fields": {
            "observe_event_p99_us": "float",
            "feature_vector_p99_ms": "float",
            "to_auditable_artifact_p99_ms": "float",
        },
    }
    try:
        from flowwarden.comet_sigma import ensure_comet_sigma
        ensure_comet_sigma()
        from comet_sigma import audit  # type: ignore

        artifact = audit.new_artifact(
            kind="bench",
            name=name,
            src=src,
            doc=doc,
            receipt_schema=receipt_schema,
            layer="L1",
            module="flowwarden.runtime.temporal_basis.bench",
            payload=payload,
            note=f"iters={summary['iters']}",
        )
        if hasattr(artifact, "to_dict"):
            return artifact.to_dict()
        return {"name": name, "src": src, "payload": payload}
    except Exception:
        import hashlib

        src_sha = hashlib.sha256(src.encode("utf-8")).hexdigest()
        return {
            "kind": "bench",
            "name": name,
            "src": src,
            "src_sha256": src_sha,
            "doc": doc,
            "receipt_schema": receipt_schema,
            "payload": payload,
            "layer": "L1",
            "module": "flowwarden.runtime.temporal_basis.bench",
            "provenance": [{
                "layer": "L1",
                "module": "flowwarden.runtime.temporal_basis.bench",
                "src_sha256": src_sha,
            }],
        }


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--iters", type=int, default=10000,
                   help="observe_event sample count")
    p.add_argument("--warmup", type=int, default=200,
                   help="warmup observe_event calls (not measured)")
    p.add_argument("--projection-iters", type=int, default=200,
                   help="feature_vector() sample count")
    p.add_argument("--artifact-iters", type=int, default=100,
                   help="to_auditable_artifact() sample count")
    p.add_argument(
        "--observe-budget-us",
        type=float,
        default=None,
        help="if set, exit 1 when observe_event_p99_us > budget",
    )
    p.add_argument(
        "--projection-budget-ms",
        type=float,
        default=None,
        help="if set, exit 1 when feature_vector_p99_ms > budget",
    )
    p.add_argument("--write-results", default=None,
                   help="JSON output path (e.g. bench-results/...)")
    p.add_argument("--csv", default=None,
                   help="CSV summary path (defaults to ./last.csv next to bench)")
    args = p.parse_args(argv)

    summary = run(
        iters=args.iters,
        warmup=args.warmup,
        projection_iters=args.projection_iters,
        artifact_iters=args.artifact_iters,
    )
    provenance = build_provenance_artifact(summary)
    summary["provenance"] = provenance
    summary["budgets"] = {
        "observe_budget_us": args.observe_budget_us,
        "projection_budget_ms": args.projection_budget_ms,
    }
    summary["within_budget"] = (
        (args.observe_budget_us is None
         or summary["observe_event_p99_us"] <= args.observe_budget_us)
        and (args.projection_budget_ms is None
             or summary["feature_vector_p99_ms"] <= args.projection_budget_ms)
    )

    text = json.dumps(summary, indent=2, sort_keys=True)
    print(text)

    if args.write_results:
        out = Path(args.write_results)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, encoding="utf-8")

    csv_path = Path(args.csv) if args.csv else Path(__file__).with_name("last.csv")
    _write_csv(csv_path, summary)

    if not summary["within_budget"]:
        print(
            "FAIL: L1 emission latency exceeded budget — "
            f"observe_p99_us={summary['observe_event_p99_us']} "
            f"feature_vector_p99_ms={summary['feature_vector_p99_ms']}",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
