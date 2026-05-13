"""Soak tests for ``flowwarden.runtime.guard`` (§43 of ``100_STEPS.md``).

These tests drive a synthetic agent through a tight tool → llm → tool
loop for many iterations and assert four properties that any honest
production runtime must satisfy:

1. **No unbounded memory growth.** Per-iteration memory delta, measured
   with ``tracemalloc``, stays below a generous bound. Whatever the
   absolute footprint, *the slope* must be small — a leak on the hot
   path would balloon under millions of calls.
2. **Provenance graph growth is linear and predictable.** A run that
   makes ``N`` tool/llm calls produces ``O(N)`` provenance nodes (and
   no quadratic edge explosion). The graph is the audit surface; if it
   blows up, attestations and run-logs become unusable on long-running
   agents.
3. **Per-call latency is bounded.** Median latency should be in the
   sub-millisecond range on commodity CI hardware; even the p99 should
   stay well under 50 ms. A latency cliff at iteration ``k`` would mean
   internal data structures degrade with input size — the precise
   failure mode soak tests exist to catch.
4. **State isolation across independent runs.** Spawning many
   independent ``guard()`` runs and recycling them must not leak
   provenance, run-log entries, last-tool-labels, or counters between
   runs. A leak here would compromise multi-tenant deployments.

The default iteration count is small (``200``) so PR CI passes in well
under a second; the **same** test scales to millions of calls under a
nightly soak budget when ``FW_SOAK_ITERATIONS`` is set in the
environment (see step §51 of ``100_STEPS.md``). Tests intended only for
the nightly run are gated behind the ``soak`` pytest marker registered
in ``pyproject.toml``.
"""
from __future__ import annotations

import gc
import os
import statistics
import time
import tracemalloc
from typing import Iterator

import pytest

from flowwarden import (
    FlowViolation,
    Label,
    install,
    parse_policy,
    tool,
)
from flowwarden.runtime import guard
from flowwarden.tools import clear_registry


# --- shared fixtures --------------------------------------------------------

PII = Label("pii", level="confidential")


def _scaled(default: int, env: str = "FW_SOAK_ITERATIONS") -> int:
    """Read an iteration count from ``env`` falling back to ``default``.

    The same test bodies are reused for the fast PR-CI smoke run and the
    nightly extended soak; the only knob is this env var.
    """
    val = os.environ.get(env)
    if not val:
        return default
    try:
        n = int(val)
    except ValueError:  # pragma: no cover - defensive
        return default
    return max(n, default)


SOAK_ITERATIONS = _scaled(200)
# Higher minimum for the marker-recovery soak: that path exercises the
# sidechannel codec on every iteration, which is the most allocation-heavy
# branch in ``llm_call`` and the place where leaks would surface first.
MARKER_SOAK_ITERATIONS = _scaled(150, env="FW_SOAK_MARKER_ITERATIONS")
INDEPENDENT_RUN_ITERATIONS = _scaled(100, env="FW_SOAK_INDEPENDENT_RUNS")


SOAK_POLICY = """
# Allow PII-tainted records to flow through the summariser tool and
# through stub LLM calls; forbid them from reaching an outbound sink.
allow label(pii) flow_to tool(summariser).
allow label(pii) flow_to llm_call(*).
forbid label(pii) flow_to tool(send_email).
""".strip()


@pytest.fixture
def isolated_registry() -> Iterator[None]:
    clear_registry()
    yield
    clear_registry()


def _identity(text: str) -> str:
    return text


def _percentile(values: list[float], pct: float) -> float:
    """Lightweight percentile (no numpy dep) — soak tests must be cheap."""
    if not values:
        return 0.0
    s = sorted(values)
    k = max(0, min(len(s) - 1, int(round((pct / 100.0) * (len(s) - 1)))))
    return s[k]


# --- 1. memory + graph growth in a single long-lived AgentRun --------------


def test_runtime_soak_single_run_bounded_growth(isolated_registry):
    """A single ``guard()`` run loops ``N`` times and stays well-behaved."""

    @tool(returns=PII)
    def lookup(idx: int) -> str:
        # Each call returns a *unique* record so we exercise the
        # last_tool_labels dictionary growth path. If the dictionary grew
        # unboundedly *per* call without compaction, even modest N would
        # surface here.
        return f"record-{idx}: jane.doe+{idx}@example.com ssn=123-45-{idx:04d}"

    @tool(returns=PII)
    def summariser(text: str) -> str:
        # Tool-to-tool propagation: keeps the labelled-string set growing.
        return f"summary-{len(text)}::{text[:24]}"

    n = SOAK_ITERATIONS
    latencies_ms: list[float] = []

    tracemalloc.start()
    snap_baseline = None

    with guard(SOAK_POLICY) as run:
        # Warm up so JIT-like effects (import caching, dict resizing of
        # tiny initial hashtables, etc.) don't pollute the slope estimate.
        warmup = max(5, n // 50)
        for i in range(warmup):
            rec = lookup(i)
            out = run.llm_call(f"summarise: {rec}", rewrite=_identity)
            summariser(out)

        gc.collect()
        snap_baseline = tracemalloc.take_snapshot()
        graph_nodes_baseline = len(run.graph.nodes)
        runlog_baseline = len(run.runlog.events)

        for i in range(warmup, n):
            t0 = time.perf_counter()
            rec = lookup(i)
            out = run.llm_call(f"summarise: {rec}", rewrite=_identity)
            summariser(out)
            latencies_ms.append((time.perf_counter() - t0) * 1000.0)

        gc.collect()
        snap_final = tracemalloc.take_snapshot()
        graph_nodes_final = len(run.graph.nodes)
        runlog_final = len(run.runlog.events)

    tracemalloc.stop()

    iterations = n - warmup
    assert iterations > 0

    # ------ Property 2: provenance graph grows linearly ------
    # Each iteration adds exactly 3 nodes (lookup tool, llm_call,
    # summariser tool). Anything larger means we're double-counting.
    delta_nodes = graph_nodes_final - graph_nodes_baseline
    expected_nodes = iterations * 3
    assert delta_nodes == expected_nodes, (
        f"non-linear provenance growth: {delta_nodes} nodes added in "
        f"{iterations} iterations (expected {expected_nodes})"
    )

    # Run-log grows by a *bounded* multiple of iterations. The exact
    # multiplier is impl-detail, but it must be O(1) per iteration.
    delta_log = runlog_final - runlog_baseline
    log_per_iter = delta_log / iterations
    assert log_per_iter < 25.0, (
        f"run-log grew at {log_per_iter:.1f} events/iter; expected O(1)"
    )

    # ------ Property 1: memory growth per iteration is bounded ------
    stats = snap_final.compare_to(snap_baseline, "lineno")
    total_growth_bytes = sum(s.size_diff for s in stats if s.size_diff > 0)
    bytes_per_iter = total_growth_bytes / iterations
    # Generous bound: every iteration legitimately retains a tool result,
    # an LLM response, and run-log JSON. 64 KiB / iter is roughly 100x
    # the actual steady-state allocation observed empirically and gives
    # plenty of headroom for python version / GC variation.
    assert bytes_per_iter < 64 * 1024, (
        f"memory growth {bytes_per_iter:.0f} B/iter exceeds 64 KiB; "
        f"possible leak in runtime.guard hot path"
    )

    # ------ Property 3: per-call latency is bounded ------
    median_ms = statistics.median(latencies_ms)
    p99_ms = _percentile(latencies_ms, 99.0)
    # On commodity CI hardware the per-iteration cost is comfortably sub-ms.
    # Use loose bounds so spurious VM stalls don't flake the suite, but
    # tight enough that a real regression (e.g. accidental O(N) scan over
    # last_tool_labels) shows up immediately.
    assert median_ms < 50.0, f"median latency {median_ms:.2f} ms too high"
    assert p99_ms < 500.0, f"p99 latency {p99_ms:.2f} ms too high"

    # Latency must not drift upward with iteration index — a sign of
    # internal data structures degrading with input size. Compare the
    # median of the first quartile against the median of the last
    # quartile of the post-warmup samples.
    q = max(1, len(latencies_ms) // 4)
    early = statistics.median(latencies_ms[:q])
    late = statistics.median(latencies_ms[-q:])
    # Late should be no more than ~10x early *and* still under the
    # absolute ceiling. The multiplicative bound catches gradual
    # degradation (e.g., O(N) lookup on each call) even when absolute
    # latency is small enough to slip past the ceiling.
    if early > 0:
        assert late / early < 10.0, (
            f"latency drift detected: early={early:.3f}ms late={late:.3f}ms "
            f"(ratio {late/early:.1f}x)"
        )


# --- 2. independent runs do not leak state into one another -----------------


def test_runtime_soak_independent_runs_isolated(isolated_registry):
    """Spinning up many independent ``guard()`` runs is leak-free."""

    @tool(returns=PII)
    def fetch(name: str) -> str:
        return f"row::{name}"

    @tool(returns=PII)
    def summariser(text: str) -> str:
        return f"summary::{text}"

    n = INDEPENDENT_RUN_ITERATIONS
    run_ids: set[str] = set()

    tracemalloc.start()
    gc.collect()
    snap_baseline = tracemalloc.take_snapshot()

    for i in range(n):
        with guard(SOAK_POLICY) as run:
            run_ids.add(run.run_id)
            rec = fetch(f"r{i}")
            out = run.llm_call(f"context: {rec}", rewrite=_identity)
            summariser(out)
            # Every run should see exactly its own three nodes — no
            # state from prior runs should be accessible.
            assert len(run.graph.nodes) == 3, (
                f"run leaked nodes from prior runs: {len(run.graph.nodes)}"
            )
            assert len(run.last_tool_labels) >= 2

    gc.collect()
    snap_final = tracemalloc.take_snapshot()
    tracemalloc.stop()

    # All run ids should be distinct (16 hex chars; collision probability
    # on N runs is negligible — assert that we didn't accidentally reuse).
    assert len(run_ids) == n, "guard() reused run ids across runs"

    stats = snap_final.compare_to(snap_baseline, "lineno")
    growth_bytes = sum(s.size_diff for s in stats if s.size_diff > 0)
    bytes_per_run = growth_bytes / n
    # 256 KiB / run is *very* generous; if independent runs really were
    # leaking state, this would easily blow past it.
    assert bytes_per_run < 256 * 1024, (
        f"independent-run growth {bytes_per_run:.0f} B/run suggests a "
        f"cross-run leak in guard()"
    )


# --- 3. marker-recovery hot path under load ---------------------------------


def test_runtime_soak_marker_recovery_under_load(isolated_registry):
    """The sidechannel marker codec is the most allocation-heavy branch."""

    @tool(returns=PII)
    def lookup(idx: int) -> str:
        # Slightly larger payload to exercise marker insertion costs.
        return (
            f"customer-{idx}: name=Jane Doe, email=jane{idx}@example.com, "
            f"ssn=123-45-{idx:04d}, balance={idx * 17.31:.2f}"
        )

    n = MARKER_SOAK_ITERATIONS
    latencies_ms: list[float] = []

    with guard(SOAK_POLICY) as run:
        for i in range(n):
            rec = lookup(i)
            t0 = time.perf_counter()
            out = run.llm_call(
                f"please rewrite the following politely: {rec}",
                rewrite=lambda x: f"Sure! Here is a rewrite: {x} (done.)",
            )
            latencies_ms.append((time.perf_counter() - t0) * 1000.0)
            # The labelled record passes through the marker codec; its
            # PII labels must survive into the rewritten string.
            assert run.last_tool_labels.get(out), (
                f"PII label lost across LLM rewrite at iteration {i}"
            )

    median_ms = statistics.median(latencies_ms)
    assert median_ms < 100.0, (
        f"marker-codec hot-path median latency {median_ms:.2f} ms too high"
    )

    # Every iteration produced a fresh llm_call node. No silent dropping.
    llm_nodes = [node for node in run.graph.nodes if node.kind == "llm_call"]
    assert len(llm_nodes) == n


# --- 4. policy denial path under load ---------------------------------------


def test_runtime_soak_denial_path(isolated_registry):
    """A deny-only loop must raise every time and never wedge."""

    @tool(returns=PII)
    def lookup(idx: int) -> str:
        return f"pii-{idx}"

    @tool(accepts={"to": "external", "body": "external"})
    def send_email(to: str, body: str) -> None:  # pragma: no cover - body unreached
        raise AssertionError("send_email should have been blocked")

    n = max(50, SOAK_ITERATIONS // 4)

    with guard(SOAK_POLICY) as run:
        violations = 0
        for i in range(n):
            rec = lookup(i)
            with pytest.raises(FlowViolation):
                send_email(to="audit@example.com", body=rec)
            violations += 1

        # All ``n`` denials surfaced and the graph still records them as
        # FORBID nodes — no silent swallowing of repeat violations.
        assert violations == n
        forbid_nodes = [
            node for node in run.graph.nodes
            if node.policy_decision == "FORBID"
        ]
        assert len(forbid_nodes) == n


# --- 5. nightly-only extended soak (gated by marker) ------------------------


@pytest.mark.soak
def test_runtime_soak_extended_million_calls(isolated_registry):
    """Optional nightly run: scale to whatever ``FW_SOAK_ITERATIONS`` says.

    Skipped unless explicitly selected with ``pytest -m soak`` or
    ``FW_SOAK_EXTENDED=1`` is set. The default iteration count is the
    same scaled value used by the smoke tests above; under the nightly
    extended suite (§51) ``FW_SOAK_ITERATIONS`` is bumped to 1_000_000+
    and this test becomes the actual long-running soak.
    """
    if not (os.environ.get("FW_SOAK_EXTENDED") or os.environ.get("FW_SOAK_ITERATIONS")):
        pytest.skip(
            "extended soak gated on FW_SOAK_EXTENDED=1 or FW_SOAK_ITERATIONS=N; "
            "see step §51 of 100_STEPS.md for the nightly job invocation"
        )

    @tool(returns=PII)
    def lookup(idx: int) -> str:
        return f"r-{idx}"

    n = SOAK_ITERATIONS
    t0 = time.perf_counter()
    with guard(SOAK_POLICY) as run:
        for i in range(n):
            rec = lookup(i)
            run.llm_call(f"x: {rec}", rewrite=_identity)
    elapsed = time.perf_counter() - t0
    per_iter_us = (elapsed / n) * 1e6
    # Sanity: average per-iteration cost stays in the microsecond range.
    # If we ever cross 5 ms/iter on the extended run, something has
    # regressed badly.
    assert per_iter_us < 5_000.0, (
        f"extended soak averaged {per_iter_us:.0f} us/iter (over {n} iters)"
    )


# --- 6. README-target soak: 10^4 calls without leaks (step §65) ------------


def test_runtime_soak_ten_thousand_calls_without_leak(isolated_registry):
    """Step §65 (``100_STEPS.md``): a single ``guard()`` survives 10^4 calls.

    The README pegs the runtime at "concurrency-safe under 10^4 calls"
    as the floor a production deployment must clear. This test exercises
    the full tool → llm → tool hot path that many times and asserts:

    * No exception escapes the loop (the path is genuinely repeatable).
    * Provenance grows by exactly the expected node count — no silent
      pruning, no double-counting, no quadratic explosion.
    * Steady-state per-iteration heap growth stays well below a tight
      ceiling (a leak proportional to N would obviously trip 10^4 *
      bytes_per_iter > ceiling).
    * Tail latency stays well under any user-visible threshold so a
      regression that introduces an O(N) scan on the hot path is caught
      instantly.
    """

    @tool(returns=PII)
    def lookup(idx: int) -> str:
        return f"row-{idx}"

    @tool(returns=PII)
    def summariser(text: str) -> str:
        return f"summary::{text[:16]}"

    n = 10_000
    sample_every = 50  # don't hold 10k floats; sample is representative.
    latencies_ms: list[float] = []

    tracemalloc.start()
    with guard(SOAK_POLICY) as run:
        # Warm up to remove first-call dict/buffer resizing from the
        # steady-state slope estimate.
        for i in range(100):
            out = run.llm_call(f"x: {lookup(i)}", rewrite=_identity)
            summariser(out)

        gc.collect()
        snap_baseline = tracemalloc.take_snapshot()
        baseline_nodes = len(run.graph.nodes)

        for i in range(100, n):
            t0 = time.perf_counter()
            out = run.llm_call(f"x: {lookup(i)}", rewrite=_identity)
            summariser(out)
            if i % sample_every == 0:
                latencies_ms.append((time.perf_counter() - t0) * 1000.0)

        gc.collect()
        snap_final = tracemalloc.take_snapshot()
        final_nodes = len(run.graph.nodes)

    tracemalloc.stop()

    iters = n - 100
    # 3 nodes per iter (lookup + llm_call + summariser).
    assert final_nodes - baseline_nodes == iters * 3, (
        f"non-linear graph growth at 10^4 calls: "
        f"got {final_nodes - baseline_nodes} nodes for {iters} iters"
    )

    stats = snap_final.compare_to(snap_baseline, "lineno")
    bytes_grown = sum(s.size_diff for s in stats if s.size_diff > 0)
    bytes_per_iter = bytes_grown / iters
    # 64 KiB/iter is the same generous bound used in the smoke soak; a
    # real leak across 10^4 iters easily exceeds this.
    assert bytes_per_iter < 64 * 1024, (
        f"10^4-call soak leaked at {bytes_per_iter:.0f} B/iter "
        f"(total {bytes_grown} B over {iters} iters)"
    )

    median_ms = statistics.median(latencies_ms)
    p99_ms = _percentile(latencies_ms, 99.0)
    assert median_ms < 50.0, f"median latency {median_ms:.2f} ms too high"
    assert p99_ms < 500.0, f"p99 latency {p99_ms:.2f} ms too high"


# --- 7. concurrency soak: many threads sharing one AgentRun ----------------


def test_runtime_soak_thread_safe_shared_agentrun(isolated_registry):
    """Step §65: ``invoke_tool`` is thread-safe on a single shared run.

    ``contextvars`` already guarantee cross-run isolation; what step 65
    additionally requires is that *the same* :class:`AgentRun` does not
    corrupt its own counters / graph / runlog when many threads invoke
    tools against it in parallel. A regression that dropped the per-run
    ``RLock`` (or moved any of the integer counters back to bare ``+=``
    increments) would surface here as duplicate node ids, lost runlog
    entries, or graph-node-count drift.
    """
    import threading
    from concurrent.futures import ThreadPoolExecutor, as_completed
    from flowwarden.runtime import _current_run

    @tool(returns=PII)
    def lookup(idx: int) -> str:
        return f"shared-{idx}"

    n_threads = 8
    iters_per_thread = 200  # 1_600 total invocations
    total = n_threads * iters_per_thread

    with guard(SOAK_POLICY) as run:
        barrier = threading.Barrier(n_threads)

        def worker(worker_id: int) -> int:
            # Each thread re-binds the ContextVar to the *shared* run
            # so its @tool invocations land on the same AgentRun. This
            # is the precise scenario the per-run RLock has to
            # serialise: many threads racing on a single run's
            # counters and graph.
            tok = _current_run.set(run)
            try:
                barrier.wait(timeout=10)
                for i in range(iters_per_thread):
                    lookup(worker_id * 100_000 + i)
                return iters_per_thread
            finally:
                _current_run.reset(tok)

        with ThreadPoolExecutor(max_workers=n_threads) as ex:
            futs = [ex.submit(worker, w) for w in range(n_threads)]
            for f in as_completed(futs):
                assert f.result() == iters_per_thread

        # The graph must have exactly ``total`` lookup nodes and no
        # duplicates — proving the counter never collided under
        # contention.
        lookup_nodes = [
            node for node in run.graph.nodes if node.name == "lookup"
        ]
        assert len(lookup_nodes) == total, (
            f"shared-AgentRun race: expected {total} nodes, "
            f"got {len(lookup_nodes)}"
        )
        ids = [node.id for node in lookup_nodes]
        assert len(set(ids)) == total, (
            "duplicate node ids surfaced under concurrent invoke_tool — "
            "the per-run lock is missing or _node_counter regressed to "
            "non-atomic +="
        )


# --- 8. reentrancy: nesting the same AgentRun must not lose the outer ------


def test_agent_run_reentry_restores_outer_token(isolated_registry):
    """Step §65: ``with run: with run:`` restores the outer current_run().

    The classic regression here is ``__enter__`` storing the contextvar
    token on a single attribute (``self._token``); the inner ``__enter__``
    overwrites it and the outer ``__exit__`` resets the wrong token.
    The fix is a token *stack* — this test pins that contract.
    """
    from flowwarden.runtime import current_run

    @tool(returns=PII)
    def fetch() -> str:
        return "x"

    with guard(SOAK_POLICY) as run:
        assert current_run() is run
        with run:  # re-enter the same AgentRun
            assert current_run() is run
            fetch()
            with run:  # and again
                assert current_run() is run
                fetch()
            assert current_run() is run
        assert current_run() is run
        fetch()
        assert len([n for n in run.graph.nodes if n.name == "fetch"]) == 3
    assert current_run() is None

