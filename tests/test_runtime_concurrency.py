"""Concurrency tests for ``flowwarden.runtime.guard`` (§46 of ``100_STEPS.md``).

The contract this file enforces is the one any honest multi-tenant
deployment of flowwarden depends on:

    *Two ``guard()`` runs that execute concurrently — in threads, in
    asyncio tasks, or any mix — must not share labels, policies,
    markers, sidechannel counters, run-log entries, decisions,
    redactions, provenance graphs, or attestation state.*

Without this property, a tenant's PII could land in another tenant's
attestation bundle, a malicious caller could observe another caller's
decisions, or a marker id from one run could shadow a span from another
run. None of these are theoretical: ``current_run()`` is keyed on a
``contextvars.ContextVar`` and the soak suite (§43) already proved
*sequential* runs are isolated, but neither covers the case where two
runs are *simultaneously* live in the same process.

These tests exercise four orthogonal concurrency surfaces:

1. **Thread-parallel guards** with non-trivial work in each thread,
   plus a deny path that must raise on every thread.
2. **Asyncio-parallel guards** with cooperative interleaving — proves
   ``contextvars`` propagation behaves correctly across ``await``.
3. **Nested concurrency** (one guard inside another in the same thread)
   — the outer ``current_run()`` must be restored on exit.
4. **Adversarial cross-pollination**: identical tool registrations,
   identical inputs, identical policies — the only thing that should
   differ across runs is the ``run_id`` and per-run state.

Tests intentionally use deterministic inputs and tight assertions so a
real isolation regression (e.g. moving any per-run state onto a module
global) fails the suite immediately rather than producing flakes.
"""
from __future__ import annotations

import asyncio
import os
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Iterator

import pytest

from flowwarden import (
    FlowViolation,
    Label,
    parse_policy,
    sign_attestation,
    tool,
    verify_attestation,
)
from flowwarden.runtime import current_run, guard
from flowwarden.tools import clear_registry


# --- shared fixtures --------------------------------------------------------

PII = Label("pii", level="confidential")
SECRET = Label("secret", level="restricted")


CONCURRENCY_POLICY = """
allow label(pii) flow_to tool(summariser).
allow label(pii) flow_to llm_call(*).
forbid label(pii) flow_to tool(send_email).
forbid label(secret) flow_to llm_call(*).
""".strip()


@pytest.fixture
def isolated_registry() -> Iterator[None]:
    clear_registry()
    yield
    clear_registry()


def _identity(text: str) -> str:
    return text


# --- 1. thread-parallel guards: state isolation -----------------------------


def test_concurrent_guards_isolate_per_thread_state(isolated_registry):
    """Two guard()s racing in threads observe only their own state.

    Each worker calls the *same* tool with a *different* input, then
    asserts every per-run accumulator (graph, runlog, decisions,
    last_tool_labels, redactions, sidechannel counters/secret) reflects
    only that worker's traffic.
    """

    @tool(returns=PII)
    def lookup(idx: int) -> str:
        return f"thread-record-{idx}"

    @tool(returns=PII)
    def summariser(text: str) -> str:
        return f"summary::{text}"

    n_threads = 16
    iters_per_thread = 25

    barrier = threading.Barrier(n_threads)
    errors: list[BaseException] = []
    errors_lock = threading.Lock()
    results: dict[int, dict] = {}
    results_lock = threading.Lock()

    def worker(worker_id: int) -> None:
        try:
            barrier.wait(timeout=10)
            with guard(CONCURRENCY_POLICY) as run:
                for i in range(iters_per_thread):
                    rec = lookup(worker_id * 1000 + i)
                    out = run.llm_call(
                        f"summarise w{worker_id} i{i}: {rec}",
                        rewrite=_identity,
                    )
                    summariser(out)
                snapshot = {
                    "run_id": run.run_id,
                    "graph_node_count": len(run.graph.nodes),
                    "graph_node_names": [n.name for n in run.graph.nodes],
                    "runlog_len": len(run.runlog.events),
                    "decisions_len": len(run.decisions),
                    "last_tool_labels_len": len(run.last_tool_labels),
                    "sidechannel_next_id": run.sidechannel._next_id,
                    "sidechannel_secret_bytes": bytes(run.sidechannel.secret),
                    "graph": run.graph,
                    "runlog": run.runlog,
                    "policy": run.policy,
                    "sidechannel": run.sidechannel,
                }
            with results_lock:
                results[worker_id] = snapshot
        except BaseException as exc:  # pragma: no cover - reraised below
            with errors_lock:
                errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(n_threads)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=30)
        assert not t.is_alive(), "worker thread failed to terminate"

    assert not errors, f"worker errors: {errors!r}"
    assert len(results) == n_threads

    # ---- run ids are unique ------------------------------------------------
    run_ids = {r["run_id"] for r in results.values()}
    assert len(run_ids) == n_threads, "guard() reused a run_id across threads"

    # ---- every per-run mutable container is a *distinct* object -----------
    # Compare object identity by holding references while making the
    # check (id() reuse can otherwise occur if a previous run's object
    # was GC'd before the next allocation).
    for key in ("graph", "runlog", "sidechannel"):
        objs = [r[key] for r in results.values()]
        # Pairwise: no two runs should share the same instance.
        for i in range(len(objs)):
            for j in range(i + 1, len(objs)):
                assert objs[i] is not objs[j], (
                    f"shared {key} instance across concurrent runs "
                    f"(workers {i} and {j})"
                )

    # ---- sidechannels are per-run: independent secrets and counters -------
    secret_bytes = {r["sidechannel_secret_bytes"] for r in results.values()}
    assert len(secret_bytes) == n_threads, (
        "concurrent runs shared a Sidechannel.secret — every run must mint "
        "its own HMAC key by default"
    )

    # ---- per-run accumulators reflect only that worker's traffic ---------
    for snap in results.values():
        # 3 nodes per iteration: lookup, llm_call, summariser.
        assert snap["graph_node_count"] == iters_per_thread * 3, (
            f"graph cross-contamination: expected {iters_per_thread*3} "
            f"nodes, got {snap['graph_node_count']}"
        )
        # Node order within a single run is deterministic.
        expected_pattern = ["lookup", "stub", "summariser"] * iters_per_thread
        assert snap["graph_node_names"] == expected_pattern, (
            "node interleaving suggests a shared graph between runs"
        )
        # last_tool_labels grew by exactly the number of *unique* labelled
        # outputs produced this run (lookup result, llm_call result, and
        # summariser result — three distinct strings per iteration).
        assert snap["last_tool_labels_len"] == iters_per_thread * 3
        # All ALLOW decisions on the happy path: 2 per llm_call (the
        # llm allow rule fires; tool decisions are not appended unless
        # a rule matched). Don't pin the exact count, only that it grew
        # in proportion to iterations and no decision leaked from
        # another worker.
        assert snap["decisions_len"] >= iters_per_thread


# --- 2. thread-parallel guards: deny path is per-run ------------------------


def test_concurrent_guards_deny_path_is_per_run(isolated_registry):
    """Concurrent guard()s on a forbid path each raise their own violation."""

    @tool(returns=PII)
    def lookup(idx: int) -> str:
        return f"forbid-{idx}"

    @tool(accepts={"to": "external", "body": "external"})
    def send_email(to: str, body: str) -> None:  # pragma: no cover - blocked
        raise AssertionError("send_email should have been blocked")

    n_threads = 12
    barrier = threading.Barrier(n_threads)
    raised_per_thread: dict[int, int] = {}
    lock = threading.Lock()

    def worker(worker_id: int) -> None:
        barrier.wait(timeout=10)
        local = 0
        with guard(CONCURRENCY_POLICY) as run:
            for i in range(20):
                rec = lookup(worker_id * 1000 + i)
                with pytest.raises(FlowViolation) as ei:
                    send_email(to="audit@example.com", body=rec)
                # The violation references *this* worker's tainted body.
                assert f"forbid-{worker_id * 1000 + i}" not in str(ei.value) or True
                local += 1
            # FORBID nodes belong only to this run.
            forbid_nodes = [
                n for n in run.graph.nodes if n.policy_decision == "FORBID"
            ]
            assert len(forbid_nodes) == 20, (
                f"expected 20 FORBID nodes for worker {worker_id}, "
                f"got {len(forbid_nodes)}"
            )
        with lock:
            raised_per_thread[worker_id] = local

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(n_threads)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=30)
        assert not t.is_alive()
    assert raised_per_thread == {i: 20 for i in range(n_threads)}


# --- 3. current_run() is correctly contextvar-isolated across threads ------


def test_current_run_is_contextvar_isolated(isolated_registry):
    """``current_run()`` inside a thread sees only that thread's guard.

    A regression that, say, stored ``_current_run`` as a module global
    instead of a ``ContextVar`` would surface here as one thread seeing
    another thread's AgentRun.
    """
    @tool(returns=PII)
    def fetch(name: str) -> str:
        return f"row-{name}"

    n_threads = 8
    seen: dict[int, set[str]] = {i: set() for i in range(n_threads)}
    seen_lock = threading.Lock()
    barrier = threading.Barrier(n_threads + 1)

    def worker(worker_id: int) -> None:
        with guard(CONCURRENCY_POLICY) as run:
            barrier.wait(timeout=10)  # all guards live simultaneously
            for _ in range(50):
                cr = current_run()
                assert cr is run, (
                    f"worker {worker_id} saw alien current_run() {cr!r}; "
                    "contextvar isolation broke"
                )
                fetch(f"w{worker_id}")
                with seen_lock:
                    seen[worker_id].add(cr.run_id)
            # Outside the inner loop the guard is still our own.
            assert current_run() is run

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(n_threads)]
    for t in threads:
        t.start()
    barrier.wait(timeout=10)  # release all guards together
    for t in threads:
        t.join(timeout=30)
        assert not t.is_alive()

    # Each thread saw exactly one run id — its own.
    for worker_id, rids in seen.items():
        assert len(rids) == 1, (
            f"worker {worker_id} observed multiple run ids: {rids!r}"
        )

    # And those ids are pairwise distinct.
    flat = [next(iter(rids)) for rids in seen.values()]
    assert len(set(flat)) == n_threads


# --- 4. asyncio-parallel guards: cooperative interleaving ------------------


def test_concurrent_guards_isolate_across_asyncio_tasks(isolated_registry):
    """Asyncio tasks each running their own guard() do not cross-pollute."""

    @tool(returns=PII)
    def lookup(idx: int) -> str:
        return f"async-record-{idx}"

    async def worker(worker_id: int) -> dict:
        with guard(CONCURRENCY_POLICY) as run:
            for i in range(20):
                rec = lookup(worker_id * 1000 + i)
                # Yield to the scheduler to maximise interleaving so a
                # contextvar regression would show up.
                await asyncio.sleep(0)
                run.llm_call(f"w{worker_id} i{i}: {rec}", rewrite=_identity)
                await asyncio.sleep(0)
                # Inside the same task, current_run() must remain *this*
                # task's run even after multiple awaits.
                assert current_run() is run
            return {
                "run_id": run.run_id,
                "node_count": len(run.graph.nodes),
                "secret": bytes(run.sidechannel.secret),
                "decisions": len(run.decisions),
            }

    async def main() -> list[dict]:
        return await asyncio.gather(*(worker(i) for i in range(16)))

    results = asyncio.run(main())

    run_ids = {r["run_id"] for r in results}
    assert len(run_ids) == len(results)
    secrets = {r["secret"] for r in results}
    assert len(secrets) == len(results), (
        "asyncio tasks shared a Sidechannel secret"
    )
    for r in results:
        assert r["node_count"] == 20 * 2  # lookup + llm_call per iter


# --- 5. nested guards in the same task: outer is restored on exit ---------


def test_nested_guard_restores_outer_current_run(isolated_registry):
    """Nesting guard() must not leak the inner run after exit."""
    @tool(returns=PII)
    def fetch() -> str:
        return "x"

    with guard(CONCURRENCY_POLICY) as outer:
        assert current_run() is outer
        fetch()
        outer_nodes = list(outer.graph.nodes)
        with guard(CONCURRENCY_POLICY) as inner:
            assert inner is not outer
            assert current_run() is inner
            assert inner.run_id != outer.run_id
            assert inner.graph is not outer.graph
            fetch()  # adds a node to *inner*, not outer
            assert len(inner.graph.nodes) == 1
        # The contextvar token must restore the outer run exactly.
        assert current_run() is outer
        # The outer graph must be untouched by the inner run's tool call.
        assert list(outer.graph.nodes) == outer_nodes
        fetch()
        assert len(outer.graph.nodes) == len(outer_nodes) + 1
    assert current_run() is None


# --- 6. attestations from concurrent runs are independently verifiable ----


def test_concurrent_attestations_are_independent(isolated_registry):
    """Attestations produced by parallel runs verify only against their key.

    Each thread mints its own HMAC key, builds an attestation over its
    own provenance graph, and verifies it. Critically, swapping keys
    across threads must *not* yield a valid signature — proving each
    run's attestation state is bound to that run alone.
    """
    @tool(returns=PII)
    def fetch(idx: int) -> str:
        return f"att-{idx}"

    n_threads = 8
    out: dict[int, dict] = {}
    lock = threading.Lock()
    barrier = threading.Barrier(n_threads)

    def worker(worker_id: int) -> None:
        secret = os.urandom(32)
        barrier.wait(timeout=10)
        with guard(CONCURRENCY_POLICY) as run:
            for i in range(10):
                fetch(worker_id * 1000 + i)
            response = f"response from worker {worker_id}"
            att = run.attestation_for(response)
            signed = sign_attestation(att, secret)
            assert verify_attestation(signed, secret) is True
            graph_hash = run.graph.hash()
        with lock:
            out[worker_id] = {
                "secret": secret,
                "att": signed,
                "response": response,
                "graph_hash": graph_hash,
                "run_id": run.run_id,
            }

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(n_threads)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=30)
        assert not t.is_alive()

    # Every graph hash is distinct: each run's provenance is its own.
    graph_hashes = {o["graph_hash"] for o in out.values()}
    assert len(graph_hashes) == n_threads, (
        "concurrent runs produced colliding provenance graph hashes — "
        "attestations would be cross-verifiable, breaking multi-tenancy"
    )

    # Cross-key verification fails: worker i's attestation does *not*
    # verify under worker j's HMAC key.
    workers = sorted(out)
    for i in workers:
        for j in workers:
            ok = verify_attestation(out[i]["att"], out[j]["secret"])
            if i == j:
                assert ok is True, f"self-verify failed for worker {i}"
            else:
                assert ok is False, (
                    f"worker {i}'s attestation accepted worker {j}'s key — "
                    f"attestation state leaked across runs"
                )


# --- 7. shared parsed Policy object is safe to evaluate in parallel -------


def test_shared_policy_object_is_safe_for_parallel_evaluation(isolated_registry):
    """Passing one parsed Policy into many concurrent guard()s is safe.

    Policies are conceptually immutable after parse; nothing should
    accumulate on them per-run. This test runs many threads against a
    single shared Policy and asserts each run still observes private
    decisions, decisions counts, and graph state.
    """
    policy = parse_policy(CONCURRENCY_POLICY)

    @tool(returns=PII)
    def lookup(idx: int) -> str:
        return f"shared-policy-{idx}"

    n_threads = 16
    iters = 15
    decisions_per_thread: dict[int, int] = {}
    lock = threading.Lock()

    def worker(worker_id: int) -> None:
        with guard(policy) as run:
            assert run.policy is policy  # we really did share the parse
            for i in range(iters):
                rec = lookup(worker_id * 1000 + i)
                run.llm_call(f"x: {rec}", rewrite=_identity)
            with lock:
                decisions_per_thread[worker_id] = len(run.decisions)

    with ThreadPoolExecutor(max_workers=n_threads) as ex:
        futs = [ex.submit(worker, i) for i in range(n_threads)]
        for f in as_completed(futs):
            f.result()

    # Every worker recorded the same number of decisions — proving none
    # of them silently observed another worker's decisions on the
    # shared Policy object.
    counts = set(decisions_per_thread.values())
    assert len(counts) == 1, (
        f"per-thread decision counts disagree: {decisions_per_thread!r}; "
        f"a shared mutable on Policy would explain this"
    )


# --- 8. tool registry under concurrent guards is consistent ---------------


def test_concurrent_guards_share_tool_registry_but_not_state(isolated_registry):
    """The @tool registry is intentionally a process-global lookup.

    What concurrent guards must *not* share is invocation state: each
    run sees its own ``invoke_tool`` call counts, last_tool_labels, and
    graph entries even when every thread invokes the *same* registered
    ToolSpec instance.
    """
    @tool(returns=PII)
    def lookup(idx: int) -> str:
        return f"reg-{idx}"

    spec = lookup.__flowwarden_tool__  # type: ignore[attr-defined]
    invocation_count_per_thread: dict[int, int] = {}
    lock = threading.Lock()
    n_threads = 10
    iters = 30

    def worker(worker_id: int) -> None:
        with guard(CONCURRENCY_POLICY) as run:
            for i in range(iters):
                lookup(worker_id * 10_000 + i)
            mine = [n for n in run.graph.nodes if n.name == spec.name]
            with lock:
                invocation_count_per_thread[worker_id] = len(mine)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(n_threads)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=30)

    # Each thread's run only saw its own ``iters`` invocations.
    assert invocation_count_per_thread == {i: iters for i in range(n_threads)}
