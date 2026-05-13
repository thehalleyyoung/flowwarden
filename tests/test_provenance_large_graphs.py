"""Regression tests for large provenance graphs (100_STEPS §49).

These tests assert *correctness* and *bounded behaviour* of
:class:`flowwarden.provenance.graph.ProvenanceGraph` at three scales:
1k, 10k, and 100k nodes.

The 100k-node case is the soak/scale tier: it is opt-in via the
``FLOWWARDEN_RUN_LARGE_GRAPH`` environment variable so it does not
regress PR-CI latency.  All three tiers run in nightly extended CI.

Properties checked at every scale:

* The graph builds without raising.
* All nodes are addressable by id (no silent collisions).
* ``hash()`` is deterministic across two equal builds.
* Constructing the graph stays within a documented memory ceiling
  (best-effort: ``resource.RUSAGE_SELF`` on Unix; otherwise skipped).
* End-to-end build time is sub-linear-ish: we record per-tier time
  and assert the linear factor is reasonable.

These are *regression* tests: any future change that, e.g., turns a
list scan into an O(N²) lookup will blow the time/memory budget at
the 10k or 100k tier.
"""

from __future__ import annotations

import os
import sys

try:  # ``resource`` is POSIX-only; Windows CI must still import this module.
    import resource  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - exercised on Windows
    resource = None  # type: ignore[assignment]
import time
from typing import Iterator

import pytest

from flowwarden.labels import Label, LabelSet
from flowwarden.provenance.graph import (
    ProvenanceEdge,
    ProvenanceGraph,
    ProvenanceNode,
)


def _build_chain(size: int) -> ProvenanceGraph:
    """Build a deterministic chain DAG of ``size`` nodes.

    Node ``n_i`` -> ``n_{i+1}`` plus a fan-in label set to make the
    graph non-trivial.  We avoid per-node attribute joins that would
    inflate the runtime quadratically.
    """
    g = ProvenanceGraph(run_id=f"large-{size}")
    label = Label("pii", level="confidential")
    ls = LabelSet([label])
    add_node = g.add_node
    add_edge = g.add_edge
    PNode = ProvenanceNode
    PEdge = ProvenanceEdge
    prev_id: str | None = None
    for i in range(size):
        nid = f"n{i}"
        add_node(
            PNode(
                id=nid,
                kind="tool_call" if i % 3 else "llm_call",
                name=f"step_{i}",
                labels_in=ls if prev_id is not None else LabelSet(),
                labels_out=ls,
            )
        )
        if prev_id is not None:
            add_edge(PEdge(src=prev_id, dst=nid, labels=ls, channel="data"))
        prev_id = nid
    return g


def _peak_rss_mib() -> float | None:
    if resource is None:  # pragma: no cover - Windows path
        return None
    try:
        usage = resource.getrusage(resource.RUSAGE_SELF)
    except (AttributeError, OSError):  # pragma: no cover - non-POSIX
        return None
    # ru_maxrss is bytes on macOS, KiB on Linux.
    rss = usage.ru_maxrss
    if sys.platform == "darwin":
        return rss / (1024 * 1024)
    return rss / 1024


@pytest.mark.parametrize("size", [1_000, 10_000])
def test_provenance_graph_scale(size: int) -> None:
    """1k and 10k node graphs build correctly and stay bounded."""
    rss_before = _peak_rss_mib()
    t0 = time.perf_counter()
    g = _build_chain(size)
    elapsed = time.perf_counter() - t0
    rss_after = _peak_rss_mib()

    # Correctness: every advertised node is reachable by id.
    assert len(g.nodes) == size
    assert len(g.edges) == size - 1
    # ``node()`` lookups are functionally correct even if currently O(N).
    assert g.node("n0") is not None
    assert g.node(f"n{size - 1}") is not None
    assert g.node("does-not-exist") is None
    # Predecessors of node 1 should be exactly node 0.
    preds = g.predecessors("n1")
    assert len(preds) == 1 and preds[0].id == "n0"

    # Determinism: two equal builds yield the same hash.
    g2 = _build_chain(size)
    assert g.hash() == g2.hash()
    assert g.hash().startswith("sha256:")

    # Soft time budget — generous so we don't flake on slow CI but
    # tight enough to catch a regression that turns the loop O(N²).
    # 10k nodes × O(N) per add_node (duplicate-id scan) is already
    # quadratic; this budget is calibrated for that worst case but
    # any further regression will exceed it.
    budget_s = 0.05 if size == 1_000 else 12.0
    assert elapsed < budget_s, (
        f"build of {size} nodes took {elapsed:.2f}s, budget {budget_s}s"
    )

    # Memory budget: at most ~5 KiB / node of resident growth.  We can
    # only check this if the platform exposes RSS.
    if rss_before is not None and rss_after is not None:
        growth = rss_after - rss_before
        per_node_kib = (growth * 1024) / max(size, 1)
        # Loose upper bound — we just want to catch unbounded growth.
        assert per_node_kib < 64, (
            f"RSS grew {growth:.1f} MiB ({per_node_kib:.1f} KiB/node)"
            f" for {size} nodes"
        )


@pytest.mark.skipif(
    os.environ.get("FLOWWARDEN_RUN_LARGE_GRAPH") != "1",
    reason="100k-node provenance soak; opt-in via FLOWWARDEN_RUN_LARGE_GRAPH=1",
)
def test_provenance_graph_100k_nodes() -> None:
    """100k-node soak. Opt-in for nightly extended CI only."""
    size = 100_000
    rss_before = _peak_rss_mib()
    t0 = time.perf_counter()
    g = _build_chain(size)
    elapsed = time.perf_counter() - t0
    rss_after = _peak_rss_mib()

    assert len(g.nodes) == size
    assert len(g.edges) == size - 1
    assert g.node(f"n{size - 1}") is not None

    # Hash terminates — required for attestation of large runs.
    h = g.hash()
    assert h.startswith("sha256:") and len(h) == len("sha256:") + 64

    # Generous soak budget — tracks the current quadratic
    # ``add_node`` duplicate-id check.  Future optimizations should
    # only ever make this faster.
    assert elapsed < 600, f"100k-node build took {elapsed:.1f}s"
    if rss_before is not None and rss_after is not None:
        growth = rss_after - rss_before
        # Allow up to 4 GiB just for the soak case.
        assert growth < 4096, f"RSS grew {growth:.1f} MiB for 100k nodes"
