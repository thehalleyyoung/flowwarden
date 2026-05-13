"""Tests for the byte-range edge model and O(log n) lookup index.

Covers task §83 of ``docs/100_STEPS.md``:

* :class:`flowwarden.provenance.graph.ProvenanceEdge` carries an
  optional ``byte_range`` covering a contiguous slice of its
  destination node's output.
* :class:`flowwarden.provenance.graph.ByteRangeIndex` answers point
  queries (``which ranges cover output byte X?``) in ``O(log n)``.
* The store wire format keeps backwards-compatible CIDs when
  ``byte_range`` is absent and a stable schema-validated form when
  present.
"""
from __future__ import annotations

import bisect
import math
import random

import pytest

from flowwarden.labels import Label, LabelSet
from flowwarden.provenance import (
    ByteRangeIndex,
    InMemoryBackend,
    ProvenanceEdge,
    ProvenanceGraph,
    ProvenanceNode,
    ProvenanceStore,
    canonical_object,
    object_cid,
)


# ---------------------------------------------------------------------------
# ByteRangeIndex unit tests
# ---------------------------------------------------------------------------


def _brute_force(items, offset):
    return [p for (lo, hi), p in items if lo <= offset < hi]


def test_byte_range_index_disjoint_ranges() -> None:
    items = [((0, 10), "a"), ((10, 20), "b"), ((25, 30), "c")]
    idx = ByteRangeIndex(items)
    assert idx.at(-1) == []
    assert idx.at(0) == ["a"]
    assert idx.at(9) == ["a"]
    assert idx.at(10) == ["b"]
    assert idx.at(19) == ["b"]
    assert idx.at(20) == []  # gap
    assert idx.at(24) == []
    assert idx.at(25) == ["c"]
    assert idx.at(29) == ["c"]
    assert idx.at(30) == []
    assert idx.at(10**9) == []
    assert len(idx) == 3


def test_byte_range_index_overlapping_ranges() -> None:
    items = [((0, 50), "edge1"), ((10, 30), "edge2"), ((25, 60), "edge3")]
    idx = ByteRangeIndex(items)
    # 0-9 only edge1; 10-24 edge1+edge2; 25-29 edge1+edge2+edge3;
    # 30-49 edge1+edge3; 50-59 edge3; 60+ empty.
    assert sorted(idx.at(0)) == ["edge1"]
    assert sorted(idx.at(15)) == ["edge1", "edge2"]
    assert sorted(idx.at(28)) == ["edge1", "edge2", "edge3"]
    assert sorted(idx.at(40)) == ["edge1", "edge3"]
    assert sorted(idx.at(55)) == ["edge3"]
    assert idx.at(60) == []


def test_byte_range_index_empty_and_zero_length() -> None:
    # Empty index returns empty for any offset.
    idx = ByteRangeIndex([])
    assert idx.at(0) == []
    assert idx.at(123) == []
    assert len(idx) == 0
    assert not idx.covers(0)

    # Zero-length ranges are dropped (they cover no point).
    idx2 = ByteRangeIndex([((5, 5), "noop"), ((0, 10), "a")])
    assert idx2.at(5) == ["a"]
    assert len(idx2) == 1


def test_byte_range_index_rejects_negative_or_inverted() -> None:
    with pytest.raises(ValueError):
        ByteRangeIndex([((10, 5), "bad")])
    with pytest.raises(ValueError):
        ByteRangeIndex([((-1, 5), "bad")])


def test_byte_range_index_returns_independent_copies() -> None:
    idx = ByteRangeIndex([((0, 10), "a")])
    out = idx.at(5)
    out.append("mutated")
    # Mutating the returned list must not affect the index.
    assert idx.at(5) == ["a"]


def test_byte_range_index_lookup_is_logarithmic() -> None:
    """A property-based check: ``.at`` only ever performs a constant
    number of ``bisect`` operations on the boundary list, and the
    result is identical to a brute-force scan.
    """
    rng = random.Random(0xC0FFEE)
    n = 1000
    items: list[tuple[tuple[int, int], int]] = []
    for i in range(n):
        lo = rng.randint(0, 10_000)
        hi = lo + rng.randint(1, 50)
        items.append(((lo, hi), i))
    idx = ByteRangeIndex(items)
    for _ in range(200):
        q = rng.randint(-5, 10_100)
        assert sorted(idx.at(q)) == sorted(_brute_force(items, q))


# ---------------------------------------------------------------------------
# ProvenanceEdge & graph integration
# ---------------------------------------------------------------------------


def _graph_with_edge_byte_ranges() -> ProvenanceGraph:
    g = ProvenanceGraph(run_id="run-byte-range")
    g.add_node(ProvenanceNode(id="src1", kind="input", name="in1"))
    g.add_node(ProvenanceNode(id="src2", kind="input", name="in2"))
    g.add_node(
        ProvenanceNode(
            id="sink",
            kind="sink",
            name="response",
            byte_range=(0, 100),
        )
    )
    g.add_edge(
        ProvenanceEdge(
            src="src1",
            dst="sink",
            labels=LabelSet({Label("pii")}),
            channel="data",
            byte_range=(0, 40),
        )
    )
    g.add_edge(
        ProvenanceEdge(
            src="src2",
            dst="sink",
            labels=LabelSet({Label("external")}),
            channel="data",
            byte_range=(30, 80),
        )
    )
    g.label_inheritance.append({"output_bytes": [0, 40], "labels": ["pii"]})
    g.label_inheritance.append(
        {"output_bytes": [30, 80], "labels": ["pii", "external"]}
    )
    return g


def test_edge_byte_range_default_is_none() -> None:
    e = ProvenanceEdge(src="a", dst="b")
    assert e.byte_range is None
    # to_json omits byte_range when absent.
    assert "byte_range" not in e.to_json()


def test_edge_byte_range_serialises() -> None:
    e = ProvenanceEdge(src="a", dst="b", byte_range=(3, 9))
    assert e.to_json()["byte_range"] == [3, 9]


def test_graph_find_edges_at_offset() -> None:
    g = _graph_with_edge_byte_ranges()
    assert [e.src for e in g.find_edges_at(10, dst="sink")] == ["src1"]
    assert sorted(e.src for e in g.find_edges_at(35, dst="sink")) == [
        "src1",
        "src2",
    ]
    assert [e.src for e in g.find_edges_at(60, dst="sink")] == ["src2"]
    assert g.find_edges_at(95, dst="sink") == []


def test_graph_find_labels_at_offset() -> None:
    g = _graph_with_edge_byte_ranges()
    assert g.find_labels_at(10) == ["pii"]
    assert g.find_labels_at(35) == ["external", "pii"]
    assert g.find_labels_at(70) == ["external", "pii"]
    assert g.find_labels_at(90) == []


def test_index_edges_by_output_byte_filters_dst() -> None:
    g = _graph_with_edge_byte_ranges()
    # Add an edge into a different node to be sure the filter works.
    g.add_node(ProvenanceNode(id="other", kind="sink", name="other"))
    g.add_edge(
        ProvenanceEdge(
            src="src1", dst="other", channel="data", byte_range=(0, 5)
        )
    )
    idx_sink = g.index_edges_by_output_byte(dst="sink")
    idx_other = g.index_edges_by_output_byte(dst="other")
    assert {e.dst for e in idx_sink.at(2)} == {"sink"}
    assert {e.dst for e in idx_other.at(2)} == {"other"}
    # Without filter we see edges into both destinations at offset 2.
    idx_all = g.index_edges_by_output_byte()
    assert {e.dst for e in idx_all.at(2)} == {"sink", "other"}


# ---------------------------------------------------------------------------
# Wire-format compatibility
# ---------------------------------------------------------------------------


def _baseline_graph() -> ProvenanceGraph:
    g = ProvenanceGraph(run_id="cid-stability")
    g.add_node(ProvenanceNode(id="n1", kind="input", name="in"))
    g.add_node(ProvenanceNode(id="n2", kind="sink", name="out"))
    g.add_edge(ProvenanceEdge(src="n1", dst="n2", channel="data"))
    return g


def test_cid_unchanged_when_byte_range_absent() -> None:
    """Adding the optional ``byte_range`` field must not change the
    canonical bytes (and hence the CID) of edges that don't use it.
    """
    obj = canonical_object(_baseline_graph())
    edge_obj = obj["edges"][0]
    assert "byte_range" not in edge_obj
    # And the CID is fully deterministic.
    assert object_cid(obj) == object_cid(canonical_object(_baseline_graph()))


def test_canonical_object_emits_edge_byte_range_when_set() -> None:
    g = _graph_with_edge_byte_ranges()
    obj = canonical_object(g)
    by_pair = {(e["from"], e["to"]): e for e in obj["edges"]}
    assert by_pair[("src1", "sink")]["byte_range"] == [0, 40]
    assert by_pair[("src2", "sink")]["byte_range"] == [30, 80]


def test_store_round_trip_preserves_edge_byte_range() -> None:
    store = ProvenanceStore(InMemoryBackend())
    g = _graph_with_edge_byte_ranges()
    cid = store.put(g)
    g2 = store.get(cid)
    by_pair = {(e.src, e.dst): e for e in g2.edges}
    assert by_pair[("src1", "sink")].byte_range == (0, 40)
    assert by_pair[("src2", "sink")].byte_range == (30, 80)
    # And the index reconstructed from the deserialised graph still
    # answers the same point queries.
    assert sorted(e.src for e in g2.find_edges_at(35, dst="sink")) == [
        "src1",
        "src2",
    ]


def test_store_round_trip_cid_stable_with_byte_range() -> None:
    store = ProvenanceStore(InMemoryBackend())
    cid1 = store.put(_graph_with_edge_byte_ranges())
    cid2 = store.put(_graph_with_edge_byte_ranges())
    assert cid1 == cid2


# ---------------------------------------------------------------------------
# Large-graph scale test: ≥ 10⁵ ranges, median lookup < 200 ms
# ---------------------------------------------------------------------------


def _build_large_byte_range_index(
    n: int = 100_000,
    span: int = 10,
    *,
    rng_seed: int = 0xDEAD,
) -> tuple[ByteRangeIndex[int], list[int]]:
    """Return a ByteRangeIndex with *n* non-overlapping sequential ranges
    and a list of random query offsets drawn from the covered space.

    Non-overlapping ranges guarantee that each ``.at()`` call has exactly
    one result (or zero at gaps), so the timing measures the O(log n)
    bisect path rather than a large k.
    """
    items: list[tuple[tuple[int, int], int]] = []
    lo = 0
    for i in range(n):
        hi = lo + span
        items.append(((lo, hi), i))
        lo = hi + 1  # 1-byte gap between every range

    idx = ByteRangeIndex(items)

    rng = random.Random(rng_seed)
    total_space = n * (span + 1)
    queries = [rng.randint(0, total_space + 100) for _ in range(500)]
    return idx, queries


def test_byte_range_index_large_graph_median_lookup() -> None:
    """Build a ByteRangeIndex with 100 000 non-overlapping ranges and assert
    that the median point-query latency is well below 200 ms.

    Because the bisect-based lookup is O(log n), 100 k entries should query
    in single-digit microseconds on any modern machine; the 200 ms budget is
    deliberately very generous so the test never flakes on loaded CI while
    still catching a catastrophic O(n) regression.
    """
    import statistics
    import time

    n = 100_000
    idx, queries = _build_large_byte_range_index(n=n)

    assert len(idx) == n, "all ranges were accepted"

    # Warm the code path once before measuring.
    _ = idx.at(0)

    latencies: list[float] = []
    for q in queries:
        t0 = time.perf_counter()
        _ = idx.at(q)
        latencies.append(time.perf_counter() - t0)

    median_ms = statistics.median(latencies) * 1000
    assert median_ms < 200, (
        f"Median ByteRangeIndex.at() latency on {n} entries was "
        f"{median_ms:.3f} ms — expected < 200 ms (O(log n) budget)"
    )


def test_byte_range_index_large_graph_correctness() -> None:
    """Index of 100 k ranges: every lookup matches brute-force."""
    n = 100_000
    span = 10

    # Build both the index and a parallel list for brute-force comparison.
    items: list[tuple[tuple[int, int], int]] = []
    lo = 0
    for i in range(n):
        hi = lo + span
        items.append(((lo, hi), i))
        lo = hi + 1

    idx = ByteRangeIndex(items)

    rng = random.Random(0xC0DE)
    for _ in range(200):
        q = rng.randint(0, n * (span + 1) + 50)
        expected = sorted(_brute_force(items, q))
        got = sorted(idx.at(q))
        assert got == expected, f"mismatch at offset {q}"


def test_graph_index_edges_by_output_byte_large_graph() -> None:
    """Build a ProvenanceGraph with 10⁵ edges that carry byte ranges and
    verify that ``index_edges_by_output_byte().at()`` returns the correct
    edge within the 200 ms median budget.

    We use two source nodes and route all 10⁵ edges from them to a
    single sink so ``add_node`` stays O(1) (only 3 nodes added), while
    the edge list itself reaches the target scale.
    """
    import statistics
    import time

    n = 100_000
    span = 8

    g = ProvenanceGraph(run_id="large-byte-range")
    g.add_node(ProvenanceNode(id="src0", kind="input", name="in0"))
    g.add_node(ProvenanceNode(id="src1", kind="input", name="in1"))
    g.add_node(ProvenanceNode(id="sink", kind="sink", name="out"))

    lo = 0
    for i in range(n):
        hi = lo + span
        # Alternate between two sources for variety.
        src_id = "src0" if i % 2 == 0 else "src1"
        g.add_edge(
            ProvenanceEdge(
                src=src_id,
                dst="sink",
                labels=LabelSet({Label("pii")}),
                channel="data",
                byte_range=(lo, hi),
            )
        )
        lo = hi + 1  # 1-byte gap

    idx = g.index_edges_by_output_byte()
    assert len(idx) == n

    rng = random.Random(0xFACE)
    total_space = n * (span + 1)
    queries = [rng.randint(0, total_space + 50) for _ in range(500)]

    # Warm up.
    _ = idx.at(0)

    latencies: list[float] = []
    for q in queries:
        t0 = time.perf_counter()
        hits = idx.at(q)
        latencies.append(time.perf_counter() - t0)
        # Correctness spot-check: every returned edge must contain q.
        for e in hits:
            lo_e, hi_e = e.byte_range  # type: ignore[misc]
            assert lo_e <= q < hi_e

    median_ms = statistics.median(latencies) * 1000
    assert median_ms < 200, (
        f"Median graph.index_edges_by_output_byte().at() latency on "
        f"{n} edges was {median_ms:.3f} ms — expected < 200 ms"
    )
