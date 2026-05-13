"""Tests for the content-addressed provenance store (100_STEPS §74)."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from flowwarden.labels import Label, LabelSet
from flowwarden.provenance import (
    ContentMismatchError,
    FilesystemBackend,
    InMemoryBackend,
    ObjectNotFoundError,
    PROVENANCE_GRAPH_SCHEMA_VERSION,
    PROVENANCE_STORE_FORMAT_VERSION,
    ProvenanceEdge,
    ProvenanceGraph,
    ProvenanceNode,
    ProvenanceStore,
    SchemaValidationError,
    canonical_object,
    load_schema,
    object_cid,
)


def _sample_graph(run_id: str = "run-1") -> ProvenanceGraph:
    g = ProvenanceGraph(run_id=run_id)
    g.add_node(
        ProvenanceNode(
            id="n1",
            kind="input",
            name="user_input",
            labels_out=LabelSet({Label("external")}),
        )
    )
    g.add_node(
        ProvenanceNode(
            id="n2",
            kind="tool_call",
            name="search",
            labels_in=LabelSet({Label("external")}),
            labels_out=LabelSet({Label("pii")}),
            byte_range=(0, 42),
            policy_decision="allow",
            metadata={"latency_ms": 12},
        )
    )
    g.add_node(
        ProvenanceNode(
            id="n3",
            kind="sink",
            name="user_response",
            labels_in=LabelSet({Label("pii")}),
        )
    )
    g.add_edge(ProvenanceEdge(src="n1", dst="n2", labels=LabelSet({Label("external")})))
    g.add_edge(ProvenanceEdge(src="n2", dst="n3", labels=LabelSet({Label("pii")})))
    g.label_inheritance.append({"output_bytes": [0, 42], "labels": ["pii"]})
    return g


def test_schema_loads_and_pins_versions() -> None:
    schema = load_schema()
    assert schema["$id"].endswith("provenance-graph-v1.json")
    assert (
        schema["properties"]["schema_version"]["const"]
        == PROVENANCE_GRAPH_SCHEMA_VERSION
    )
    assert PROVENANCE_STORE_FORMAT_VERSION == "1.0"


def test_canonical_object_matches_schema() -> None:
    obj = canonical_object(_sample_graph())
    # round-trip through JSON to make sure it's serialisable
    json.dumps(obj)
    assert obj["schema_version"] == "1.0"
    assert obj["object_type"] == "flowwarden.provenance.graph"
    # nodes sorted by id
    assert [n["id"] for n in obj["nodes"]] == ["n1", "n2", "n3"]


def test_put_get_roundtrip_in_memory() -> None:
    store = ProvenanceStore.in_memory()
    g = _sample_graph()
    cid = store.put(g)
    assert cid.startswith("sha256:")
    assert cid in store
    g2 = store.get(cid)
    # Re-canonicalising the round-tripped graph should yield the same cid.
    assert object_cid(canonical_object(g2)) == cid


def test_put_is_idempotent_and_deterministic() -> None:
    store = ProvenanceStore.in_memory()
    cid1 = store.put(_sample_graph())
    cid2 = store.put(_sample_graph())
    assert cid1 == cid2
    assert len(store) == 1


def test_canonicalisation_orders_nodes_and_edges() -> None:
    g1 = ProvenanceGraph(run_id="r")
    g1.add_node(ProvenanceNode(id="b", kind="input", name="b"))
    g1.add_node(ProvenanceNode(id="a", kind="input", name="a"))
    g1.add_edge(ProvenanceEdge(src="b", dst="a", channel="z"))
    g1.add_edge(ProvenanceEdge(src="a", dst="b", channel="z"))

    g2 = ProvenanceGraph(run_id="r")
    g2.add_node(ProvenanceNode(id="a", kind="input", name="a"))
    g2.add_node(ProvenanceNode(id="b", kind="input", name="b"))
    g2.add_edge(ProvenanceEdge(src="a", dst="b", channel="z"))
    g2.add_edge(ProvenanceEdge(src="b", dst="a", channel="z"))

    assert object_cid(canonical_object(g1)) == object_cid(canonical_object(g2))


def test_filesystem_backend_layout(tmp_path: Path) -> None:
    store = ProvenanceStore.open(tmp_path)
    cid = store.put(_sample_graph())
    hexd = cid.split(":", 1)[1]

    obj_path = tmp_path / "objects" / hexd[:2] / f"{hexd[2:]}.json"
    assert obj_path.exists()

    index = json.loads((tmp_path / "index.json").read_text())
    assert index["format_version"] == "1.0"
    assert index["schema_version"] == "1.0"
    assert index["count"] == 1

    # Reopening sees the same object.
    store2 = ProvenanceStore.open(tmp_path)
    assert cid in store2
    assert store2.cids() == [cid]


def test_get_unknown_cid_raises_not_found() -> None:
    store = ProvenanceStore.in_memory()
    with pytest.raises(ObjectNotFoundError):
        store.get("sha256:" + "0" * 64)


def test_filesystem_rejects_malformed_cid(tmp_path: Path) -> None:
    backend = FilesystemBackend(tmp_path)
    with pytest.raises(Exception):
        backend.read("md5:abc")
    with pytest.raises(Exception):
        backend.read("sha256:not-hex")


def test_corrupted_object_detected(tmp_path: Path) -> None:
    store = ProvenanceStore.open(tmp_path)
    cid = store.put(_sample_graph())
    hexd = cid.split(":", 1)[1]
    obj_path = tmp_path / "objects" / hexd[:2] / f"{hexd[2:]}.json"
    # Corrupt by appending a byte; the cid no longer matches.
    obj_path.write_bytes(obj_path.read_bytes() + b" ")
    with pytest.raises(ContentMismatchError):
        store.get(cid)


def test_schema_validation_rejects_bogus_object() -> None:
    from flowwarden.provenance.store import _validate

    bad = {
        "schema_version": "1.0",
        "object_type": "flowwarden.provenance.graph",
        "run_id": "r",
        "nodes": [{"id": "x", "kind": "not_a_kind", "name": "x", "labels_in": [], "labels_out": []}],
        "edges": [],
        "label_inheritance": [],
    }
    with pytest.raises(SchemaValidationError):
        _validate(bad)


def test_in_memory_backend_basic_ops() -> None:
    b = InMemoryBackend()
    assert not b.has("sha256:" + "0" * 64)
    b.write("sha256:" + "0" * 64, b"hello")
    assert b.has("sha256:" + "0" * 64)
    assert b.read("sha256:" + "0" * 64) == b"hello"
    assert list(b.cids()) == ["sha256:" + "0" * 64]


def test_store_iter_and_len(tmp_path: Path) -> None:
    store = ProvenanceStore.open(tmp_path)
    cid_a = store.put(_sample_graph("run-a"))
    cid_b = store.put(_sample_graph("run-b"))
    assert len(store) == 2
    assert sorted(iter(store)) == sorted([cid_a, cid_b])
