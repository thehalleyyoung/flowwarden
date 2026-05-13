"""Tests for the CBOR provenance-graph encoding (step 84).

Covers:
- Round-trip property: decode(encode(g)) == g  for manually built graphs
- Hypothesis round-trip on randomly generated graphs
- ≥ 4× compression vs canonical minified JSON on the representative corpus
- Individual edge-case graphs (empty, null byte_range, unicode, metadata, etc.)
- Error paths in the decoder (malformed payload, wrong tag, wrong schema, etc.)
- Byte-stability: encode(decode(encode(g))) == encode(g)
- Differential with canonical_object: canonical_object(decode(encode(g))) == canonical_object(g)
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from hypothesis import given, settings, assume
from hypothesis import strategies as st

from flowwarden.provenance.graph import ProvenanceGraph, ProvenanceNode, ProvenanceEdge
from flowwarden.provenance.cbor_encoding import (
    encode_graph,
    decode_graph,
    CBORDecodeError,
    CBOR_TAG,
)
from flowwarden.provenance.store import canonical_object
from flowwarden.labels import Label, LabelSet


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

FIXTURES_DIR = Path(__file__).parent / "fixtures" / "spec" / "v1"


def _make_graph(
    run_id: str = "test-run",
    *,
    nodes: list[ProvenanceNode] | None = None,
    edges: list[ProvenanceEdge] | None = None,
    label_inheritance: list[dict[str, Any]] | None = None,
) -> ProvenanceGraph:
    g = ProvenanceGraph(run_id=run_id)
    for n in (nodes or []):
        g.add_node(n)
    for e in (edges or []):
        g.add_edge(e)
    g.label_inheritance = label_inheritance or []
    return g


def _node(
    node_id: str,
    kind: str = "tool_call",
    name: str = "tool",
    *,
    labels_in: list[str] | None = None,
    labels_out: list[str] | None = None,
    markers_in: list[str] | None = None,
    markers_out: list[str] | None = None,
    byte_range: tuple[int, int] | None = None,
    policy_decision: str | None = None,
    metadata: dict[str, Any] | None = None,
) -> ProvenanceNode:
    return ProvenanceNode(
        id=node_id,
        kind=kind,
        name=name,
        labels_in=LabelSet([Label(n) for n in (labels_in or [])]),
        labels_out=LabelSet([Label(n) for n in (labels_out or [])]),
        markers_in=markers_in or [],
        markers_out=markers_out or [],
        byte_range=byte_range,
        policy_decision=policy_decision,
        metadata=metadata or {},
    )


def _edge(
    src: str,
    dst: str,
    *,
    labels: list[str] | None = None,
    channel: str = "",
    byte_range: tuple[int, int] | None = None,
) -> ProvenanceEdge:
    return ProvenanceEdge(
        src=src,
        dst=dst,
        labels=LabelSet([Label(n) for n in (labels or [])]),
        channel=channel,
        byte_range=byte_range,
    )


def _canonical_json_bytes(graph: ProvenanceGraph) -> bytes:
    obj = canonical_object(graph)
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _roundtrip(g: ProvenanceGraph) -> ProvenanceGraph:
    return decode_graph(encode_graph(g))


def _graphs_equal_canonical(g1: ProvenanceGraph, g2: ProvenanceGraph) -> bool:
    """Compare two graphs by their canonical JSON representation."""
    return canonical_object(g1) == canonical_object(g2)


# ---------------------------------------------------------------------------
# Corpus for the ≥ 4× compression test
# ---------------------------------------------------------------------------

def _build_corpus() -> list[ProvenanceGraph]:
    """Return a representative set of provenance graphs.

    Graphs are typical of real flowwarden usage: tool calls, LLM rewriting,
    sinks, with labels and markers.  No unusual metadata is included so the
    corpus reflects the common case.
    """
    graphs = []

    # Graph 1: PII → email flow (4 nodes, 3 edges, 1 label_inheritance)
    g1 = _make_graph(
        "run-pii-email",
        nodes=[
            _node("n0", "input", "user_request"),
            _node("n1", "tool_call", "fetch_user_record",
                  labels_out=["pii"], markers_out=["span-1"],
                  byte_range=(0, 150)),
            _node("n2", "llm_call", "gpt-4o",
                  labels_in=["pii"], labels_out=["pii"],
                  markers_in=["span-1"], markers_out=["span-1"],
                  byte_range=(0, 300)),
            _node("n3", "sink", "send_email", labels_in=["pii"]),
        ],
        edges=[
            _edge("n0", "n1", channel="data"),
            _edge("n1", "n2", labels=["pii"], channel="data", byte_range=(0, 150)),
            _edge("n2", "n3", labels=["pii"], channel="data", byte_range=(0, 300)),
        ],
        label_inheritance=[
            {"output_bytes": [0, 300], "labels": ["pii"],
             "node_id": "n2", "channel": "data", "source_node_id": "n1"},
        ],
    )
    graphs.append(g1)

    # Graph 2: secret → LLM (5 nodes)
    g2 = _make_graph(
        "run-secret-llm",
        nodes=[
            _node("n0", "input", "system_prompt"),
            _node("n1", "tool_call", "read_secret",
                  labels_out=["secret"], markers_out=["s1"],
                  byte_range=(0, 64)),
            _node("n2", "llm_call", "claude-3-opus",
                  labels_in=["secret"], labels_out=["secret"],
                  markers_in=["s1"], markers_out=["s1"],
                  byte_range=(0, 512)),
            _node("n3", "tool_call", "write_output",
                  labels_in=["secret"], byte_range=(0, 512)),
            _node("n4", "sink", "response_sink", labels_in=["secret"]),
        ],
        edges=[
            _edge("n0", "n1", channel="data"),
            _edge("n1", "n2", labels=["secret"], channel="data", byte_range=(0, 64)),
            _edge("n2", "n3", labels=["secret"], channel="data", byte_range=(0, 512)),
            _edge("n3", "n4", labels=["secret"], channel="data"),
        ],
    )
    graphs.append(g2)

    # Graph 3: multi-label cross-tenant (6 nodes)
    g3 = _make_graph(
        "run-cross-tenant",
        nodes=[
            _node("n0", "input", "user_query"),
            _node("n1", "tool_call", "fetch_tenant_a",
                  labels_out=["pii", "tenant:a"], markers_out=["ta1"],
                  byte_range=(0, 200)),
            _node("n2", "tool_call", "fetch_tenant_b",
                  labels_out=["pii", "tenant:b"], markers_out=["tb1"],
                  byte_range=(0, 200)),
            _node("n3", "llm_call", "gpt-4o",
                  labels_in=["pii", "tenant:a", "tenant:b"],
                  labels_out=["pii", "tenant:a", "tenant:b"],
                  markers_in=["ta1", "tb1"],
                  markers_out=["ta1", "tb1"],
                  byte_range=(0, 500)),
            _node("n4", "sink", "tenant_a_response", labels_in=["pii", "tenant:a"]),
            _node("n5", "sink", "tenant_b_response", labels_in=["pii", "tenant:b"]),
        ],
        edges=[
            _edge("n0", "n1", channel="data"),
            _edge("n0", "n2", channel="data"),
            _edge("n1", "n3", labels=["pii", "tenant:a"], channel="data"),
            _edge("n2", "n3", labels=["pii", "tenant:b"], channel="data"),
            _edge("n3", "n4", labels=["pii", "tenant:a"], channel="data"),
            _edge("n3", "n5", labels=["pii", "tenant:b"], channel="data"),
        ],
    )
    graphs.append(g3)

    # Graph 4: empty graph
    graphs.append(_make_graph("run-empty"))

    # Graph 5: single node, no edges
    g5 = _make_graph(
        "run-single",
        nodes=[_node("n0", "input", "sole_input")],
    )
    graphs.append(g5)

    return graphs


# ---------------------------------------------------------------------------
# Basic round-trip tests (manually built graphs)
# ---------------------------------------------------------------------------

class TestRoundTrip:
    def test_empty_graph(self):
        g = _make_graph("empty-run")
        assert _roundtrip(g) == g

    def test_single_node_input(self):
        g = _make_graph("r1", nodes=[_node("n0", "input", "req")])
        assert _roundtrip(g) == g

    def test_node_with_labels(self):
        g = _make_graph(
            "r2",
            nodes=[
                _node("n0", "tool_call", "fetch",
                      labels_in=["internal"], labels_out=["pii", "internal"]),
            ],
        )
        assert _roundtrip(g) == g

    def test_node_with_byte_range(self):
        g = _make_graph(
            "r3",
            nodes=[_node("n0", "tool_call", "fetch", byte_range=(0, 1024))],
        )
        assert _roundtrip(g) == g

    def test_node_with_markers(self):
        g = _make_graph(
            "r4",
            nodes=[
                _node("n0", "llm_call", "gpt-4o",
                      markers_in=["span-1", "span-2"],
                      markers_out=["span-1"]),
            ],
        )
        assert _roundtrip(g) == g

    def test_node_with_policy_decision(self):
        g = _make_graph(
            "r5",
            nodes=[_node("n0", "sink", "email", policy_decision="DENY")],
        )
        assert _roundtrip(g) == g

    def test_node_with_simple_metadata(self):
        g = _make_graph(
            "r6",
            nodes=[_node("n0", "tool_call", "t", metadata={"key": "value", "count": 3})],
        )
        assert _roundtrip(g) == g

    def test_node_with_none_metadata_value(self):
        g = _make_graph(
            "r7",
            nodes=[_node("n0", "tool_call", "t", metadata={"x": None, "flag": True})],
        )
        assert _roundtrip(g) == g

    def test_node_with_nested_metadata(self):
        g = _make_graph(
            "r8",
            nodes=[_node("n0", "tool_call", "t",
                         metadata={"nested": {"a": 1, "b": [1, 2, 3]}})],
        )
        assert _roundtrip(g) == g

    def test_edge_minimal(self):
        g = _make_graph(
            "r9",
            nodes=[_node("n0", "input", "i"), _node("n1", "sink", "s")],
            edges=[_edge("n0", "n1")],
        )
        assert _roundtrip(g) == g

    def test_edge_with_labels_channel_byte_range(self):
        g = _make_graph(
            "r10",
            nodes=[_node("n0", "input", "i"), _node("n1", "sink", "s")],
            edges=[_edge("n0", "n1", labels=["pii"], channel="data", byte_range=(10, 100))],
        )
        assert _roundtrip(g) == g

    def test_label_inheritance(self):
        g = _make_graph(
            "r11",
            nodes=[
                _node("n0", "input", "i"),
                _node("n1", "tool_call", "t", labels_out=["pii"]),
            ],
            edges=[_edge("n0", "n1", labels=["pii"])],
            label_inheritance=[
                {"output_bytes": [0, 100], "labels": ["pii"],
                 "node_id": "n1", "channel": "data", "source_node_id": "n0"},
            ],
        )
        assert _roundtrip(g) == g

    def test_full_pii_email_graph(self):
        graphs = _build_corpus()
        g = graphs[0]  # PII→email
        assert _roundtrip(g) == g

    def test_unicode_run_id_and_names(self):
        g = _make_graph(
            "rün-ünïcödé-①",
            nodes=[_node("n0", "input", "привет_мир")],
        )
        assert _roundtrip(g) == g

    def test_large_byte_range(self):
        g = _make_graph(
            "r-large",
            nodes=[_node("n0", "tool_call", "t", byte_range=(0, 10_000_000))],
        )
        assert _roundtrip(g) == g

    def test_zero_byte_range(self):
        # zero-length byte range is unusual but valid
        g = _make_graph(
            "r-zero-br",
            nodes=[_node("n0", "tool_call", "t", byte_range=(5, 5))],
        )
        # round-trip preserves (5, 5)
        rt = _roundtrip(g)
        assert rt.nodes[0].byte_range == (5, 5)


class TestByteStability:
    """encode(decode(encode(g))) == encode(g): idempotent re-encode."""

    def test_corpus(self):
        for g in _build_corpus():
            encoded = encode_graph(g)
            decoded = decode_graph(encoded)
            re_encoded = encode_graph(decoded)
            assert encoded == re_encoded, f"byte-stability failed for run_id={g.run_id!r}"


class TestCanonicalDifferential:
    """canonical_object(decode(encode(g))) == canonical_object(g)."""

    def test_corpus(self):
        for g in _build_corpus():
            rt = _roundtrip(g)
            assert canonical_object(rt) == canonical_object(g), (
                f"canonical differential failed for run_id={g.run_id!r}"
            )

    def test_golden_fixture(self):
        golden_path = FIXTURES_DIR / "provenance_graph.golden.json"
        if not golden_path.exists():
            pytest.skip("golden fixture not found")
        with golden_path.open() as fh:
            raw = json.load(fh)
        # Reconstruct from canonical_object dict
        nodes = []
        for n in raw.get("nodes", []):
            node = ProvenanceNode(
                id=n["id"],
                kind=n["kind"],
                name=n["name"],
                labels_in=LabelSet([Label(x) for x in n.get("labels_in", [])]),
                labels_out=LabelSet([Label(x) for x in n.get("labels_out", [])]),
                markers_in=n.get("markers_in", []),
                markers_out=n.get("markers_out", []),
                byte_range=tuple(n["byte_range"]) if n.get("byte_range") else None,  # type: ignore[arg-type]
                policy_decision=n.get("policy_decision"),
                metadata=n.get("metadata", {}),
            )
            nodes.append(node)
        edges = []
        for e in raw.get("edges", []):
            edge = ProvenanceEdge(
                src=e["from"],
                dst=e["to"],
                labels=LabelSet([Label(x) for x in e.get("labels", [])]),
                channel=e.get("channel", ""),
                byte_range=tuple(e["byte_range"]) if e.get("byte_range") else None,  # type: ignore[arg-type]
            )
            edges.append(edge)
        g = ProvenanceGraph(
            run_id=raw["run_id"],
            nodes=nodes,
            edges=edges,
            label_inheritance=raw.get("label_inheritance", []),
        )
        rt = _roundtrip(g)
        assert canonical_object(rt) == canonical_object(g)


# ---------------------------------------------------------------------------
# Compression ratio test (≥ 4×)
# ---------------------------------------------------------------------------

class TestCompressionRatio:
    """CBOR encoding must be ≥ 4× smaller than canonical minified JSON."""

    def test_corpus_total(self):
        """Total corpus CBOR size must be ≤ 25% of total JSON size."""
        corpus = _build_corpus()
        total_json = sum(len(_canonical_json_bytes(g)) for g in corpus)
        total_cbor = sum(len(encode_graph(g)) for g in corpus)
        ratio = total_json / total_cbor
        assert ratio >= 4.0, (
            f"CBOR compression ratio {ratio:.2f}× < 4× on the corpus "
            f"(json={total_json}B cbor={total_cbor}B)"
        )

    def test_per_graph_min_ratio(self):
        """Every non-trivial graph in the corpus must be ≥ 3× smaller."""
        for g in _build_corpus():
            json_bytes = _canonical_json_bytes(g)
            cbor_bytes = encode_graph(g)
            if len(json_bytes) < 100:
                # Empty / trivial graphs don't have enough content for 4×
                continue
            ratio = len(json_bytes) / len(cbor_bytes)
            assert ratio >= 3.0, (
                f"per-graph ratio {ratio:.2f}× < 3× for run_id={g.run_id!r} "
                f"(json={len(json_bytes)}B cbor={len(cbor_bytes)}B)"
            )

    def test_report_sizes(self, capsys):
        """Print sizes for each corpus graph (informational, always passes)."""
        corpus = _build_corpus()
        total_json = total_cbor = 0
        for g in corpus:
            j = len(_canonical_json_bytes(g))
            c = len(encode_graph(g))
            total_json += j
            total_cbor += c
            print(f"  {g.run_id:30s}  json={j:6d}B  cbor={c:5d}B  ratio={j/c:.2f}×")
        print(f"  {'TOTAL':30s}  json={total_json:6d}B  cbor={total_cbor:5d}B  "
              f"ratio={total_json/total_cbor:.2f}×")


# ---------------------------------------------------------------------------
# ProvenanceGraph.to_cbor() / from_cbor() convenience methods
# ---------------------------------------------------------------------------

class TestConvenienceMethods:
    def test_to_cbor_from_cbor(self):
        g = _build_corpus()[0]
        data = g.to_cbor()
        g2 = ProvenanceGraph.from_cbor(data)
        assert g == g2

    def test_from_cbor_classmethod(self):
        g = _make_graph("cls-test", nodes=[_node("n0", "input", "req")])
        assert ProvenanceGraph.from_cbor(g.to_cbor()) == g


# ---------------------------------------------------------------------------
# Hypothesis round-trip property
# ---------------------------------------------------------------------------

# Strategies
_label_name_st = st.text(
    alphabet=st.characters(
        whitelist_categories=("Lu", "Ll", "Nd"),
        whitelist_characters="_:-.",
    ),
    min_size=1,
    max_size=20,
).filter(lambda s: s.strip() == s and s)

_kind_st = st.sampled_from(["input", "tool_call", "llm_call", "sink", "custom"])
_channel_st = st.one_of(st.just(""), st.sampled_from(["data", "marker", "control"]))
_metadata_value_st: st.SearchStrategy[Any] = st.one_of(
    st.none(),
    st.booleans(),
    st.integers(min_value=0, max_value=1_000_000),
    st.text(max_size=20),
)

_metadata_st = st.dictionaries(
    st.text(min_size=1, max_size=10, alphabet="abcdefghijklmnopqrstuvwxyz_"),
    _metadata_value_st,
    max_size=4,
)


@st.composite
def provenance_node_st(draw: st.DrawFn) -> ProvenanceNode:
    node_id = draw(st.text(min_size=1, max_size=10, alphabet="abcdefghijklmnopqrstuvwxyz0123456789_"))
    kind = draw(_kind_st)
    name = draw(st.text(min_size=1, max_size=20))
    labels_in = draw(st.lists(_label_name_st, max_size=3, unique=True))
    labels_out = draw(st.lists(_label_name_st, max_size=3, unique=True))
    markers_in = draw(st.lists(st.text(min_size=1, max_size=10), max_size=2))
    markers_out = draw(st.lists(st.text(min_size=1, max_size=10), max_size=2))
    use_br = draw(st.booleans())
    byte_range = None
    if use_br:
        lo = draw(st.integers(min_value=0, max_value=1000))
        hi = draw(st.integers(min_value=lo, max_value=lo + 10000))
        byte_range = (lo, hi)
    policy_decision = draw(st.one_of(st.none(), st.sampled_from(["ALLOW", "DENY"])))
    metadata = draw(_metadata_st)
    return ProvenanceNode(
        id=node_id,
        kind=kind,
        name=name,
        labels_in=LabelSet([Label(n) for n in labels_in]),
        labels_out=LabelSet([Label(n) for n in labels_out]),
        markers_in=markers_in,
        markers_out=markers_out,
        byte_range=byte_range,
        policy_decision=policy_decision,
        metadata=metadata,
    )


@st.composite
def provenance_graph_st(draw: st.DrawFn) -> ProvenanceGraph:
    run_id = draw(st.text(min_size=1, max_size=20, alphabet="abcdefghijklmnopqrstuvwxyz0123456789-_"))
    num_nodes = draw(st.integers(min_value=0, max_value=6))
    nodes = []
    seen_ids: set[str] = set()
    for i in range(num_nodes):
        node = draw(provenance_node_st())
        # Ensure unique ids
        base_id = node.id
        suffix = 0
        while node.id in seen_ids:
            node = ProvenanceNode(
                id=f"{base_id}_{suffix}",
                kind=node.kind,
                name=node.name,
                labels_in=node.labels_in,
                labels_out=node.labels_out,
                markers_in=node.markers_in,
                markers_out=node.markers_out,
                byte_range=node.byte_range,
                policy_decision=node.policy_decision,
                metadata=node.metadata,
            )
            suffix += 1
        seen_ids.add(node.id)
        nodes.append(node)

    # Generate edges only if we have ≥ 2 nodes
    edges = []
    if len(nodes) >= 2:
        num_edges = draw(st.integers(min_value=0, max_value=min(4, len(nodes))))
        for _ in range(num_edges):
            idx_a = draw(st.integers(min_value=0, max_value=len(nodes) - 1))
            idx_b = draw(st.integers(min_value=0, max_value=len(nodes) - 1))
            assume(idx_a != idx_b)
            label_names = draw(st.lists(_label_name_st, max_size=2, unique=True))
            channel = draw(_channel_st)
            use_br = draw(st.booleans())
            br = None
            if use_br:
                lo = draw(st.integers(min_value=0, max_value=100))
                hi = draw(st.integers(min_value=lo, max_value=lo + 1000))
                br = (lo, hi)
            edges.append(ProvenanceEdge(
                src=nodes[idx_a].id,
                dst=nodes[idx_b].id,
                labels=LabelSet([Label(n) for n in label_names]),
                channel=channel,
                byte_range=br,
            ))

    g = ProvenanceGraph(run_id=run_id)
    for n in nodes:
        g.add_node(n)
    for e in edges:
        g.add_edge(e)
    return g


@given(provenance_graph_st())
@settings(max_examples=200, deadline=5000)
def test_hypothesis_round_trip(graph: ProvenanceGraph) -> None:
    """For any generated ProvenanceGraph, decode(encode(g)) == g."""
    rt = _roundtrip(graph)
    assert rt == graph


@given(provenance_graph_st())
@settings(max_examples=100, deadline=5000)
def test_hypothesis_byte_stability(graph: ProvenanceGraph) -> None:
    """encode(decode(encode(g))) == encode(g)."""
    b1 = encode_graph(graph)
    b2 = encode_graph(decode_graph(b1))
    assert b1 == b2


# ---------------------------------------------------------------------------
# Decoder error paths
# ---------------------------------------------------------------------------

class TestDecoderErrors:
    def test_empty_payload(self):
        with pytest.raises(CBORDecodeError, match="empty payload"):
            decode_graph(b"")

    def test_wrong_tag(self):
        # Major type 6 tag = 99 (not 80)
        payload = bytes([0xd8, 0x63]) + bytes([0xa0])  # tag(99, {})
        with pytest.raises(CBORDecodeError):
            decode_graph(payload)

    def test_tag_body_not_map(self):
        # tag 80, body = text string
        payload = bytes([0xd8, 0x50]) + b"\x61x"  # tag(80, "x")
        with pytest.raises(CBORDecodeError, match="body must be a map"):
            decode_graph(payload)

    def test_trailing_bytes(self):
        g = _make_graph("tr")
        encoded = encode_graph(g)
        with pytest.raises(CBORDecodeError, match="trailing bytes"):
            decode_graph(encoded + b"\x00")

    def test_wrong_schema_version(self):
        g = _make_graph("sv")
        encoded = encode_graph(g)
        # Patch: flip schema_version from "1.0" to "9.9"
        patched = encoded.replace(b"1.0", b"9.9")
        with pytest.raises(CBORDecodeError, match="unsupported schema_version"):
            decode_graph(patched)

    def test_wrong_object_type(self):
        g = _make_graph("ot")
        encoded = encode_graph(g)
        # The object_type integer is encoded as a single byte 0x01 in CBOR.
        # Replace it with 0x02 to get an unknown object type.
        # The byte sequence is: ... key(2) → 0x02, value 0x01 ...
        # key 2 is encoded as 0x02 (uint 2), value 1 is 0x01
        patched = bytearray(encoded)
        # Find the sequence 0x02 0x01 (key=2, value=1) after the tag+map header
        for i in range(3, len(patched) - 1):
            if patched[i] == 0x02 and patched[i + 1] == 0x01:
                patched[i + 1] = 0x02  # change object_type to 2
                break
        with pytest.raises(CBORDecodeError, match="unsupported object_type"):
            decode_graph(bytes(patched))

    def test_not_cbor(self):
        with pytest.raises(CBORDecodeError):
            decode_graph(b'{"json": "data"}')

    def test_truncated_string(self):
        # Header says 10-char string but only 5 bytes follow
        payload = bytes([0xd8, 0x50, 0xa1, 0x0a, 0x6a]) + b"short"
        with pytest.raises(CBORDecodeError):
            decode_graph(payload)

    def test_indefinite_length_rejected(self):
        # 0xbf = indefinite-length map
        payload = bytes([0xd8, 0x50, 0xbf])
        with pytest.raises(CBORDecodeError, match="indefinite-length"):
            decode_graph(payload)

    def test_duplicate_map_key_rejected(self):
        # Manually construct a CBOR map with duplicate key 3 (run_id)
        # tag(80, map{1: "1.0", 2: 1, 3: "a", 3: "b"})  — key 3 appears twice
        from flowwarden.provenance.cbor_encoding import (
            _enc_tag, _enc_map, _enc_key, _enc_text, _enc_uint
        )
        body = (
            bytes([0xa4])  # map of 4 pairs
            + _enc_key(1) + _enc_text("1.0")
            + _enc_key(2) + _enc_uint(1)
            + _enc_key(3) + _enc_text("first")
            + _enc_key(3) + _enc_text("duplicate")
        )
        payload = _enc_tag(80, body)
        with pytest.raises(CBORDecodeError, match="duplicate map key"):
            decode_graph(payload)

    def test_missing_run_id(self):
        # Build a valid payload then strip run_id (key 3)
        from flowwarden.provenance.cbor_encoding import (
            _enc_tag, _enc_key, _enc_text, _enc_uint, _enc_array
        )
        body = (
            bytes([0xa3])  # map of 3 pairs (no run_id)
            + _enc_key(1) + _enc_text("1.0")
            + _enc_key(2) + _enc_uint(1)
            + _enc_key(4) + _enc_array([])
        )
        payload = _enc_tag(80, body)
        with pytest.raises(CBORDecodeError, match="missing required field"):
            decode_graph(payload)
