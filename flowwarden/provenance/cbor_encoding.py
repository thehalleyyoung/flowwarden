"""Pure-stdlib CBOR encoder/decoder for provenance graphs (RFC 8949).

Uses integer map keys (instead of verbose JSON string keys), integer enums for
well-known string values (node kind, channel), and omits default/empty fields
to achieve ≥ 4× compression vs canonical minified JSON on representative
provenance graph corpora.

Wire format versioning
----------------------
Every CBOR payload begins with a fixed 2-byte header:

    ``b"\\xd8\\x50"`` — CBOR tag 80 (flowwarden provenance CBOR v1)

The tag value 80 is chosen to be outside the IANA-registered range so it
uniquely identifies this format family.  Attempting to decode a payload that
lacks this tag raises :class:`CBORDecodeError`.

Integer key mapping
-------------------
All map keys in the wire format are small non-negative integers.  The reverse
mapping (integer → field name) is documented below and also available as
:data:`FIELD_NAMES` for debugging and introspection.

Top-level graph keys::

    1  schema_version   (text "1.0")
    2  object_type      (integer enum: 1 = "flowwarden.provenance.graph")
    3  run_id           (text)
    4  nodes            (array of node maps)
    5  edges            (array of edge maps)
    6  label_inheritance (array of inheritance entry maps)

Node map keys::

    10  id               (text)
    11  kind             (integer enum or text for unknown kinds)
    12  name             (text)
    13  labels_in        (array of text; omitted when empty)
    14  labels_out       (array of text; omitted when empty)
    15  markers_in       (array of text; omitted when empty)
    16  markers_out      (array of text; omitted when empty)
    17  byte_range       (2-element uint array [lo, hi]; omitted when null)
    18  policy_decision  (text; omitted when null)
    19  metadata         (map text→value; omitted when empty)

Edge map keys::

    20  from             (text)
    21  to               (text)
    22  labels           (array of text; omitted when empty)
    23  channel          (integer enum or text; omitted when empty)
    24  byte_range       (2-element uint array; omitted when null)

Label-inheritance entry keys::

    30  output_bytes     (2-element uint array [lo, hi])
    31  labels           (array of text; omitted when empty)
    32  node_id          (text; omitted when absent/None)
    33  channel          (integer enum or text; omitted when absent/"")
    34  source_node_id   (text; omitted when absent/None)

Integer enums for ``kind`` (key 11)::

    0  "input"
    1  "tool_call"
    2  "llm_call"
    3  "sink"
    (unknown kinds are encoded as text strings)

Integer enums for ``channel`` (keys 23, 33)::

    0  "data"
    1  "marker"
    2  "control"
    (unknown channels are encoded as text strings)
"""
from __future__ import annotations

import struct
from typing import Any

from .graph import ProvenanceEdge, ProvenanceGraph, ProvenanceNode
from ..labels import Label, LabelSet


__all__ = [
    "encode_graph",
    "decode_graph",
    "CBORDecodeError",
    "FIELD_NAMES",
    "CBOR_TAG",
    "OBJECT_TYPE_PROVENANCE_GRAPH",
]


# ---------------------------------------------------------------------------
# Public constants
# ---------------------------------------------------------------------------

CBOR_TAG: int = 80
"""CBOR tag that identifies a flowwarden provenance CBOR v1 payload."""

OBJECT_TYPE_PROVENANCE_GRAPH: int = 1
"""Integer enum value for ``object_type == "flowwarden.provenance.graph"``."""

# kind enum (forward and reverse maps)
_KIND_TO_INT: dict[str, int] = {
    "input": 0,
    "tool_call": 1,
    "llm_call": 2,
    "sink": 3,
}
_INT_TO_KIND: dict[int, str] = {v: k for k, v in _KIND_TO_INT.items()}

# channel enum
_CHANNEL_TO_INT: dict[str, int] = {
    "data": 0,
    "marker": 1,
    "control": 2,
}
_INT_TO_CHANNEL: dict[int, str] = {v: k for k, v in _CHANNEL_TO_INT.items()}

FIELD_NAMES: dict[int, str] = {
    1: "schema_version",
    2: "object_type",
    3: "run_id",
    4: "nodes",
    5: "edges",
    6: "label_inheritance",
    10: "id",
    11: "kind",
    12: "name",
    13: "labels_in",
    14: "labels_out",
    15: "markers_in",
    16: "markers_out",
    17: "byte_range",
    18: "policy_decision",
    19: "metadata",
    20: "from",
    21: "to",
    22: "labels",
    23: "channel",
    24: "byte_range",  # edge
    30: "output_bytes",
    31: "labels",  # label_inheritance
    32: "node_id",
    33: "channel",  # label_inheritance
    34: "source_node_id",
}

_SCHEMA_VERSION = "1.0"


# ---------------------------------------------------------------------------
# Error
# ---------------------------------------------------------------------------


class CBORDecodeError(ValueError):
    """Raised when a CBOR payload cannot be decoded."""


# ---------------------------------------------------------------------------
# Low-level CBOR encoder
# ---------------------------------------------------------------------------
#
# We implement only the subset of RFC 8949 needed by the provenance format:
#   Major type 0  unsigned integer
#   Major type 1  negative integer
#   Major type 3  UTF-8 text string
#   Major type 4  array
#   Major type 5  map
#   Major type 6  tagged item (tags only; the inner item follows)
#   Major type 7  simple values: false (20), true (21), null (22)
#
# Indefinite-length items, floats, and byte-strings are intentionally
# unsupported on the encode path (they do not appear in the provenance wire
# format).  The decode path will reject any major-type or additional-info
# value outside this subset so malformed inputs surface loudly.


def _head(major: int, value: int) -> bytes:
    """Encode a CBOR initial byte (and optional argument bytes)."""
    mt = major << 5
    if value <= 23:
        return bytes([mt | value])
    if value <= 0xFF:
        return bytes([mt | 24, value])
    if value <= 0xFFFF:
        return bytes([mt | 25]) + struct.pack(">H", value)
    if value <= 0xFFFF_FFFF:
        return bytes([mt | 26]) + struct.pack(">I", value)
    return bytes([mt | 27]) + struct.pack(">Q", value)


def _enc_uint(value: int) -> bytes:
    if value < 0:
        raise ValueError(f"_enc_uint: got negative {value!r}")
    return _head(0, value)


def _enc_int(value: int) -> bytes:
    if value >= 0:
        return _head(0, value)
    return _head(1, -1 - value)


def _enc_text(s: str) -> bytes:
    encoded = s.encode("utf-8")
    return _head(3, len(encoded)) + encoded


def _enc_array(items: list[bytes]) -> bytes:
    hdr = _head(4, len(items))
    return hdr + b"".join(items)


def _enc_map(pairs: list[tuple[bytes, bytes]]) -> bytes:
    hdr = _head(5, len(pairs))
    return hdr + b"".join(k + v for k, v in pairs)


def _enc_tag(tag: int, payload: bytes) -> bytes:
    return _head(6, tag) + payload


_FALSE = bytes([0xF4])
_TRUE = bytes([0xF5])
_NULL = bytes([0xF6])


def _enc_bool(b: bool) -> bytes:
    return _TRUE if b else _FALSE


def _enc_value(v: Any) -> bytes:  # noqa: ANN401
    """Encode a JSON-compatible Python value to CBOR bytes."""
    if v is None:
        return _NULL
    if isinstance(v, bool):
        return _enc_bool(v)
    if isinstance(v, int):
        return _enc_int(v)
    if isinstance(v, str):
        return _enc_text(v)
    if isinstance(v, (list, tuple)):
        return _enc_array([_enc_value(item) for item in v])
    if isinstance(v, dict):
        return _enc_map(
            [(_enc_text(str(k)), _enc_value(val)) for k, val in v.items()]
        )
    raise TypeError(f"unsupported metadata type: {type(v).__name__!r}")


# ---------------------------------------------------------------------------
# Low-level CBOR decoder
# ---------------------------------------------------------------------------

_MAX_DEPTH = 64  # prevent pathological nesting


def _read_head(data: bytes, pos: int) -> tuple[int, int, int]:
    """Return ``(major_type, argument_value, new_pos)``."""
    if pos >= len(data):
        raise CBORDecodeError("unexpected end of CBOR data")
    b = data[pos]
    major = (b >> 5) & 0x7
    add = b & 0x1F
    pos += 1
    if add <= 23:
        return major, add, pos
    if add == 24:
        if pos >= len(data):
            raise CBORDecodeError("unexpected end reading 1-byte argument")
        return major, data[pos], pos + 1
    if add == 25:
        if pos + 2 > len(data):
            raise CBORDecodeError("unexpected end reading 2-byte argument")
        (v,) = struct.unpack_from(">H", data, pos)
        return major, v, pos + 2
    if add == 26:
        if pos + 4 > len(data):
            raise CBORDecodeError("unexpected end reading 4-byte argument")
        (v,) = struct.unpack_from(">I", data, pos)
        return major, v, pos + 4
    if add == 27:
        if pos + 8 > len(data):
            raise CBORDecodeError("unexpected end reading 8-byte argument")
        (v,) = struct.unpack_from(">Q", data, pos)
        return major, v, pos + 8
    if add == 31:
        raise CBORDecodeError("indefinite-length items are not supported")
    raise CBORDecodeError(f"unsupported additional info {add}")


def _decode_value(data: bytes, pos: int, depth: int = 0) -> tuple[Any, int]:
    """Decode one CBOR data item; return ``(value, new_pos)``."""
    if depth > _MAX_DEPTH:
        raise CBORDecodeError("CBOR nesting depth exceeded")
    major, arg, pos = _read_head(data, pos)

    if major == 0:  # unsigned int
        return arg, pos

    if major == 1:  # negative int
        return -1 - arg, pos

    if major == 3:  # text string
        end = pos + arg
        if end > len(data):
            raise CBORDecodeError("text string extends beyond buffer")
        return data[pos:end].decode("utf-8"), end

    if major == 4:  # array
        items: list[Any] = []
        for _ in range(arg):
            item, pos = _decode_value(data, pos, depth + 1)
            items.append(item)
        return items, pos

    if major == 5:  # map
        pairs: dict[Any, Any] = {}
        for _ in range(arg):
            k, pos = _decode_value(data, pos, depth + 1)
            v, pos = _decode_value(data, pos, depth + 1)
            if k in pairs:
                raise CBORDecodeError(f"duplicate map key: {k!r}")
            pairs[k] = v
        return pairs, pos

    if major == 6:  # tag — decode the tagged value and return (tag, value) pair
        inner, pos = _decode_value(data, pos, depth + 1)
        return (_CBOR_TAG_SENTINEL, arg, inner), pos

    if major == 7:
        if arg == 20:
            return False, pos
        if arg == 21:
            return True, pos
        if arg == 22:
            return None, pos
        raise CBORDecodeError(f"unsupported simple value {arg}")

    raise CBORDecodeError(f"unsupported major type {major}")  # pragma: no cover


_CBOR_TAG_SENTINEL = object()


# ---------------------------------------------------------------------------
# High-level graph encoder
# ---------------------------------------------------------------------------


def _enc_kind(kind: str) -> bytes:
    """Encode a node kind: integer enum if known, text string otherwise."""
    if kind in _KIND_TO_INT:
        return _enc_uint(_KIND_TO_INT[kind])
    return _enc_text(kind)


def _enc_channel(channel: str) -> bytes:
    """Encode a channel: integer enum if known, text string otherwise."""
    if channel in _CHANNEL_TO_INT:
        return _enc_uint(_CHANNEL_TO_INT[channel])
    return _enc_text(channel)


def _enc_key(k: int) -> bytes:
    return _enc_uint(k)


def _enc_labels(label_names: list[str]) -> bytes:
    return _enc_array([_enc_text(n) for n in label_names])


def _enc_byte_range(lo: int, hi: int) -> bytes:
    return _enc_array([_enc_uint(lo), _enc_uint(hi)])


def _enc_node(node: ProvenanceNode) -> bytes:
    pairs: list[tuple[bytes, bytes]] = []
    pairs.append((_enc_key(10), _enc_text(node.id)))
    pairs.append((_enc_key(11), _enc_kind(node.kind)))
    pairs.append((_enc_key(12), _enc_text(node.name)))
    labels_in = sorted(l.name for l in node.labels_in)
    if labels_in:
        pairs.append((_enc_key(13), _enc_labels(labels_in)))
    labels_out = sorted(l.name for l in node.labels_out)
    if labels_out:
        pairs.append((_enc_key(14), _enc_labels(labels_out)))
    if node.markers_in:
        pairs.append((_enc_key(15), _enc_array([_enc_text(m) for m in node.markers_in])))
    if node.markers_out:
        pairs.append((_enc_key(16), _enc_array([_enc_text(m) for m in node.markers_out])))
    if node.byte_range is not None:
        pairs.append((_enc_key(17), _enc_byte_range(*node.byte_range)))
    if node.policy_decision is not None:
        pairs.append((_enc_key(18), _enc_text(node.policy_decision)))
    if node.metadata:
        pairs.append((_enc_key(19), _enc_value(node.metadata)))
    return _enc_map(pairs)


def _enc_edge(edge: ProvenanceEdge) -> bytes:
    pairs: list[tuple[bytes, bytes]] = []
    pairs.append((_enc_key(20), _enc_text(edge.src)))
    pairs.append((_enc_key(21), _enc_text(edge.dst)))
    labels = sorted(l.name for l in edge.labels)
    if labels:
        pairs.append((_enc_key(22), _enc_labels(labels)))
    if edge.channel:
        pairs.append((_enc_key(23), _enc_channel(edge.channel)))
    if edge.byte_range is not None:
        pairs.append((_enc_key(24), _enc_byte_range(*edge.byte_range)))
    return _enc_map(pairs)


def _enc_label_inherit(entry: dict[str, Any]) -> bytes:
    pairs: list[tuple[bytes, bytes]] = []
    lo, hi = entry["output_bytes"]
    pairs.append((_enc_key(30), _enc_byte_range(lo, hi)))
    labels: list[str] = entry.get("labels") or []
    if labels:
        pairs.append((_enc_key(31), _enc_labels(labels)))
    node_id = entry.get("node_id")
    if node_id:
        pairs.append((_enc_key(32), _enc_text(node_id)))
    channel = entry.get("channel") or ""
    if channel:
        pairs.append((_enc_key(33), _enc_channel(channel)))
    source = entry.get("source_node_id")
    if source:
        pairs.append((_enc_key(34), _enc_text(source)))
    return _enc_map(pairs)


def encode_graph(graph: ProvenanceGraph) -> bytes:
    """Encode a :class:`~flowwarden.provenance.graph.ProvenanceGraph` to CBOR.

    The result is a tagged CBOR item (tag :data:`CBOR_TAG`) containing a map
    with integer keys.  All empty/null optional fields are omitted to maximise
    compression.  The encoding is deterministic (nodes/edges are serialised in
    list order; label names within each field are sorted).

    Raises :class:`TypeError` if any ``metadata`` value is not a JSON-
    compatible type (``None``, ``bool``, ``int``, ``str``, ``list``, ``dict``
    with ``str`` keys).
    """
    top_pairs: list[tuple[bytes, bytes]] = [
        (_enc_key(1), _enc_text(_SCHEMA_VERSION)),
        (_enc_key(2), _enc_uint(OBJECT_TYPE_PROVENANCE_GRAPH)),
        (_enc_key(3), _enc_text(graph.run_id)),
        (_enc_key(4), _enc_array([_enc_node(n) for n in graph.nodes])),
        (_enc_key(5), _enc_array([_enc_edge(e) for e in graph.edges])),
        (_enc_key(6), _enc_array([_enc_label_inherit(li) for li in graph.label_inheritance])),
    ]
    body = _enc_map(top_pairs)
    return _enc_tag(CBOR_TAG, body)


# ---------------------------------------------------------------------------
# High-level graph decoder
# ---------------------------------------------------------------------------


def _require(d: dict[Any, Any], key: int, name: str) -> Any:
    if key not in d:
        raise CBORDecodeError(f"missing required field {key} ({name!r})")
    return d[key]


def _dec_kind(m: dict[Any, Any]) -> str:
    """Decode node kind: integer enum → string, or raw string."""
    if 11 not in m:
        raise CBORDecodeError("missing required field 11 (kind)")
    v = m[11]
    if isinstance(v, int):
        kind = _INT_TO_KIND.get(v)
        if kind is None:
            raise CBORDecodeError(f"unknown kind integer {v}")
        return kind
    if isinstance(v, str):
        return v
    raise CBORDecodeError(f"field 11 (kind) must be integer enum or text string, got {type(v).__name__!r}")


def _dec_channel(m: dict[Any, Any], key: int, name: str) -> str:
    """Decode a channel field: integer enum → string, or raw string."""
    if key not in m:
        return ""
    v = m[key]
    if isinstance(v, int):
        ch = _INT_TO_CHANNEL.get(v)
        if ch is None:
            raise CBORDecodeError(f"unknown channel integer {v} for field {key} ({name!r})")
        return ch
    if isinstance(v, str):
        return v
    raise CBORDecodeError(f"field {key} ({name!r}) must be integer enum or text string")


def _get_text(d: dict[Any, Any], key: int, name: str, required: bool = True) -> str | None:
    if key not in d:
        if required:
            raise CBORDecodeError(f"missing required field {key} ({name!r})")
        return None
    v = d[key]
    if not isinstance(v, str):
        raise CBORDecodeError(f"field {key} ({name!r}) must be a text string, got {type(v).__name__!r}")
    return v


def _get_text_list(d: dict[Any, Any], key: int, name: str) -> list[str]:
    if key not in d:
        return []
    v = d[key]
    if not isinstance(v, list):
        raise CBORDecodeError(f"field {key} ({name!r}) must be an array")
    for item in v:
        if not isinstance(item, str):
            raise CBORDecodeError(f"field {key} ({name!r}) must contain only text strings")
    return v


def _get_byte_range(d: dict[Any, Any], key: int, name: str) -> tuple[int, int] | None:
    if key not in d:
        return None
    v = d[key]
    if not isinstance(v, list) or len(v) != 2:
        raise CBORDecodeError(f"field {key} ({name!r}) must be a 2-element array")
    lo, hi = v
    if not isinstance(lo, int) or not isinstance(hi, int):
        raise CBORDecodeError(f"field {key} ({name!r}) elements must be integers")
    return (lo, hi)


def _dec_node(m: dict[Any, Any]) -> ProvenanceNode:
    node_id = _get_text(m, 10, "id")
    assert node_id is not None
    kind = _dec_kind(m)
    name = _get_text(m, 12, "name")
    assert name is not None
    labels_in = LabelSet([Label(n) for n in _get_text_list(m, 13, "labels_in")])
    labels_out = LabelSet([Label(n) for n in _get_text_list(m, 14, "labels_out")])
    markers_in = _get_text_list(m, 15, "markers_in")
    markers_out = _get_text_list(m, 16, "markers_out")
    byte_range = _get_byte_range(m, 17, "byte_range")
    policy_decision = _get_text(m, 18, "policy_decision", required=False)
    metadata: dict[str, Any] = {}
    if 19 in m:
        raw_md = m[19]
        if not isinstance(raw_md, dict):
            raise CBORDecodeError("field 19 (metadata) must be a map")
        metadata = {str(k): v for k, v in raw_md.items()}
    return ProvenanceNode(
        id=node_id,
        kind=kind,
        name=name,
        labels_in=labels_in,
        labels_out=labels_out,
        markers_in=markers_in,
        markers_out=markers_out,
        byte_range=byte_range,
        policy_decision=policy_decision,
        metadata=metadata,
    )


def _dec_edge(m: dict[Any, Any]) -> ProvenanceEdge:
    src = _get_text(m, 20, "from")
    assert src is not None
    dst = _get_text(m, 21, "to")
    assert dst is not None
    labels = LabelSet([Label(n) for n in _get_text_list(m, 22, "labels")])
    channel = _dec_channel(m, 23, "channel")
    byte_range = _get_byte_range(m, 24, "byte_range")
    return ProvenanceEdge(src=src, dst=dst, labels=labels, channel=channel, byte_range=byte_range)


def _dec_label_inherit(m: dict[Any, Any]) -> dict[str, Any]:
    output_bytes = _get_byte_range(m, 30, "output_bytes")
    if output_bytes is None:
        raise CBORDecodeError("label_inheritance entry missing required field 30 (output_bytes)")
    labels = _get_text_list(m, 31, "labels")
    node_id = _get_text(m, 32, "node_id", required=False)
    channel = _dec_channel(m, 33, "channel")
    source_node_id = _get_text(m, 34, "source_node_id", required=False)
    entry: dict[str, Any] = {
        "output_bytes": list(output_bytes),
        "labels": labels,
    }
    if node_id is not None:
        entry["node_id"] = node_id
    if channel:
        entry["channel"] = channel
    if source_node_id is not None:
        entry["source_node_id"] = source_node_id
    return entry


def decode_graph(data: bytes) -> ProvenanceGraph:
    """Decode a CBOR payload produced by :func:`encode_graph`.

    Raises :class:`CBORDecodeError` on any structural or type error, including
    a missing/wrong CBOR tag, unknown schema version, trailing bytes, or
    duplicate map keys.
    """
    if not data:
        raise CBORDecodeError("empty payload")

    top, pos = _decode_value(data, 0)
    if pos != len(data):
        raise CBORDecodeError(f"trailing bytes after CBOR payload ({len(data) - pos} bytes)")

    # Unwrap CBOR tag 80.
    if (
        not isinstance(top, tuple)
        or len(top) != 3
        or top[0] is not _CBOR_TAG_SENTINEL
        or top[1] != CBOR_TAG
    ):
        raise CBORDecodeError(
            f"payload must be CBOR tag {CBOR_TAG}; got {top!r}"
        )
    body = top[2]
    if not isinstance(body, dict):
        raise CBORDecodeError("CBOR tag 80 body must be a map")

    schema_ver = _get_text(body, 1, "schema_version")
    if schema_ver != _SCHEMA_VERSION:
        raise CBORDecodeError(
            f"unsupported schema_version {schema_ver!r}; expected {_SCHEMA_VERSION!r}"
        )

    obj_type = body.get(2)
    if obj_type != OBJECT_TYPE_PROVENANCE_GRAPH:
        raise CBORDecodeError(
            f"unsupported object_type {obj_type!r}; expected {OBJECT_TYPE_PROVENANCE_GRAPH}"
        )

    run_id = _get_text(body, 3, "run_id")
    assert run_id is not None

    raw_nodes = body.get(4, [])
    if not isinstance(raw_nodes, list):
        raise CBORDecodeError("field 4 (nodes) must be an array")
    nodes = [_dec_node(n) for n in raw_nodes]

    raw_edges = body.get(5, [])
    if not isinstance(raw_edges, list):
        raise CBORDecodeError("field 5 (edges) must be an array")
    edges = [_dec_edge(e) for e in raw_edges]

    raw_li = body.get(6, [])
    if not isinstance(raw_li, list):
        raise CBORDecodeError("field 6 (label_inheritance) must be an array")
    label_inheritance = [_dec_label_inherit(li) for li in raw_li]

    return ProvenanceGraph(
        run_id=run_id,
        nodes=nodes,
        edges=edges,
        label_inheritance=label_inheritance,
    )
