"""Content-addressed provenance graph store (on-disk format v1).

This module implements task §74 of ``docs/100_STEPS.md``: a content-
addressed object store for :class:`flowwarden.provenance.graph.ProvenanceGraph`
instances, with an explicit on-disk format and a JSON Schema that
constrains every object written.

Goals
-----
* Determinism. Two semantically equal graphs MUST hash to the same
  content id (``sha256:...``).  We therefore canonicalise the wire
  payload before hashing: nodes are sorted by ``id``; edges are sorted
  by ``(from, to, channel)``; JSON is emitted with ``sort_keys=True``
  and a fixed separator.
* Append-only. ``put`` is idempotent; rewriting an existing object is
  a no-op (and verified to bit-match).
* Schema-validated.  Every object passes through the v1 JSON Schema
  on the way in and on the way out, so corruption surfaces early.
* Pluggable backends.  An abstract :class:`StoreBackend` is exposed;
  the default :class:`FilesystemBackend` writes the v1 layout below.
  In-memory, sqlite, and S3 backends are scoped to step §78.

On-disk layout (format v1)
--------------------------
Given a store rooted at ``<root>``::

    <root>/
        index.json                   # metadata: format/schema versions, count
        objects/<aa>/<bbb...>.json   # one provenance graph per file

where ``<aa>`` is the first two hex chars of the sha256 and ``<bbb...>``
the remaining 62 chars.  The file body is the canonical JSON encoding
described above; its sha256 IS the content id.
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
from abc import ABC, abstractmethod
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Iterator

try:
    import jsonschema  # type: ignore[import-untyped]
    _HAS_JSONSCHEMA = True
except ImportError:  # pragma: no cover - jsonschema is a hard test-time dep
    _HAS_JSONSCHEMA = False

from .graph import ProvenanceEdge, ProvenanceGraph, ProvenanceNode, ByteRangeIndex
from ..labels import Label, LabelSet


__all__ = [
    "ProvenanceStore",
    "StoreBackend",
    "FilesystemBackend",
    "InMemoryBackend",
    "SqliteStore",
    "StoreError",
    "ObjectNotFoundError",
    "SchemaValidationError",
    "ContentMismatchError",
    "DAGInvariantError",
    "SchemaMigrationError",
    "PROVENANCE_GRAPH_SCHEMA_VERSION",
    "PROVENANCE_STORE_FORMAT_VERSION",
    "SQLITE_STORE_SCHEMA_VERSION",
    "ByteRangeIndex",
    "load_schema",
    "canonical_object",
    "object_cid",
    "validate_invariants",
]


PROVENANCE_GRAPH_SCHEMA_VERSION = "1.0"
"""Schema version for individual provenance-graph objects."""

PROVENANCE_STORE_FORMAT_VERSION = "1.0"
"""On-disk store layout version (separate from the per-object schema)."""

SQLITE_STORE_SCHEMA_VERSION = 1
"""Current SQLite store schema version (integer). v0 = no metadata table; v1 = with metadata + blob_format column."""

_SCHEMA_PATH = (
    Path(__file__).resolve().parent / "schemas" / "provenance-graph-v1.schema.json"
)


class StoreError(Exception):
    """Base class for all provenance-store errors."""


class ObjectNotFoundError(StoreError, KeyError):
    """Raised when ``get`` / ``read`` is called with an unknown content id."""


class SchemaValidationError(StoreError, ValueError):
    """Raised when an object fails the v1 JSON Schema."""


class ContentMismatchError(StoreError, ValueError):
    """Raised when a stored object's bytes do not match its content id.

    This is a corruption indicator — either the disk was tampered with
    or a buggy writer skipped canonicalisation.
    """


class DAGInvariantError(StoreError, ValueError):
    """Raised when a :class:`ProvenanceGraph` violates a write-time invariant.

    This implements task §82 of ``docs/100_STEPS.md``. The store
    enforces, before persisting a graph, that:

    1. Every edge endpoint refers to a declared node (no dangling
       ``from`` / ``to``).
    2. Node ids are unique.
    3. The directed graph induced by the edges is **acyclic** — i.e.
       a Kahn-style topological sort completes with no nodes left.
    4. Every label appearing in a node's ``labels_in`` is present in
       the ``labels_out`` of at least one *direct predecessor* (i.e.
       the label was actually carried in by an edge from an upstream
       producer).  Pure inputs (nodes with ``kind == "input"``) and
       any node with no predecessors are exempt — they are sources of
       label flow rather than consumers of it.
    5. Every ``byte_range`` is well-formed (``lo ≥ 0`` and ``lo ≤ hi``).
       Edge ``byte_range`` values must additionally fall within the
       ``byte_range`` of their destination node when the destination
       node declares one.

    The error message names the offending node / edge / cycle so a
    caller can fix the producer that emitted the malformed graph.
    """


class SchemaMigrationError(StoreError, RuntimeError):
    """Raised when a :class:`SqliteStore` migration cannot proceed.

    This can happen when the on-disk schema version is *newer* than the
    current library version (which would require a downgrade, not an
    upgrade) or when the database is in an inconsistent state.
    """


# ByteRangeIndex is defined in graph.py and re-exported from this module.
# The generic, test-compatible implementation lives there.


def load_schema() -> dict[str, Any]:
    """Return the parsed v1 JSON Schema as a dict."""
    with _SCHEMA_PATH.open("r", encoding="utf-8") as fh:
        return json.load(fh)


_SCHEMA_CACHE: dict[str, Any] | None = None


def _schema() -> dict[str, Any]:
    global _SCHEMA_CACHE
    if _SCHEMA_CACHE is None:
        _SCHEMA_CACHE = load_schema()
    return _SCHEMA_CACHE


def _validate(obj: dict[str, Any]) -> None:
    if not _HAS_JSONSCHEMA:
        # Fail loudly: we documented schema validation as part of the
        # store contract.  The dependency is in pyproject; if it is
        # absent we want users to know rather than silently degrade.
        raise SchemaValidationError(
            "jsonschema is required to use ProvenanceStore; install flowwarden[full]"
        )
    try:
        jsonschema.validate(instance=obj, schema=_schema())
    except jsonschema.ValidationError as exc:  # type: ignore[attr-defined]
        raise SchemaValidationError(
            f"provenance object failed v1 schema: {exc.message}"
        ) from exc


def canonical_object(graph: ProvenanceGraph) -> dict[str, Any]:
    """Return the canonical, schema-conformant dict for ``graph``.

    Canonicalisation rules:

    * Nodes are sorted by ``id`` (lexicographic).
    * Edges are sorted by ``(from, to, channel)``.
    * Label name lists are sorted and de-duplicated.
    * Empty optional fields are emitted as the schema's natural empty
      value (``[]`` for arrays, ``null`` for ``byte_range`` /
      ``policy_decision``).

    The intent is that two semantically-equal graphs always produce
    byte-identical JSON, so their content ids match.
    """
    nodes_json: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for n in sorted(graph.nodes, key=lambda x: x.id):
        if n.id in seen_ids:
            raise StoreError(f"duplicate node id while canonicalising: {n.id!r}")
        seen_ids.add(n.id)
        nodes_json.append(
            {
                "id": n.id,
                "kind": n.kind,
                "name": n.name,
                "labels_in": sorted({l.name for l in n.labels_in}),
                "labels_out": sorted({l.name for l in n.labels_out}),
                "markers_in": list(n.markers_in),
                "markers_out": list(n.markers_out),
                "byte_range": list(n.byte_range) if n.byte_range else None,
                "policy_decision": n.policy_decision,
                "metadata": dict(n.metadata),
            }
        )

    edges_json: list[dict[str, Any]] = []
    for e in sorted(
        graph.edges,
        key=lambda x: (x.src, x.dst, x.channel, x.byte_range or (-1, -1)),
    ):
        edge_obj: dict[str, Any] = {
            "from": e.src,
            "to": e.dst,
            "labels": sorted({l.name for l in e.labels}),
            "channel": e.channel,
        }
        # Only emit ``byte_range`` when set.  Absent edges produce the
        # exact same canonical bytes (and therefore the same CID) as
        # before step §76, so existing on-disk graphs keep round-
        # tripping.
        if e.byte_range is not None:
            edge_obj["byte_range"] = list(e.byte_range)
        edges_json.append(edge_obj)

    return {
        "schema_version": PROVENANCE_GRAPH_SCHEMA_VERSION,
        "object_type": "flowwarden.provenance.graph",
        "run_id": graph.run_id,
        "nodes": nodes_json,
        "edges": edges_json,
        "label_inheritance": list(graph.label_inheritance),
    }


def _canonical_bytes(obj: dict[str, Any]) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def object_cid(obj: dict[str, Any]) -> str:
    """Content id (``sha256:hex``) for an already-canonical object dict."""
    return "sha256:" + hashlib.sha256(_canonical_bytes(obj)).hexdigest()


# ---------------------------------------------------------------------------
# DAG invariants (task §75)
# ---------------------------------------------------------------------------


def _topological_order(
    node_ids: list[str], edges: list[tuple[str, str]]
) -> list[str]:
    """Return a Kahn topological order, or raise :class:`DAGInvariantError`.

    The algorithm is intentionally explicit (no third-party deps) and
    runs in O(V + E).  On a cycle, it raises with the set of nodes
    that could not be ordered, which a caller can use to report the
    cycle's strongly-connected component.
    """
    indeg: dict[str, int] = {nid: 0 for nid in node_ids}
    succ: dict[str, list[str]] = {nid: [] for nid in node_ids}
    for src, dst in edges:
        # Endpoint existence is checked by the caller; defend anyway.
        if src not in indeg or dst not in indeg:
            raise DAGInvariantError(
                f"edge {src!r} -> {dst!r} references unknown node"
            )
        indeg[dst] += 1
        succ[src].append(dst)

    # Use a deterministic order so error messages are stable across runs.
    ready = sorted(nid for nid, d in indeg.items() if d == 0)
    out: list[str] = []
    while ready:
        nid = ready.pop(0)
        out.append(nid)
        next_ready: list[str] = []
        for s in succ[nid]:
            indeg[s] -= 1
            if indeg[s] == 0:
                next_ready.append(s)
        # Keep the worklist sorted for determinism.
        if next_ready:
            ready = sorted(ready + next_ready)
    if len(out) != len(node_ids):
        unresolved = sorted(set(node_ids) - set(out))
        raise DAGInvariantError(
            "provenance graph contains a cycle; nodes participating in or "
            f"reachable from the cycle: {unresolved}"
        )
    return out


def validate_invariants(graph: ProvenanceGraph) -> None:
    """Enforce write-time DAG invariants on ``graph``.

    See :class:`DAGInvariantError` for the exact contract.  This is
    invoked automatically by :meth:`ProvenanceStore.put` and is also
    exposed as a standalone helper for callers that want to validate a
    graph without persisting it.
    """
    # 1. Unique node ids.
    seen: set[str] = set()
    for n in graph.nodes:
        if n.id in seen:
            raise DAGInvariantError(f"duplicate node id {n.id!r}")
        seen.add(n.id)

    node_ids = [n.id for n in graph.nodes]
    node_index = {n.id: n for n in graph.nodes}

    # 2. Every edge endpoint resolves to a declared node.
    edge_pairs: list[tuple[str, str]] = []
    for e in graph.edges:
        if e.src not in node_index:
            raise DAGInvariantError(
                f"edge references unknown source node {e.src!r}"
            )
        if e.dst not in node_index:
            raise DAGInvariantError(
                f"edge references unknown destination node {e.dst!r}"
            )
        edge_pairs.append((e.src, e.dst))

    # 3. Acyclicity — Kahn topo sort.
    _topological_order(node_ids, edge_pairs)

    # 4. Every labels_in is present in some predecessor's labels_out.
    #    Predecessors are direct upstream nodes via the edge set; this
    #    is the natural "the label arrived here from an upstream
    #    producer" reading of the spec.
    preds_of: dict[str, list[str]] = {nid: [] for nid in node_ids}
    for src, dst in edge_pairs:
        preds_of[dst].append(src)

    for n in graph.nodes:
        if not n.labels_in:
            continue
        preds = preds_of.get(n.id, [])
        if not preds:
            # No upstream edges but the node consumes labels.  That's
            # only legal for declared sources (``kind == "input"``);
            # any other consumer is malformed because its labels could
            # not have flowed in from anywhere.
            if n.kind == "input":
                continue
            missing = sorted({lbl.name for lbl in n.labels_in})
            raise DAGInvariantError(
                f"node {n.id!r} (kind={n.kind!r}) declares labels_in "
                f"{missing!r} but has no incoming edges; labels_in must "
                "flow from an upstream node's labels_out"
            )
        upstream_out: set[str] = set()
        for p in preds:
            upstream_out.update(lbl.name for lbl in node_index[p].labels_out)
        missing = sorted(
            {lbl.name for lbl in n.labels_in} - upstream_out
        )
        if missing:
            raise DAGInvariantError(
                f"node {n.id!r} declares labels_in {missing!r} not "
                f"produced by any direct predecessor "
                f"({sorted(preds)!r}); each labels_in name must appear "
                "in some predecessor's labels_out"
            )

    # 5. Every byte_range is well-formed: lo ≥ 0 and lo ≤ hi.
    #    Edge byte_ranges must additionally be in-bounds for their
    #    destination node's byte_range when the destination node
    #    declares one.
    for n in graph.nodes:
        if n.byte_range is None:
            continue
        lo, hi = n.byte_range
        if lo < 0:
            raise DAGInvariantError(
                f"node {n.id!r} has byte_range with negative lo={lo}"
            )
        if hi < lo:
            raise DAGInvariantError(
                f"node {n.id!r} has byte_range where hi={hi} < lo={lo}"
            )

    for e in graph.edges:
        if e.byte_range is None:
            continue
        elo, ehi = e.byte_range
        if elo < 0:
            raise DAGInvariantError(
                f"edge {e.src!r}->{e.dst!r} has byte_range with negative lo={elo}"
            )
        if ehi < elo:
            raise DAGInvariantError(
                f"edge {e.src!r}->{e.dst!r} has byte_range where hi={ehi} < lo={elo}"
            )
        # If the destination node declares a byte_range, the edge's
        # range must fall entirely within it.
        dst_node = node_index.get(e.dst)
        if dst_node is not None and dst_node.byte_range is not None:
            nlo, nhi = dst_node.byte_range
            if elo < nlo or ehi > nhi:
                raise DAGInvariantError(
                    f"edge {e.src!r}->{e.dst!r} byte_range [{elo}, {ehi}) "
                    f"is out of bounds for destination node {e.dst!r} "
                    f"byte_range [{nlo}, {nhi})"
                )


def _graph_from_obj(obj: dict[str, Any]) -> ProvenanceGraph:
    """Inverse of :func:`canonical_object`."""
    g = ProvenanceGraph(run_id=obj["run_id"])
    for n in obj["nodes"]:
        br = n.get("byte_range")
        g.add_node(
            ProvenanceNode(
                id=n["id"],
                kind=n["kind"],
                name=n["name"],
                labels_in=LabelSet({Label(name=x) for x in n.get("labels_in", [])}),
                labels_out=LabelSet({Label(name=x) for x in n.get("labels_out", [])}),
                markers_in=list(n.get("markers_in", [])),
                markers_out=list(n.get("markers_out", [])),
                byte_range=tuple(br) if br else None,  # type: ignore[arg-type]
                policy_decision=n.get("policy_decision"),
                metadata=dict(n.get("metadata", {})),
            )
        )
    for e in obj["edges"]:
        ebr = e.get("byte_range")
        g.add_edge(
            ProvenanceEdge(
                src=e["from"],
                dst=e["to"],
                labels=LabelSet({Label(name=x) for x in e.get("labels", [])}),
                channel=e.get("channel", ""),
                byte_range=tuple(ebr) if ebr else None,  # type: ignore[arg-type]
            )
        )
    g.label_inheritance = list(obj.get("label_inheritance", []))
    return g


# ---------------------------------------------------------------------------
# Backends
# ---------------------------------------------------------------------------


class StoreBackend(ABC):
    """Abstract storage backend.

    Implementations only need to handle raw bytes keyed by content id;
    schema validation and canonicalisation live in
    :class:`ProvenanceStore` so every backend gets the same guarantees.
    """

    @abstractmethod
    def has(self, cid: str) -> bool: ...

    @abstractmethod
    def read(self, cid: str) -> bytes: ...

    @abstractmethod
    def write(self, cid: str, data: bytes) -> None: ...

    @abstractmethod
    def cids(self) -> Iterator[str]: ...


@dataclass
class InMemoryBackend(StoreBackend):
    """Simple dict-backed backend, useful for tests."""

    _data: dict[str, bytes]

    def __init__(self) -> None:
        self._data = {}

    def has(self, cid: str) -> bool:
        return cid in self._data

    def read(self, cid: str) -> bytes:
        try:
            return self._data[cid]
        except KeyError as exc:
            raise ObjectNotFoundError(cid) from exc

    def write(self, cid: str, data: bytes) -> None:
        existing = self._data.get(cid)
        if existing is not None and existing != data:  # pragma: no cover - guard
            raise ContentMismatchError(cid)
        self._data[cid] = data

    def cids(self) -> Iterator[str]:
        return iter(sorted(self._data))


class FilesystemBackend(StoreBackend):
    """Default backend implementing on-disk format v1.

    Layout::

        <root>/index.json
        <root>/objects/<aa>/<rest>.json

    The ``index.json`` file pins the format version and is rewritten on
    each ``write``; the per-object files are content-addressed and
    therefore immutable once written.
    """

    def __init__(self, root: str | os.PathLike[str]) -> None:
        self.root = Path(root)
        self.objects_dir = self.root / "objects"
        self.index_path = self.root / "index.json"
        self.objects_dir.mkdir(parents=True, exist_ok=True)
        if not self.index_path.exists():
            self._write_index(count=0)

    def _path_for(self, cid: str) -> Path:
        if not cid.startswith("sha256:"):
            raise StoreError(f"unsupported cid algorithm: {cid!r}")
        hexd = cid.split(":", 1)[1]
        if len(hexd) != 64 or any(c not in "0123456789abcdef" for c in hexd):
            raise StoreError(f"malformed sha256 cid: {cid!r}")
        return self.objects_dir / hexd[:2] / f"{hexd[2:]}.json"

    def has(self, cid: str) -> bool:
        return self._path_for(cid).exists()

    def read(self, cid: str) -> bytes:
        p = self._path_for(cid)
        if not p.exists():
            raise ObjectNotFoundError(cid)
        return p.read_bytes()

    def write(self, cid: str, data: bytes) -> None:
        p = self._path_for(cid)
        p.parent.mkdir(parents=True, exist_ok=True)
        if p.exists():
            if p.read_bytes() != data:
                raise ContentMismatchError(cid)
            return
        # Atomic write: tmp + rename to avoid torn files on crash.
        tmp = p.with_suffix(p.suffix + ".tmp")
        tmp.write_bytes(data)
        os.replace(tmp, p)
        self._write_index(count=sum(1 for _ in self.cids()))

    def cids(self) -> Iterator[str]:
        if not self.objects_dir.exists():
            return
        for shard in sorted(self.objects_dir.iterdir()):
            if not shard.is_dir() or len(shard.name) != 2:
                continue
            for obj in sorted(shard.iterdir()):
                if obj.suffix == ".json" and len(obj.stem) == 62:
                    yield "sha256:" + shard.name + obj.stem

    def _write_index(self, count: int) -> None:
        index = {
            "format_version": PROVENANCE_STORE_FORMAT_VERSION,
            "schema_version": PROVENANCE_GRAPH_SCHEMA_VERSION,
            "object_type": "flowwarden.provenance.graph",
            "count": count,
        }
        tmp = self.index_path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(index, sort_keys=True, indent=2), encoding="utf-8")
        os.replace(tmp, self.index_path)


# ---------------------------------------------------------------------------
# SQLite backend
# ---------------------------------------------------------------------------

# SQLite schema DDL, keyed by schema version.
#
# v0 (legacy): single "objects" table with no metadata table and no
#   blob_format column.  This is what a store created by an older version
#   of flowwarden looks like.
#
# v1 (current): adds a "store_metadata" key/value table and a
#   "blob_format" column on "objects" (always "json" for now; reserved for
#   future CBOR encoding).  The "store_metadata" table carries the schema
#   version so ``SqliteStore`` can detect and migrate v0 databases.

_SQLITE_DDL_V0 = """
CREATE TABLE IF NOT EXISTS objects (
    cid  TEXT PRIMARY KEY,
    data BLOB NOT NULL
);
"""

_SQLITE_DDL_V1_METADATA = """
CREATE TABLE IF NOT EXISTS store_metadata (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""

_SQLITE_DDL_V1_BLOB_FORMAT = """
ALTER TABLE objects ADD COLUMN blob_format TEXT NOT NULL DEFAULT 'json';
"""


class SqliteStore(StoreBackend):
    """SQLite-backed provenance object store.

    This backend stores each canonical provenance-graph JSON blob as a
    row in a SQLite ``objects`` table, keyed by the ``sha256:hex`` CID.
    It is suitable for single-node deployments that want ACID guarantees
    and a single-file store rather than the directory tree of
    :class:`FilesystemBackend`.

    Schema versioning
    -----------------
    The on-disk schema is versioned via the ``store_metadata`` table (v1+).
    Older databases (v0) have no metadata table.  Call :meth:`migrate` to
    upgrade a v0 database to v1 in-place.

    Parameters
    ----------
    path:
        Path to the SQLite file.  Use ``":memory:"`` for an ephemeral
        in-process database (tests and dev tooling).
    auto_migrate:
        If ``True`` (default), :meth:`migrate` is called automatically
        on open so callers never interact with an old-format database.
        Set to ``False`` to detect the version before deciding whether
        to migrate.
    """

    def __init__(
        self,
        path: str | os.PathLike[str] = ":memory:",
        *,
        auto_migrate: bool = True,
    ) -> None:
        self.path = str(path)
        self._conn = sqlite3.connect(self.path, isolation_level=None)
        self._conn.execute("PRAGMA journal_mode=WAL")
        # Ensure at minimum the v0 table exists.
        self._conn.execute(_SQLITE_DDL_V0)
        self._conn.commit()
        if auto_migrate:
            self.migrate()

    # -- schema introspection -----------------------------------------------

    def schema_version(self) -> int:
        """Return the current on-disk schema version (0 or 1)."""
        tables = {
            row[0]
            for row in self._conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )
        }
        if "store_metadata" not in tables:
            return 0
        row = self._conn.execute(
            "SELECT value FROM store_metadata WHERE key='schema_version'"
        ).fetchone()
        if row is None:
            return 0
        return int(row[0])

    # -- migration ----------------------------------------------------------

    def migrate(self) -> None:
        """Upgrade the on-disk schema to :data:`SQLITE_STORE_SCHEMA_VERSION`.

        Migration is idempotent: calling it on an already-current database
        is a no-op.

        Migration steps
        ---------------
        v0 → v1:
            1.  Create the ``store_metadata`` table.
            2.  Add the ``blob_format`` column to ``objects`` (default
                ``'json'``).
            3.  Insert ``schema_version = '1'`` into ``store_metadata``.

        Raises
        ------
        SchemaMigrationError
            If the on-disk version is *newer* than
            :data:`SQLITE_STORE_SCHEMA_VERSION` (i.e. the database was
            written by a newer version of flowwarden) or if the database is
            in an inconsistent state.
        """
        current = self.schema_version()
        if current > SQLITE_STORE_SCHEMA_VERSION:
            raise SchemaMigrationError(
                f"on-disk SqliteStore schema version {current} is newer than "
                f"this library's maximum supported version "
                f"{SQLITE_STORE_SCHEMA_VERSION}; upgrade flowwarden to open "
                "this database"
            )
        if current == SQLITE_STORE_SCHEMA_VERSION:
            return  # already current, nothing to do

        # v0 → v1
        if current < 1:
            self._migrate_v0_to_v1()

    def _migrate_v0_to_v1(self) -> None:
        """Perform the v0 → v1 in-place migration inside a transaction."""
        with self._conn:
            # 1. Create the metadata table.
            self._conn.execute(_SQLITE_DDL_V1_METADATA)
            # 2. Add blob_format column if not already present.
            cols = {
                row[1]
                for row in self._conn.execute("PRAGMA table_info(objects)")
            }
            if "blob_format" not in cols:
                self._conn.execute(_SQLITE_DDL_V1_BLOB_FORMAT)
            # 3. Record the new schema version.
            self._conn.execute(
                "INSERT OR REPLACE INTO store_metadata (key, value) "
                "VALUES ('schema_version', ?)",
                (str(SQLITE_STORE_SCHEMA_VERSION),),
            )
            self._conn.execute(
                "INSERT OR REPLACE INTO store_metadata (key, value) "
                "VALUES ('object_type', 'flowwarden.provenance.graph')",
            )
            self._conn.execute(
                "INSERT OR REPLACE INTO store_metadata (key, value) "
                "VALUES ('provenance_graph_schema_version', ?)",
                (PROVENANCE_GRAPH_SCHEMA_VERSION,),
            )

    # -- StoreBackend interface ---------------------------------------------

    def has(self, cid: str) -> bool:
        row = self._conn.execute(
            "SELECT 1 FROM objects WHERE cid = ?", (cid,)
        ).fetchone()
        return row is not None

    def read(self, cid: str) -> bytes:
        row = self._conn.execute(
            "SELECT data FROM objects WHERE cid = ?", (cid,)
        ).fetchone()
        if row is None:
            raise ObjectNotFoundError(cid)
        data = row[0]
        return data if isinstance(data, bytes) else data.encode("utf-8")

    def write(self, cid: str, data: bytes) -> None:
        existing = self._conn.execute(
            "SELECT data FROM objects WHERE cid = ?", (cid,)
        ).fetchone()
        if existing is not None:
            stored = existing[0]
            if isinstance(stored, str):
                stored = stored.encode("utf-8")
            if stored != data:
                raise ContentMismatchError(
                    f"stored object for {cid!r} does not match new bytes"
                )
            return
        # Detect blob_format column presence (v1 vs v0).
        cols = {
            row[1]
            for row in self._conn.execute("PRAGMA table_info(objects)")
        }
        if "blob_format" in cols:
            self._conn.execute(
                "INSERT INTO objects (cid, data, blob_format) VALUES (?, ?, 'json')",
                (cid, data),
            )
        else:
            self._conn.execute(
                "INSERT INTO objects (cid, data) VALUES (?, ?)",
                (cid, data),
            )

    def cids(self) -> Iterator[str]:
        rows = self._conn.execute("SELECT cid FROM objects ORDER BY cid").fetchall()
        return iter(row[0] for row in rows)

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        self._conn.close()

    def __enter__(self) -> "SqliteStore":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


# ---------------------------------------------------------------------------
# High-level store
# ---------------------------------------------------------------------------
class ProvenanceStore:
    """Content-addressed store of :class:`ProvenanceGraph` objects.

    Examples
    --------
    >>> from flowwarden.provenance.store import ProvenanceStore  # doctest: +SKIP
    >>> store = ProvenanceStore.in_memory()                       # doctest: +SKIP
    >>> cid = store.put(graph)                                    # doctest: +SKIP
    >>> graph2 = store.get(cid)                                   # doctest: +SKIP
    """

    def __init__(self, backend: StoreBackend) -> None:
        self.backend = backend

    # -- factory helpers ----------------------------------------------------

    @classmethod
    def open(cls, root: str | os.PathLike[str]) -> "ProvenanceStore":
        """Open (or create) an on-disk store rooted at ``root``."""
        return cls(FilesystemBackend(root))

    @classmethod
    def open_sqlite(
        cls,
        path: str | os.PathLike[str] = ":memory:",
        *,
        auto_migrate: bool = True,
    ) -> "ProvenanceStore":
        """Open (or create) a SQLite-backed store at ``path``.

        Parameters
        ----------
        path:
            Path to the SQLite file.  Defaults to ``":memory:"`` for
            ephemeral use.
        auto_migrate:
            Passed through to :class:`SqliteStore`; if ``True`` (the
            default), the database is automatically migrated to the
            current schema on open.
        """
        return cls(SqliteStore(path, auto_migrate=auto_migrate))

    @classmethod
    def in_memory(cls) -> "ProvenanceStore":
        """Construct an ephemeral in-memory store (test/dev convenience)."""
        return cls(InMemoryBackend())

    # -- core API -----------------------------------------------------------

    def put(self, graph: ProvenanceGraph) -> str:
        """Canonicalise, validate, persist; return the content id.

        Idempotent: storing an equal graph twice is a no-op and returns
        the same content id.

        Raises
        ------
        DAGInvariantError
            If ``graph`` is not a DAG, has dangling edge endpoints, or
            declares a ``labels_in`` that no upstream node produces
            (see task §75 of ``docs/100_STEPS.md``).
        SchemaValidationError
            If the canonicalised object fails the v1 JSON Schema.
        """
        # §75: DAG invariants are enforced *before* schema validation
        # so callers get a more actionable error than a generic schema
        # failure when the graph is structurally malformed.
        validate_invariants(graph)
        obj = canonical_object(graph)
        _validate(obj)
        data = _canonical_bytes(obj)
        cid = "sha256:" + hashlib.sha256(data).hexdigest()
        self.backend.write(cid, data)
        return cid

    def get(self, cid: str) -> ProvenanceGraph:
        """Load and re-validate a graph by its content id."""
        data = self.backend.read(cid)
        # Verify the bytes actually hash to the cid we were asked for.
        actual = "sha256:" + hashlib.sha256(data).hexdigest()
        if actual != cid:
            raise ContentMismatchError(
                f"stored object hashes to {actual} but was indexed under {cid}"
            )
        obj = json.loads(data.decode("utf-8"))
        _validate(obj)
        return _graph_from_obj(obj)

    def has(self, cid: str) -> bool:
        return self.backend.has(cid)

    def __contains__(self, cid: object) -> bool:
        return isinstance(cid, str) and self.has(cid)

    def cids(self) -> list[str]:
        return list(self.backend.cids())

    def __len__(self) -> int:
        return sum(1 for _ in self.backend.cids())

    def __iter__(self) -> Iterator[str]:
        return iter(self.backend.cids())

    def query_by_label(self, label: "str | Label") -> list[tuple[str, ProvenanceNode]]:
        """Return all nodes (across all stored graphs) that carry *label*.

        A node "carries" a label when *label* appears in either
        ``node.labels_in`` or ``node.labels_out``.

        Parameters
        ----------
        label:
            Either a :class:`~flowwarden.labels.Label` instance or a plain
            label name string.  String lookup is by name (``Label.name``
            equality).

        Returns
        -------
        list[tuple[str, ProvenanceNode]]
            Ordered pairs of ``(content_id, node)`` — one entry per matching
            node across all graphs in the store.  The order follows
            :meth:`cids` iteration order, then node order within each graph.
        """
        if isinstance(label, str):
            target_name: str = label
        else:
            target_name = label.name

        results: list[tuple[str, ProvenanceNode]] = []
        for cid in self.backend.cids():
            graph = self.get(cid)
            for node in graph.nodes:
                names = {lbl.name for lbl in node.labels_in} | {
                    lbl.name for lbl in node.labels_out
                }
                if target_name in names:
                    results.append((cid, node))
        return results
