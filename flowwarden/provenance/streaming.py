"""Streaming provenance event ingestion (step §88).

Provenance events (node added, edge added, label inheritance recorded) are
emitted incrementally to a JSONL stream as an agent run progresses, so
long-running agents do not OOM the store while still allowing a complete
provenance graph to be reconstructed offline.

Wire format
-----------
Each line in the stream is a JSON object terminated by ``\\n``.  Every event
carries a ``schema_version``, an ``event`` discriminator, and a ``run_id``::

    {"schema_version":"1.0","event":"run_start","run_id":"abc","ts":"2026-..."}
    {"schema_version":"1.0","event":"node_added","run_id":"abc","node":{...}}
    {"schema_version":"1.0","event":"edge_added","run_id":"abc","edge":{...}}
    {"schema_version":"1.0","event":"label_inheritance_added","run_id":"abc","entry":{...}}
    {"schema_version":"1.0","event":"run_end","run_id":"abc","ts":"2026-..."}

The ``ts`` field uses ISO-8601 UTC (``datetime.utcnow().isoformat() + "Z"``).

Usage — writer
--------------
.. code:: python

    from flowwarden.provenance.streaming import StreamingProvenanceWriter

    with open("run.jsonl", "w") as fh:
        writer = StreamingProvenanceWriter(fh, run_id="abc")
        with flowwarden.runtime.install(policy, streaming_writer=writer) as run:
            result = run.invoke_tool(spec, args, kwargs)

Usage — reader
--------------
.. code:: python

    from flowwarden.provenance.streaming import StreamingProvenanceReader

    with open("run.jsonl") as fh:
        reader = StreamingProvenanceReader(fh)
        graph = reader.reconstruct_graph()
"""
from __future__ import annotations

import io
import json
import threading
from datetime import datetime, timezone
from typing import Any, IO, Iterator

from .graph import ProvenanceEdge, ProvenanceGraph, ProvenanceNode
from ..labels import Label, LabelSet


__all__ = [
    "STREAMING_SCHEMA_VERSION",
    "StreamingProvenanceWriter",
    "StreamingProvenanceReader",
    "StreamingEvent",
    "IncompleteStreamError",
]

STREAMING_SCHEMA_VERSION = "1.0"
"""Wire-format schema version for streaming provenance events."""


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


# ---------------------------------------------------------------------------
# Typed event helpers
# ---------------------------------------------------------------------------


class StreamingEvent:
    """Namespace for factory helpers that build canonical event dicts."""

    @staticmethod
    def run_start(run_id: str) -> dict[str, Any]:
        return {
            "schema_version": STREAMING_SCHEMA_VERSION,
            "event": "run_start",
            "run_id": run_id,
            "ts": _utc_now(),
        }

    @staticmethod
    def node_added(run_id: str, node: ProvenanceNode) -> dict[str, Any]:
        return {
            "schema_version": STREAMING_SCHEMA_VERSION,
            "event": "node_added",
            "run_id": run_id,
            "node": node.to_json(),
        }

    @staticmethod
    def edge_added(run_id: str, edge: ProvenanceEdge) -> dict[str, Any]:
        return {
            "schema_version": STREAMING_SCHEMA_VERSION,
            "event": "edge_added",
            "run_id": run_id,
            "edge": edge.to_json(),
        }

    @staticmethod
    def label_inheritance_added(run_id: str, entry: dict[str, Any]) -> dict[str, Any]:
        return {
            "schema_version": STREAMING_SCHEMA_VERSION,
            "event": "label_inheritance_added",
            "run_id": run_id,
            "entry": entry,
        }

    @staticmethod
    def run_end(run_id: str) -> dict[str, Any]:
        return {
            "schema_version": STREAMING_SCHEMA_VERSION,
            "event": "run_end",
            "run_id": run_id,
            "ts": _utc_now(),
        }


# ---------------------------------------------------------------------------
# Writer
# ---------------------------------------------------------------------------


class StreamingProvenanceWriter:
    """Write provenance events incrementally to a JSONL stream.

    Each call to :meth:`emit_node`, :meth:`emit_edge`, or
    :meth:`emit_label_inheritance` immediately writes and flushes one
    JSON line to the underlying stream so downstream readers see events
    as they happen.

    The writer is **thread-safe**: a :class:`threading.Lock` serialises
    every write, matching the concurrency guarantees of
    :class:`flowwarden.runtime.AgentRun`.

    Parameters
    ----------
    stream:
        Any writable text stream (``io.TextIOBase``).  Pass a file opened
        with ``open(path, "w")``, a ``io.StringIO`` for testing, or any
        other writable.
    run_id:
        The ``run_id`` stamped on every event.  Must match the
        ``AgentRun.run_id`` when used with ``AgentRun``.
    """

    def __init__(self, stream: IO[str], run_id: str) -> None:
        self._stream = stream
        self._run_id = run_id
        self._lock = threading.Lock()
        self._started = False
        self._ended = False

    @property
    def run_id(self) -> str:
        return self._run_id

    def _write(self, event: dict[str, Any]) -> None:
        line = json.dumps(event, separators=(",", ":")) + "\n"
        with self._lock:
            self._stream.write(line)
            # Flush so consumers see the event without waiting for the
            # buffer to fill.
            if hasattr(self._stream, "flush"):
                self._stream.flush()

    def emit_run_start(self) -> None:
        """Emit a ``run_start`` lifecycle event (idempotent)."""
        if not self._started:
            self._started = True
            self._write(StreamingEvent.run_start(self._run_id))

    def emit_run_end(self) -> None:
        """Emit a ``run_end`` lifecycle event (idempotent)."""
        if not self._ended:
            self._ended = True
            self._write(StreamingEvent.run_end(self._run_id))

    def emit_node(self, node: ProvenanceNode) -> None:
        """Emit a ``node_added`` event for *node*."""
        self._write(StreamingEvent.node_added(self._run_id, node))

    def emit_edge(self, edge: ProvenanceEdge) -> None:
        """Emit an ``edge_added`` event for *edge*."""
        self._write(StreamingEvent.edge_added(self._run_id, edge))

    def emit_label_inheritance(self, entry: dict[str, Any]) -> None:
        """Emit a ``label_inheritance_added`` event for *entry*."""
        self._write(StreamingEvent.label_inheritance_added(self._run_id, entry))


# ---------------------------------------------------------------------------
# Reader
# ---------------------------------------------------------------------------


class IncompleteStreamError(ValueError):
    """Raised when a stream has no ``run_start`` event or is otherwise unreadable."""


class StreamingProvenanceReader:
    """Read a JSONL provenance stream and reconstruct a :class:`ProvenanceGraph`.

    Parameters
    ----------
    stream:
        Any readable text stream.  May or may not have a ``run_end`` event;
        the reader tolerates partial streams (e.g. after an agent crash).

    Raises
    ------
    :class:`IncompleteStreamError`
        If the stream contains no ``run_start`` event (i.e. is not a valid
        provenance JSONL stream).
    """

    def __init__(self, stream: IO[str]) -> None:
        self._stream = stream

    def _iter_events(self) -> Iterator[dict[str, Any]]:
        for lineno, raw in enumerate(self._stream, 1):
            raw = raw.strip()
            if not raw:
                continue
            try:
                yield json.loads(raw)
            except json.JSONDecodeError as exc:
                raise ValueError(
                    f"streaming provenance stream: malformed JSON on line {lineno}: {exc}"
                ) from exc

    def reconstruct_graph(self) -> ProvenanceGraph:
        """Replay all events and return the reconstructed :class:`ProvenanceGraph`.

        The method is safe to call on partial streams (missing ``run_end``).
        Node duplicates (same ``id``) are silently deduplicated — this can
        happen when a writer re-emits run_start events for idempotency.
        Edges referencing unknown node ids are kept (the graph invariant
        validator ``validate_invariants`` can be called separately by the
        caller if strict validation is needed).
        """
        run_id: str | None = None
        nodes: dict[str, ProvenanceNode] = {}
        edges: list[ProvenanceEdge] = []
        label_inheritance: list[dict[str, Any]] = []

        for event in self._iter_events():
            ev_type = event.get("event")

            if ev_type == "run_start":
                if run_id is None:
                    run_id = event.get("run_id", "")

            elif ev_type == "node_added":
                nd = event.get("node", {})
                node_id = str(nd.get("id", ""))
                if node_id and node_id not in nodes:
                    labels_in = LabelSet(
                        Label(name=n) for n in nd.get("labels_in", [])
                    )
                    labels_out = LabelSet(
                        Label(name=n) for n in nd.get("labels_out", [])
                    )
                    br_raw = nd.get("byte_range")
                    byte_range: tuple[int, int] | None = (
                        (int(br_raw[0]), int(br_raw[1])) if br_raw is not None else None
                    )
                    nodes[node_id] = ProvenanceNode(
                        id=node_id,
                        kind=str(nd.get("kind", "")),
                        name=str(nd.get("name", "")),
                        labels_in=labels_in,
                        labels_out=labels_out,
                        markers_in=list(nd.get("markers_in", [])),
                        markers_out=list(nd.get("markers_out", [])),
                        byte_range=byte_range,
                        policy_decision=nd.get("policy_decision"),
                        metadata=dict(nd.get("metadata") or {}),
                    )

            elif ev_type == "edge_added":
                ed = event.get("edge", {})
                labels = LabelSet(Label(name=n) for n in ed.get("labels", []))
                src = str(ed.get("from") or ed.get("src", ""))
                dst = str(ed.get("to") or ed.get("dst", ""))
                edges.append(
                    ProvenanceEdge(
                        src=src,
                        dst=dst,
                        labels=labels,
                        channel=str(ed.get("channel", "")),
                    )
                )

            elif ev_type == "label_inheritance_added":
                entry = event.get("entry")
                if entry is not None:
                    label_inheritance.append(dict(entry))

            elif ev_type == "run_end":
                # run_id is already set from run_start; run_end just closes.
                if run_id is None:
                    run_id = event.get("run_id", "")

        if run_id is None:
            raise IncompleteStreamError(
                "streaming provenance stream contains no 'run_start' event; "
                "is this a valid flowwarden JSONL stream?"
            )

        graph = ProvenanceGraph(run_id=run_id)
        for node in nodes.values():
            graph.nodes.append(node)
        graph.edges = edges
        graph.label_inheritance = label_inheritance
        return graph
