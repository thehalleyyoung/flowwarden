"""Tests for streaming provenance ingestion (step §88).

Verifies that:
- provenance events are emitted incrementally (not just at end of run)
- the reconstructed graph matches the in-memory graph exactly
- label_inheritance entries are streamed and reconstructed
- run_start / run_end lifecycle events are emitted
- partial streams (missing run_end) are tolerated
- thread-safety: concurrent emit calls don't corrupt the stream
- IncompleteStreamError raised on streams with no run_start
- the install() convenience helper accepts streaming_writer=
"""
from __future__ import annotations

import io
import json
import threading
from unittest.mock import MagicMock

import pytest

from flowwarden.labels import Label, LabelSet
from flowwarden.provenance.graph import ProvenanceEdge, ProvenanceGraph, ProvenanceNode
from flowwarden.provenance.streaming import (
    STREAMING_SCHEMA_VERSION,
    IncompleteStreamError,
    StreamingEvent,
    StreamingProvenanceReader,
    StreamingProvenanceWriter,
)
from flowwarden.runtime import AgentRun, install
from flowwarden.policy import parse_policy
from flowwarden.tools import ToolSpec


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_ALLOW_ALL_POLICY = parse_policy("# no rules\n")


def _make_node(nid: str = "n1", kind: str = "tool_call", name: str = "fetch") -> ProvenanceNode:
    return ProvenanceNode(
        id=nid,
        kind=kind,
        name=name,
        labels_in=LabelSet({Label("pii")}),
        labels_out=LabelSet({Label("pii")}),
    )


def _make_edge(src: str = "n1", dst: str = "n2") -> ProvenanceEdge:
    return ProvenanceEdge(src=src, dst=dst, labels=LabelSet({Label("pii")}), channel="data")


# ---------------------------------------------------------------------------
# StreamingEvent factory
# ---------------------------------------------------------------------------


def test_streaming_event_run_start():
    ev = StreamingEvent.run_start("myrun")
    assert ev["event"] == "run_start"
    assert ev["run_id"] == "myrun"
    assert ev["schema_version"] == STREAMING_SCHEMA_VERSION
    assert "ts" in ev


def test_streaming_event_run_end():
    ev = StreamingEvent.run_end("myrun")
    assert ev["event"] == "run_end"
    assert ev["run_id"] == "myrun"


def test_streaming_event_node_added():
    node = _make_node()
    ev = StreamingEvent.node_added("myrun", node)
    assert ev["event"] == "node_added"
    assert ev["node"]["id"] == "n1"
    assert "pii" in ev["node"]["labels_in"]


def test_streaming_event_edge_added():
    edge = _make_edge()
    ev = StreamingEvent.edge_added("myrun", edge)
    assert ev["event"] == "edge_added"
    assert ev["edge"]["from"] == "n1"
    assert ev["edge"]["to"] == "n2"


def test_streaming_event_label_inheritance():
    entry = {"output_bytes": [0, 10], "labels": ["pii"], "via": ["n1"]}
    ev = StreamingEvent.label_inheritance_added("myrun", entry)
    assert ev["event"] == "label_inheritance_added"
    assert ev["entry"] == entry


# ---------------------------------------------------------------------------
# StreamingProvenanceWriter
# ---------------------------------------------------------------------------


def test_writer_emits_run_start_once():
    buf = io.StringIO()
    writer = StreamingProvenanceWriter(buf, run_id="r1")
    writer.emit_run_start()
    writer.emit_run_start()  # idempotent
    lines = [l for l in buf.getvalue().splitlines() if l.strip()]
    assert sum(1 for l in lines if json.loads(l)["event"] == "run_start") == 1


def test_writer_emits_run_end_once():
    buf = io.StringIO()
    writer = StreamingProvenanceWriter(buf, run_id="r1")
    writer.emit_run_end()
    writer.emit_run_end()  # idempotent
    lines = [l for l in buf.getvalue().splitlines() if l.strip()]
    assert sum(1 for l in lines if json.loads(l)["event"] == "run_end") == 1


def test_writer_incremental_emission():
    """Each emit call should land in the buffer immediately."""
    buf = io.StringIO()
    writer = StreamingProvenanceWriter(buf, run_id="r1")

    writer.emit_run_start()
    assert buf.getvalue().count("\n") == 1

    node = _make_node()
    writer.emit_node(node)
    assert buf.getvalue().count("\n") == 2

    edge = _make_edge("n1", "n2")
    # n2 does not exist but the writer doesn't validate graph structure
    writer.emit_edge(edge)
    assert buf.getvalue().count("\n") == 3

    writer.emit_label_inheritance({"output_bytes": [0, 5], "labels": ["pii"], "via": ["n1"]})
    assert buf.getvalue().count("\n") == 4


def test_writer_valid_jsonl():
    """Every line in the output should be valid JSON."""
    buf = io.StringIO()
    writer = StreamingProvenanceWriter(buf, run_id="r1")
    writer.emit_run_start()
    writer.emit_node(_make_node("a"))
    writer.emit_edge(_make_edge("a", "b"))
    writer.emit_label_inheritance({"output_bytes": [0, 3], "labels": [], "via": ["a"]})
    writer.emit_run_end()

    for line in buf.getvalue().splitlines():
        if line.strip():
            obj = json.loads(line)
            assert obj["schema_version"] == STREAMING_SCHEMA_VERSION
            assert obj["run_id"] == "r1"


def test_writer_thread_safety():
    """Concurrent emit_node calls should not corrupt the JSONL output."""
    buf = io.StringIO()
    writer = StreamingProvenanceWriter(buf, run_id="r1")
    errors: list[Exception] = []

    def _emit(idx: int) -> None:
        try:
            writer.emit_node(_make_node(f"n{idx}"))
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=_emit, args=(i,)) for i in range(50)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert not errors
    lines = [l for l in buf.getvalue().splitlines() if l.strip()]
    assert len(lines) == 50
    for line in lines:
        obj = json.loads(line)
        assert obj["event"] == "node_added"


# ---------------------------------------------------------------------------
# StreamingProvenanceReader
# ---------------------------------------------------------------------------


def test_reader_reconstruct_basic():
    buf = io.StringIO()
    writer = StreamingProvenanceWriter(buf, run_id="run42")
    writer.emit_run_start()
    writer.emit_node(_make_node("n1", kind="input", name="source"))
    writer.emit_node(_make_node("n2", kind="tool_call", name="sink"))
    writer.emit_edge(_make_edge("n1", "n2"))
    writer.emit_label_inheritance({"output_bytes": [0, 10], "labels": ["pii"], "via": ["n2"]})
    writer.emit_run_end()

    buf.seek(0)
    reader = StreamingProvenanceReader(buf)
    graph = reader.reconstruct_graph()

    assert graph.run_id == "run42"
    assert len(graph.nodes) == 2
    assert len(graph.edges) == 1
    assert len(graph.label_inheritance) == 1
    assert graph.label_inheritance[0]["labels"] == ["pii"]


def test_reader_tolerates_missing_run_end():
    buf = io.StringIO()
    writer = StreamingProvenanceWriter(buf, run_id="partial")
    writer.emit_run_start()
    writer.emit_node(_make_node("n1"))
    # No emit_run_end

    buf.seek(0)
    reader = StreamingProvenanceReader(buf)
    graph = reader.reconstruct_graph()
    assert graph.run_id == "partial"
    assert len(graph.nodes) == 1


def test_reader_raises_on_no_run_start():
    buf = io.StringIO()
    writer = StreamingProvenanceWriter(buf, run_id="x")
    writer.emit_node(_make_node("n1"))  # no run_start
    buf.seek(0)

    reader = StreamingProvenanceReader(buf)
    with pytest.raises(IncompleteStreamError):
        reader.reconstruct_graph()


def test_reader_deduplicates_nodes():
    """Duplicate node ids are silently ignored (last-write-wins does NOT apply; first wins)."""
    buf = io.StringIO()
    writer = StreamingProvenanceWriter(buf, run_id="dup")
    writer.emit_run_start()
    n = _make_node("n1", kind="tool_call", name="fetch1")
    writer.emit_node(n)
    n2 = _make_node("n1", kind="tool_call", name="fetch2")  # same id
    writer.emit_node(n2)

    buf.seek(0)
    reader = StreamingProvenanceReader(buf)
    graph = reader.reconstruct_graph()
    # Only one node with id n1 should exist; the first emission wins.
    assert len(graph.nodes) == 1
    assert graph.node("n1").name == "fetch1"


def test_reader_raises_on_malformed_json():
    buf = io.StringIO('{"event":"run_start","run_id":"x","schema_version":"1.0","ts":"t"}\nnot-json\n')
    reader = StreamingProvenanceReader(buf)
    with pytest.raises(ValueError, match="malformed JSON"):
        reader.reconstruct_graph()


def test_reader_ignores_blank_lines():
    buf = io.StringIO()
    writer = StreamingProvenanceWriter(buf, run_id="blank")
    writer.emit_run_start()
    writer.emit_node(_make_node("n1"))
    content = "\n\n" + buf.getvalue() + "\n\n"

    reader = StreamingProvenanceReader(io.StringIO(content))
    graph = reader.reconstruct_graph()
    assert graph.run_id == "blank"
    assert len(graph.nodes) == 1


# ---------------------------------------------------------------------------
# AgentRun integration
# ---------------------------------------------------------------------------


def _make_tool_spec(name: str, fn) -> ToolSpec:
    return ToolSpec(name=name, fn=fn, accepts={}, returns=None)


def test_agent_run_streams_incrementally():
    """Nodes/edges must appear in the stream before the run exits."""
    buf = io.StringIO()

    policy = _ALLOW_ALL_POLICY
    writer = StreamingProvenanceWriter(buf, run_id="testrun")

    def _fetch(query: str) -> str:
        return "result"

    spec = _make_tool_spec("fetch", _fetch)

    run = AgentRun(policy=policy, streaming_writer=writer, run_id="testrun")
    with run:
        # Before any calls, only run_start should be in the stream
        content_before = buf.getvalue()
        events_before = [json.loads(l) for l in content_before.splitlines() if l.strip()]
        assert any(e["event"] == "run_start" for e in events_before)

        run.invoke_tool(spec, (), {"query": "test"})

        # After tool call, node_added should already be in the stream
        content_mid = buf.getvalue()
        events_mid = [json.loads(l) for l in content_mid.splitlines() if l.strip()]
        assert any(e["event"] == "node_added" for e in events_mid)

    # After context exit, run_end should be in the stream
    content_after = buf.getvalue()
    events_after = [json.loads(l) for l in content_after.splitlines() if l.strip()]
    assert any(e["event"] == "run_end" for e in events_after)


def test_agent_run_stream_reconstructs_graph():
    """Reconstructed graph must match the in-memory graph."""
    buf = io.StringIO()
    policy = _ALLOW_ALL_POLICY
    writer = StreamingProvenanceWriter(buf, run_id="testrun2")

    def _fetch(query: str) -> str:
        return "hello world"

    spec = _make_tool_spec("fetch", _fetch)

    run = AgentRun(policy=policy, streaming_writer=writer, run_id="testrun2")
    with run:
        run.invoke_tool(spec, (), {"query": "test"})
        run.llm_call("summarise: hello world", model="stub")

    buf.seek(0)
    reader = StreamingProvenanceReader(buf)
    reconstructed = reader.reconstruct_graph()

    in_memory = run.graph

    # Same nodes
    assert {n.id for n in reconstructed.nodes} == {n.id for n in in_memory.nodes}

    # Same edges
    assert len(reconstructed.edges) == len(in_memory.edges)

    # Same label_inheritance length
    assert len(reconstructed.label_inheritance) == len(in_memory.label_inheritance)


def test_install_accepts_streaming_writer():
    """The install() helper must accept streaming_writer= keyword."""
    buf = io.StringIO()
    writer = StreamingProvenanceWriter(buf, run_id="r")
    # install() constructs run_id independently so writer run_id may differ;
    # we just verify the call succeeds and returns an AgentRun.
    run = install(_ALLOW_ALL_POLICY, streaming_writer=writer)
    assert isinstance(run, AgentRun)
    assert run.streaming_writer is writer


def test_agent_run_no_writer_unchanged():
    """Without a streaming_writer, AgentRun behaviour is identical to before."""
    policy = _ALLOW_ALL_POLICY

    def _fetch(query: str) -> str:
        return "data"

    spec = _make_tool_spec("fetch", _fetch)

    run = AgentRun(policy=policy)
    with run:
        run.invoke_tool(spec, (), {"query": "q"})

    assert run.streaming_writer is None
    assert len(run.graph.nodes) == 1


def test_agent_run_streams_forbidden_node():
    """A FORBID decision must stream the node before raising FlowViolation."""
    from flowwarden.runtime import FlowViolation

    buf = io.StringIO()
    policy = parse_policy('forbid label(pii) flow_to tool(email_sender)\n')
    writer = StreamingProvenanceWriter(buf, run_id="fv")

    pii_label = Label("pii")

    def _crm() -> str:
        return "Jane Doe"

    def _email(to: str, body: str) -> None:
        pass

    crm_spec = ToolSpec(name="crm", fn=_crm, accepts={}, returns=lambda *_a, **_kw: LabelSet({pii_label}))
    email_spec = ToolSpec(name="email_sender", fn=_email, accepts={}, returns=None)

    run = AgentRun(policy=policy, streaming_writer=writer, run_id="fv")
    with run:
        record = run.invoke_tool(crm_spec, (), {})
        with pytest.raises(FlowViolation):
            run.invoke_tool(email_spec, (), {"to": "x@example.com", "body": record})

    buf.seek(0)
    events = [json.loads(l) for l in buf.getvalue().splitlines() if l.strip()]
    # A node_added event for the email_sender node should be present with FORBID decision
    forbid_nodes = [
        e for e in events
        if e["event"] == "node_added" and e["node"].get("policy_decision") == "FORBID"
    ]
    assert forbid_nodes, "FORBID node must be streamed before the exception propagates"
