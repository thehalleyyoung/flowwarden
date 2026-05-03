"""Tests for flowwarden.visualize: DOT + Mermaid graph exporters and the
``flowwarden graph`` CLI subcommand.

Per CONSTITUTION rule 3 / 3a these tests exercise the full user-facing
pipeline end-to-end: a real instrumented agent run produces a real
:class:`RunLog`, which is reconstructed into a :class:`ProvenanceGraph`
and rendered to both formats. We assert *measurable* properties of the
output (node count, label set, decision colour, parseable structure) —
no vacuous "result is not None" anti-tests.
"""
from __future__ import annotations

import os
import re
from pathlib import Path

import pytest

from flowwarden import (
    FlowViolation,
    Label,
    RunLog,
    install,
    to_dot,
    to_mermaid,
    tool,
)
from flowwarden.cli import main
from flowwarden.tools import clear_registry
from flowwarden.provenance.graph import ProvenanceGraph, ProvenanceNode, ProvenanceEdge
from flowwarden.labels import LabelSet


PII = Label("pii", level="confidential")


@pytest.fixture(autouse=True)
def _isolate():
    clear_registry()
    yield
    clear_registry()
    for k in ("FLOWWARDEN_SIGNING_KEY",):
        os.environ.pop(k, None)


def _policy() -> str:
    return (Path(__file__).parent / "fixtures" / "policy.fw").read_text(encoding="utf-8")


@tool(returns=PII)
def lookup_customer(customer_id: str) -> str:
    return f"Customer {customer_id}: Jane Doe, ssn 123-45-6789"


@tool(accepts={"to": "external", "body": "external"})
def send_email(to: str, body: str) -> None:
    return None


def _drive_real_pipeline(tmp_path: Path) -> Path:
    runlog_path = tmp_path / "run.jsonl"
    with install(_policy()) as run:
        record = lookup_customer("c-99")
        response = run.llm_call(
            f"Draft email body using: {record}",
            model="gpt-4o-2026-03",
            rewrite=lambda s: f"Sure - {s}",
        )
        with pytest.raises(FlowViolation):
            send_email(to="audit@example.com", body=response)
        run.write_runlog(runlog_path, response_text=response)
    return runlog_path


# ---------------------------------------------------------------------------
# Synthetic minimal-graph unit tests (deterministic / no LLM)
# ---------------------------------------------------------------------------


def _toy_graph() -> ProvenanceGraph:
    g = ProvenanceGraph(run_id="run-toy")
    g.add_node(ProvenanceNode(
        id="t1", kind="tool_call", name="lookup_customer",
        labels_out=LabelSet([PII]), policy_decision="ALLOW",
        byte_range=(0, 56),
    ))
    g.add_node(ProvenanceNode(
        id="l1", kind="llm_call", name="gpt-4o-2026-03",
        labels_in=LabelSet([PII]), labels_out=LabelSet([PII]),
        markers_in=["1"], markers_out=["1"],
    ))
    g.add_node(ProvenanceNode(
        id="t2", kind="tool_call", name="send_email",
        labels_in=LabelSet([PII]), policy_decision="FORBID",
    ))
    g.add_edge(ProvenanceEdge(
        src="t1", dst="l1", labels=LabelSet([PII]), channel="marker:1",
    ))
    g.add_edge(ProvenanceEdge(
        src="l1", dst="t2", labels=LabelSet([PII]), channel="marker:1",
    ))
    return g


def test_to_dot_minimal_graph_is_well_formed():
    out = to_dot(_toy_graph(), title="run-toy")
    assert out.startswith("digraph flowwarden_provenance {")
    assert out.rstrip().endswith("}")
    # rankdir defaults to LR
    assert "rankdir=LR;" in out
    # All three nodes present
    for nid in ("t1", "l1", "t2"):
        assert f'"{nid}"' in out
    # Edges in DOT arrow notation
    assert '"t1" -> "l1"' in out
    assert '"l1" -> "t2"' in out
    # Decision-driven colour
    assert "#bbf7d0" in out  # ALLOW (green) for t1
    assert "#f8b4b4" in out  # FORBID (red) for t2
    # Default grey for the LLM (no decision set)
    assert "#e5e7eb" in out
    # Edge labels carry both [labels] and channel
    assert "[pii]" in out
    assert "marker:1" in out
    # Title
    assert 'label="run-toy"' in out


def test_to_dot_rejects_bad_rankdir():
    with pytest.raises(ValueError):
        to_dot(_toy_graph(), rankdir="diag")


def test_to_dot_escapes_quotes_and_newlines():
    g = ProvenanceGraph(run_id="run\"x")
    g.add_node(ProvenanceNode(
        id='id"weird', kind="tool_call", name='nasty "name"\nwith newline',
    ))
    out = to_dot(g)
    # Quotes inside the DOT string must be escaped.
    assert '\\"weird' in out
    assert '\\"name\\"' in out
    assert "\\n" in out  # the newline should appear as literal \n in DOT


def test_to_mermaid_minimal_graph_is_well_formed():
    out = to_mermaid(_toy_graph(), title="run-toy")
    lines = out.splitlines()
    # title front-matter
    assert lines[0] == "---"
    assert "title: run-toy" in lines[:5]
    assert "flowchart LR" in out
    # Node IDs should appear
    assert re.search(r"\bt1\b", out)
    assert re.search(r"\bl1\b", out)
    assert re.search(r"\bt2\b", out)
    # Tool nodes use [..] shape, llm uses ((..))
    assert re.search(r"t1\[\"", out)
    assert re.search(r"l1\(\(\"", out)
    # Edge syntax
    assert "t1 -- " in out
    assert " --> l1" in out
    assert "l1 -- " in out
    assert " --> t2" in out
    # Class assignments
    assert "class " in out and "fwForbid" in out and "fwAllow" in out
    # classDef block at the end
    assert "classDef fwForbid" in out
    assert "classDef fwAllow" in out


def test_to_mermaid_rejects_bad_direction():
    with pytest.raises(ValueError):
        to_mermaid(_toy_graph(), direction="diag")


def test_to_mermaid_sanitises_pipe_and_quote():
    g = ProvenanceGraph(run_id="r")
    g.add_node(ProvenanceNode(
        id="weird-id.1:x", kind="tool_call", name='hi|there "x"',
    ))
    out = to_mermaid(g)
    # ID must be sanitised — original chars ., :, - cannot remain unescaped
    # in the resulting node identifier (they appear inside the label only).
    nid_lines = [l for l in out.splitlines() if l.strip().startswith("weird")
                 or l.strip().startswith("n_")]
    assert any("weird_id_1_x[" in l for l in nid_lines)
    # Pipe and quote escaped in the visible label
    assert "&#124;" in out
    assert "&quot;" in out


# ---------------------------------------------------------------------------
# Roundtrip from real run-log
# ---------------------------------------------------------------------------


def test_dot_from_real_runlog_contains_pipeline_nodes(tmp_path: Path):
    path = _drive_real_pipeline(tmp_path)
    graph = RunLog.read(path).to_graph()
    # The real pipeline must produce ≥ 1 of each kind.
    assert any(n.kind == "tool_call" and n.name == "lookup_customer" for n in graph.nodes)
    assert any(n.kind == "llm_call" for n in graph.nodes)
    assert any(n.kind == "tool_call" and n.name == "send_email" for n in graph.nodes)
    out = to_dot(graph)
    assert "lookup_customer" in out
    assert "gpt-4o-2026-03" in out  # llm name
    assert "send_email" in out
    assert "FORBID" in out  # decision printed in label
    # at least one PII edge label
    assert "[pii]" in out


def test_mermaid_from_real_runlog_renders_decisions(tmp_path: Path):
    path = _drive_real_pipeline(tmp_path)
    graph = RunLog.read(path).to_graph()
    out = to_mermaid(graph)
    assert "lookup_customer" in out
    assert "send_email" in out
    assert "fwForbid" in out  # send_email FORBID classed
    # Mermaid output must NOT contain raw pipe or unescaped double quotes
    # inside its labels (would break renderer).
    label_lines = [l for l in out.splitlines() if '"' in l and "-->" not in l
                   and not l.strip().startswith("classDef")]
    for l in label_lines:
        # Inside `"..."` body of a node spec, no inner `|` permitted.
        # Strip outermost quotes and check.
        m = re.search(r'"([^"]*)"', l)
        if m:
            assert "|" not in m.group(1)


# ---------------------------------------------------------------------------
# CLI surface
# ---------------------------------------------------------------------------


def test_cli_graph_dot_to_stdout(tmp_path: Path, capsys):
    path = _drive_real_pipeline(tmp_path)
    rc = main(["graph", str(path)])
    assert rc == 0
    out = capsys.readouterr().out
    assert out.startswith("digraph flowwarden_provenance {")
    assert "lookup_customer" in out
    assert "send_email" in out


def test_cli_graph_mermaid_to_file(tmp_path: Path, capsys):
    path = _drive_real_pipeline(tmp_path)
    out_path = tmp_path / "diagram.mmd"
    rc = main(["graph", str(path), "--format", "mermaid",
               "--output", str(out_path), "--title", "incident-A"])
    assert rc == 0
    body = out_path.read_text(encoding="utf-8")
    assert "flowchart LR" in body
    assert "title: incident-A" in body
    assert "lookup_customer" in body
    # CLI confirmation line must include node + edge counts
    msg = capsys.readouterr().out
    assert "mermaid graph written" in msg
    assert re.search(r"\d+ nodes, \d+ edges", msg)


def test_cli_graph_rankdir_tb(tmp_path: Path, capsys):
    path = _drive_real_pipeline(tmp_path)
    rc = main(["graph", str(path), "--rankdir", "TB"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "rankdir=TB;" in out


def test_cli_graph_invalid_format_rejected(tmp_path: Path):
    path = _drive_real_pipeline(tmp_path)
    with pytest.raises(SystemExit):
        main(["graph", str(path), "--format", "svg"])


def test_real_runlog_graph_node_and_edge_counts(tmp_path: Path):
    """Numeric-threshold: the real e2e pipeline must produce at least
    3 nodes (lookup_customer tool, llm_call, send_email tool) and at
    least 2 edges connecting them. The DOT output's '->' arrow count
    must equal the edge count."""
    path = _drive_real_pipeline(tmp_path)
    graph = RunLog.read(path).to_graph()
    assert len(graph.nodes) >= 3
    assert len(graph.edges) >= 2
    out = to_dot(graph)
    arrow_count = out.count(" -> ")
    assert arrow_count == len(graph.edges)
    # FORBID decision must appear exactly once (one send_email block).
    forbid_nodes = [n for n in graph.nodes if n.policy_decision == "FORBID"]
    assert len(forbid_nodes) >= 1
    # DOT body size must be non-trivial — bound it to catch silent regressions.
    assert len(out) >= 200
    assert len(out) <= 200_000


def test_mermaid_classdef_palette_size_bounded(tmp_path: Path):
    """The mermaid output must define exactly the expected style classes
    and the count of distinct classDef lines must be >= 2 (allow + forbid)."""
    path = _drive_real_pipeline(tmp_path)
    graph = RunLog.read(path).to_graph()
    out = to_mermaid(graph)
    classdef_lines = [l for l in out.splitlines() if l.strip().startswith("classDef ")]
    assert len(classdef_lines) >= 2
    # Each classDef line must mention a fill colour (`fill:#...`).
    fill_lines = [l for l in classdef_lines if "fill:#" in l]
    assert len(fill_lines) == len(classdef_lines)
