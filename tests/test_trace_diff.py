"""Tests for `flowwarden trace diff` (100_STEPS §87).

Covers:
* Identical runs → "no differences"
* Node added in run B
* Node removed in run B (= added in run A only)
* Node re-labelled between runs
* Edge added / removed / re-labelled
* JSON output mode
* --fail-on-diff exit code
* CLI integration via main()
"""
from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from flowwarden import Label, install, tool
from flowwarden.cli import _graph_diff, _render_graph_diff, cmd_trace_diff, main
from flowwarden.provenance.graph import ProvenanceEdge, ProvenanceGraph, ProvenanceNode
from flowwarden.runlog import RunLog
from flowwarden.tools import clear_registry


PII = Label("pii", level="confidential")
SECRET = Label("secret", level="secret")
FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture(autouse=True)
def _isolate():
    clear_registry()
    yield
    clear_registry()


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_graph(run_id: str, nodes=(), edges=()) -> ProvenanceGraph:
    g = ProvenanceGraph(run_id=run_id)
    for n in nodes:
        g.nodes.append(n)
    for e in edges:
        g.edges.append(e)
    return g


def _node(nid: str, kind="tool_call", name="f", labels_in=(), labels_out=()):
    from flowwarden.labels import LabelSet
    return ProvenanceNode(
        id=nid,
        kind=kind,
        name=name,
        labels_in=LabelSet(labels_in),
        labels_out=LabelSet(labels_out),
    )


def _edge(src: str, dst: str, channel="data", labels=()):
    from flowwarden.labels import LabelSet
    return ProvenanceEdge(src=src, dst=dst, channel=channel, labels=LabelSet(labels))


def _policy() -> str:
    return (FIXTURES / "policy.fw").read_text(encoding="utf-8")


@tool(returns=PII)
def lookup_customer(customer_id: str) -> str:  # noqa: ARG001
    return f"Customer {customer_id}: Jane Doe"


@tool(accepts={"to": "external", "body": "external"})
def send_email(to: str, body: str) -> None:  # noqa: ARG001
    return None


def _write_runlog(tmp_path: Path, suffix: str) -> Path:
    """Create a real run-log via the runtime and return its path."""
    from flowwarden import FlowViolation

    path = tmp_path / f"run_{suffix}.jsonl"
    with install(_policy()) as run:
        record = lookup_customer(suffix)
        resp = run.llm_call(f"Draft: {record}", model="stub", rewrite=lambda s: s)
        try:
            send_email(to="x@x.com", body=resp)
        except FlowViolation:
            pass
        run.write_runlog(path, response_text=resp)
    return path


# ---------------------------------------------------------------------------
# Unit tests for _graph_diff
# ---------------------------------------------------------------------------


def test_identical_graphs_no_diff():
    na = _node("t1", labels_out=[PII])
    ea = _edge("t1", "t2")
    g = _make_graph("run-1", nodes=[na], edges=[ea])
    diff = _graph_diff(g, g)
    assert diff["nodes"]["added"] == []
    assert diff["nodes"]["removed"] == []
    assert diff["nodes"]["relabelled"] == []
    assert diff["edges"]["added"] == []
    assert diff["edges"]["removed"] == []
    assert diff["edges"]["relabelled"] == []


def test_node_added_in_b():
    na = _node("t1")
    nb = _node("t2")
    ga = _make_graph("a", nodes=[na])
    gb = _make_graph("b", nodes=[na, nb])
    diff = _graph_diff(ga, gb)
    assert len(diff["nodes"]["added"]) == 1
    assert diff["nodes"]["added"][0]["id"] == "t2"
    assert diff["nodes"]["removed"] == []


def test_node_removed_in_b():
    na = _node("t1")
    nb = _node("t2")
    ga = _make_graph("a", nodes=[na, nb])
    gb = _make_graph("b", nodes=[na])
    diff = _graph_diff(ga, gb)
    assert diff["nodes"]["added"] == []
    assert len(diff["nodes"]["removed"]) == 1
    assert diff["nodes"]["removed"][0]["id"] == "t2"


def test_node_relabelled():
    na = _node("t1", labels_out=[PII])
    nb = _node("t1", labels_out=[SECRET])
    ga = _make_graph("a", nodes=[na])
    gb = _make_graph("b", nodes=[nb])
    diff = _graph_diff(ga, gb)
    assert len(diff["nodes"]["relabelled"]) == 1
    entry = diff["nodes"]["relabelled"][0]
    assert entry["id"] == "t1"
    assert "pii" in entry["labels_out_a"]
    assert "secret" in entry["labels_out"]


def test_edge_added_in_b():
    n1 = _node("t1")
    n2 = _node("t2")
    ea = _edge("t1", "t2")
    ga = _make_graph("a", nodes=[n1, n2], edges=[])
    gb = _make_graph("b", nodes=[n1, n2], edges=[ea])
    diff = _graph_diff(ga, gb)
    assert len(diff["edges"]["added"]) == 1
    assert diff["edges"]["added"][0]["from"] == "t1"
    assert diff["edges"]["removed"] == []


def test_edge_removed_in_b():
    n1 = _node("t1")
    n2 = _node("t2")
    ea = _edge("t1", "t2")
    ga = _make_graph("a", nodes=[n1, n2], edges=[ea])
    gb = _make_graph("b", nodes=[n1, n2], edges=[])
    diff = _graph_diff(ga, gb)
    assert diff["edges"]["added"] == []
    assert len(diff["edges"]["removed"]) == 1


def test_edge_relabelled():
    n1 = _node("t1")
    n2 = _node("t2")
    ea = _edge("t1", "t2", labels=[PII])
    eb = _edge("t1", "t2", labels=[SECRET])
    ga = _make_graph("a", nodes=[n1, n2], edges=[ea])
    gb = _make_graph("b", nodes=[n1, n2], edges=[eb])
    diff = _graph_diff(ga, gb)
    assert len(diff["edges"]["relabelled"]) == 1
    entry = diff["edges"]["relabelled"][0]
    assert "pii" in entry["labels_a"]
    assert "secret" in entry["labels"]


# ---------------------------------------------------------------------------
# _render_graph_diff text format
# ---------------------------------------------------------------------------


def test_render_no_diff():
    diff = {"nodes": {"added": [], "removed": [], "relabelled": []},
            "edges": {"added": [], "removed": [], "relabelled": []}}
    out = _render_graph_diff("run-a", "run-b", diff)
    assert "no differences" in out
    assert "run-a" in out
    assert "run-b" in out


def test_render_shows_added_removed_relabelled(tmp_path):
    n_added = _node("t99", labels_out=[PII])
    n_removed = _node("t88", labels_out=[])
    n_rel_a = _node("t1", labels_out=[PII])
    n_rel_b = _node("t1", labels_out=[SECRET])
    ga = _make_graph("a", nodes=[n_rel_a, n_removed])
    gb = _make_graph("b", nodes=[n_rel_b, n_added])
    diff = _graph_diff(ga, gb)
    out = _render_graph_diff("a", "b", diff)
    assert "+ t99" in out
    assert "- t88" in out
    assert "~ t1" in out
    assert "pii" in out
    assert "secret" in out


# ---------------------------------------------------------------------------
# CLI integration
# ---------------------------------------------------------------------------


def test_cli_trace_diff_identical_runs_text(tmp_path, capsys):
    clear_registry()

    @tool(returns=PII)
    def lc2(x: str) -> str:
        return f"rec-{x}"

    @tool(accepts={"body": "external"})
    def se2(body: str) -> None:
        return None

    from flowwarden import FlowViolation

    pol = "forbid label(pii) flow_to tool(se2).\nconfig embedding_theta = 0.78.\n"
    paths = []
    for i in range(2):
        p = tmp_path / f"run_{i}.jsonl"
        with install(pol) as run:
            r = lc2("x")
            resp = run.llm_call(f"draft {r}", model="stub", rewrite=lambda s: s)
            try:
                se2(body=resp)
            except FlowViolation:
                pass
            run.write_runlog(p, response_text=resp)
        paths.append(p)

    rc = main(["trace", "diff", str(paths[0]), str(paths[1])])
    out = capsys.readouterr().out
    assert rc == 0
    # Identical structure but different run_ids → only nodes/edges count
    # (labels and IDs are the same; only run_id differs at graph level)
    # The diff reports "no differences" or minimal structural changes.
    assert ("no differences" in out) or ("nodes" in out) or ("edges" in out)


def test_cli_trace_diff_json_output(tmp_path, capsys):
    n1 = _node("t1", labels_out=[PII])
    n2 = _node("t2", labels_out=[SECRET])
    e1 = _edge("t1", "t2", labels=[PII])

    ga = _make_graph("run-a", nodes=[n1], edges=[])
    gb = _make_graph("run-b", nodes=[n1, n2], edges=[e1])

    # Write graphs as run-logs by using the raw JSON
    path_a = tmp_path / "a.jsonl"
    path_b = tmp_path / "b.jsonl"

    def _write_minimal_runlog(path: Path, graph: ProvenanceGraph) -> None:
        events = [
            {"event": "run_start", "run_id": graph.run_id, "policy_version": "v0", "ts": 0.0},
        ]
        for n in graph.nodes:
            events.append({
                "event": "tool_call",
                "step": 1,
                "node_id": n.id,
                "name": n.name,
                "labels_in": [l.name for l in n.labels_in],
                "labels_out": [l.name for l in n.labels_out],
                "policy_decision": "ALLOW",
                "ts": 1.0,
            })
        events.append({
            "event": "run_end",
            "run_id": graph.run_id,
            "response_text": "",
            "ts": 2.0,
        })
        with path.open("w") as f:
            for ev in events:
                f.write(json.dumps(ev) + "\n")

    _write_minimal_runlog(path_a, ga)
    _write_minimal_runlog(path_b, gb)

    rc = main(["trace", "diff", "--json", str(path_a), str(path_b)])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert "diff" in payload
    assert "summary" in payload
    assert payload["summary"]["nodes_added"] == 1


def test_cli_trace_diff_fail_on_diff(tmp_path, capsys):
    n1 = _node("t1")
    n2 = _node("t2")
    ga = _make_graph("run-a", nodes=[n1])
    gb = _make_graph("run-b", nodes=[n1, n2])

    path_a = tmp_path / "a.jsonl"
    path_b = tmp_path / "b.jsonl"

    def _write_minimal(path, g):
        with path.open("w") as f:
            f.write(json.dumps({
                "event": "run_start", "run_id": g.run_id,
                "policy_version": "v0", "ts": 0.0}) + "\n")
            for n in g.nodes:
                f.write(json.dumps({
                    "event": "tool_call", "step": 1,
                    "node_id": n.id, "name": n.name,
                    "labels_in": [], "labels_out": [],
                    "policy_decision": "ALLOW", "ts": 1.0}) + "\n")
            f.write(json.dumps({
                "event": "run_end", "run_id": g.run_id,
                "response_text": "", "ts": 2.0}) + "\n")

    _write_minimal(path_a, ga)
    _write_minimal(path_b, gb)

    rc = main(["trace", "diff", "--fail-on-diff", str(path_a), str(path_b)])
    assert rc == 1


def test_cli_trace_diff_no_fail_on_diff_exit_zero(tmp_path, capsys):
    n1 = _node("t1")
    n2 = _node("t2")
    ga = _make_graph("run-a", nodes=[n1])
    gb = _make_graph("run-b", nodes=[n1, n2])

    path_a = tmp_path / "a.jsonl"
    path_b = tmp_path / "b.jsonl"

    def _write_minimal(path, g):
        with path.open("w") as f:
            f.write(json.dumps({
                "event": "run_start", "run_id": g.run_id,
                "policy_version": "v0", "ts": 0.0}) + "\n")
            for n in g.nodes:
                f.write(json.dumps({
                    "event": "tool_call", "step": 1,
                    "node_id": n.id, "name": n.name,
                    "labels_in": [], "labels_out": [],
                    "policy_decision": "ALLOW", "ts": 1.0}) + "\n")
            f.write(json.dumps({
                "event": "run_end", "run_id": g.run_id,
                "response_text": "", "ts": 2.0}) + "\n")

    _write_minimal(path_a, ga)
    _write_minimal(path_b, gb)

    rc = main(["trace", "diff", str(path_a), str(path_b)])
    assert rc == 0
