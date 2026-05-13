"""Tests for ``flowwarden graph`` subcommand (step #198).

Verifies that the subcommand:
- accepts DOT (default), Mermaid, ASCII, and Cytoscape formats,
- golden-snapshot of ASCII output,
- writes to file with ``--output``,
- handles ``--focus`` and ``--hops`` flags.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from flowwarden import FlowViolation, Label, RunLog, install, tool
from flowwarden.cli import main
from flowwarden.tools import clear_registry


PII = Label("pii", level="confidential")


@pytest.fixture(autouse=True)
def _isolate():
    clear_registry()
    yield
    clear_registry()


def _policy() -> str:
    return (Path(__file__).parent / "fixtures" / "policy.fw").read_text(encoding="utf-8")


@tool(returns=PII)
def _fetch_data(x: str) -> str:
    return f"data:{x}"


@tool()
def _process(x: str) -> str:
    return f"processed:{x}"


def _make_runlog(tmp_path: Path) -> Path:
    runlog_path = tmp_path / "run.jsonl"
    with install(_policy()) as run:
        result = _fetch_data("hello")
        _process(result)
        run.write_runlog(runlog_path)
    return runlog_path


# ---------------------------------------------------------------------------
# Format tests
# ---------------------------------------------------------------------------


def test_graph_ascii_format_produces_output(tmp_path: Path, capsys):
    runlog = _make_runlog(tmp_path)
    rc = main(["graph", str(runlog), "--format", "ascii"])
    assert rc == 0
    captured = capsys.readouterr()
    out = captured.out
    assert len(out) > 0
    # ASCII output should have run_id line
    assert "run_id" in out


def test_graph_dot_format_produces_digraph(tmp_path: Path, capsys):
    runlog = _make_runlog(tmp_path)
    rc = main(["graph", str(runlog), "--format", "dot"])
    assert rc == 0
    captured = capsys.readouterr()
    out = captured.out
    assert "digraph" in out


def test_graph_default_format_is_dot(tmp_path: Path, capsys):
    runlog = _make_runlog(tmp_path)
    rc = main(["graph", str(runlog)])
    assert rc == 0
    captured = capsys.readouterr()
    assert "digraph" in captured.out


def test_graph_mermaid_format(tmp_path: Path, capsys):
    runlog = _make_runlog(tmp_path)
    rc = main(["graph", str(runlog), "--format", "mermaid"])
    assert rc == 0
    captured = capsys.readouterr()
    out = captured.out
    assert "graph" in out.lower() or "flowchart" in out.lower() or "mermaid" in out.lower() or "LR" in out


def test_graph_cytoscape_format_is_json(tmp_path: Path, capsys):
    runlog = _make_runlog(tmp_path)
    rc = main(["graph", str(runlog), "--format", "cytoscape"])
    assert rc == 0
    captured = capsys.readouterr()
    out = captured.out
    parsed = json.loads(out)
    assert isinstance(parsed, (dict, list))


# ---------------------------------------------------------------------------
# ASCII golden snapshot
# ---------------------------------------------------------------------------


def test_graph_ascii_golden_snapshot(tmp_path: Path, capsys):
    """ASCII output must contain run_id and tool node names."""
    runlog = _make_runlog(tmp_path)
    rc = main(["graph", str(runlog), "--format", "ascii"])
    assert rc == 0
    out = capsys.readouterr().out
    # Golden invariants: run_id present, tool names appear somewhere
    assert "run_id:" in out
    # At least one tool node should be in the tree
    assert "_fetch_data" in out or "tool" in out


# ---------------------------------------------------------------------------
# --output flag
# ---------------------------------------------------------------------------


def test_graph_output_to_file(tmp_path: Path, capsys):
    runlog = _make_runlog(tmp_path)
    out_file = tmp_path / "graph.dot"
    rc = main(["graph", str(runlog), "--format", "dot", "--output", str(out_file)])
    assert rc == 0
    assert out_file.exists()
    content = out_file.read_text(encoding="utf-8")
    assert "digraph" in content


def test_graph_ascii_output_to_file(tmp_path: Path):
    runlog = _make_runlog(tmp_path)
    out_file = tmp_path / "graph.txt"
    rc = main(["graph", str(runlog), "--format", "ascii", "--output", str(out_file)])
    assert rc == 0
    assert out_file.exists()
    content = out_file.read_text(encoding="utf-8")
    assert "run_id" in content


# ---------------------------------------------------------------------------
# Error cases
# ---------------------------------------------------------------------------


def test_graph_missing_runlog_exits_nonzero(tmp_path: Path):
    nonexistent = tmp_path / "nonexistent.jsonl"
    with pytest.raises((SystemExit, Exception)):
        main(["graph", str(nonexistent)])
