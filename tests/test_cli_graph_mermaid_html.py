"""Tests for `flowwarden graph --format mermaid-html` — step 238."""
from __future__ import annotations

import io
import sys
from pathlib import Path

import pytest

from flowwarden.cli import main
from flowwarden.runlog import RunLog


@pytest.fixture()
def runlog_file(tmp_path):
    log = RunLog()
    log.append(event="run_start", run_id="r1")
    log.append(event="tool_call", step=1, node_id="t1", name="src",
                labels_in=[], labels_out=["pii"], policy_decision="ALLOW")
    log.append(event="run_end", run_id="r1")
    p = tmp_path / "run.jsonl"
    log.write(p)
    return p


def test_mermaid_html_creates_file(runlog_file, tmp_path):
    out = tmp_path / "graph.html"
    rc = main(["graph", str(runlog_file), "--format", "mermaid-html", "--output", str(out)])
    assert rc == 0
    assert out.exists()


def test_mermaid_html_is_html(runlog_file, tmp_path):
    out = tmp_path / "graph.html"
    main(["graph", str(runlog_file), "--format", "mermaid-html", "--output", str(out)])
    content = out.read_text()
    assert "<!DOCTYPE html>" in content or "<html" in content.lower()


def test_mermaid_html_contains_mermaid(runlog_file, tmp_path):
    out = tmp_path / "graph.html"
    main(["graph", str(runlog_file), "--format", "mermaid-html", "--output", str(out)])
    content = out.read_text()
    assert "mermaid" in content.lower()


def test_mermaid_html_stdout(runlog_file, capsys):
    rc = main(["graph", str(runlog_file), "--format", "mermaid-html"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "<html" in out.lower() or "<!DOCTYPE" in out


def test_mermaid_html_in_help():
    buf = io.StringIO()
    old = sys.stdout
    sys.stdout = buf
    try:
        main(["graph", "--help"])
    except SystemExit:
        pass
    finally:
        sys.stdout = old
    assert "mermaid-html" in buf.getvalue()
