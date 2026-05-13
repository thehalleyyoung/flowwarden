"""Tests for `flowwarden report --format html --output report.html` — step 228."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from flowwarden.cli import main
from flowwarden.runlog import RunLog


@pytest.fixture()
def runlog_file(tmp_path):
    log = RunLog()
    log.append(event="run_start", run_id="r1")
    log.append(event="tool_call", step=1, node_id="t1", name="get_data",
                labels_in=[], labels_out=["pii"], policy_decision="ALLOW")
    log.append(event="tool_call", step=2, node_id="t2", name="send_email",
                labels_in=["pii"], labels_out=[], policy_decision="FORBID")
    log.append(event="run_end", run_id="r1")
    p = tmp_path / "run.jsonl"
    log.write(p)
    return p


def test_report_html_creates_file(runlog_file, tmp_path, capsys):
    out = tmp_path / "report.html"
    rc = main(["report", str(runlog_file), "--format", "html", "--output", str(out)])
    assert rc == 0
    assert out.exists()


def test_report_html_is_html(runlog_file, tmp_path, capsys):
    out = tmp_path / "report.html"
    main(["report", str(runlog_file), "--format", "html", "--output", str(out)])
    content = out.read_text()
    assert "<!DOCTYPE html>" in content or "<html" in content


def test_report_html_mentions_violations(runlog_file, tmp_path, capsys):
    out = tmp_path / "report.html"
    main(["report", str(runlog_file), "--format", "html", "--output", str(out)])
    content = out.read_text()
    assert "FORBID" in content or "violation" in content.lower()


def test_report_html_stdout(runlog_file, capsys):
    rc = main(["report", str(runlog_file), "--format", "html"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "<html" in out.lower() or "<!DOCTYPE" in out


def test_report_json_creates_file(runlog_file, tmp_path, capsys):
    out = tmp_path / "report.json"
    rc = main(["report", str(runlog_file), "--format", "json", "--output", str(out)])
    assert rc == 0
    data = json.loads(out.read_text())
    assert "violations" in data


def test_report_json_has_tool_calls(runlog_file, tmp_path, capsys):
    out = tmp_path / "report.json"
    main(["report", str(runlog_file), "--format", "json", "--output", str(out)])
    data = json.loads(out.read_text())
    assert data["tool_calls"] == 2


def test_report_json_violation_count(runlog_file, tmp_path, capsys):
    out = tmp_path / "report.json"
    main(["report", str(runlog_file), "--format", "json", "--output", str(out)])
    data = json.loads(out.read_text())
    assert data["violations"] == 1


def test_report_nonexistent_file(capsys):
    rc = main(["report", "/nonexistent/run.jsonl"])
    assert rc != 0


def test_report_in_help():
    import io, sys
    buf = io.StringIO()
    old = sys.stdout
    sys.stdout = buf
    try:
        main(["report", "--help"])
    except SystemExit:
        pass
    finally:
        sys.stdout = old
    assert "--format" in buf.getvalue()
    assert "--output" in buf.getvalue()
