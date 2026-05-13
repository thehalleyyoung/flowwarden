"""Tests for `flowwarden trace --explain` (100_STEPS §85).

Verifies that the explain view renders the README §8 ASCII tree format
exactly:

    step:N bytes lo-hi  "snippet"
      └─ labels: [pii]
      └─ from llm_call l2 (gpt-4o, marker:1 preserved)
           └─ from tool_call t1 lookup_customer
                └─ labels declared at tools/agent.py:22
      └─ rule fired:  forbid label(pii) flow_to tool(send_email).  [policy.fw:6]
      └─ decision:    FORBID
      └─ violation:   sink=send_email labels=['pii']
"""
from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path

import pytest

from flowwarden import (
    ExplainSelector,
    FlowViolation,
    Label,
    RunLog,
    install,
    render_explain,
    tool,
)
from flowwarden.cli import main
from flowwarden.tools import clear_registry


PII = Label("pii", level="confidential")
FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture(autouse=True)
def _isolate_registry():
    clear_registry()
    yield
    clear_registry()
    for k in ("FLOWWARDEN_SIGNING_KEY",):
        os.environ.pop(k, None)


def _policy() -> str:
    return (FIXTURES / "policy.fw").read_text(encoding="utf-8")


@tool(returns=PII)
def lookup_customer(customer_id: str) -> str:  # noqa: ARG001
    return f"Customer {customer_id}: Jane Doe, card 4111-1111-1111-1234"


@tool(accepts={"to": "external", "body": "external"})
def send_email(to: str, body: str) -> None:  # noqa: ARG001
    return None


def _run_pipeline(tmp_path: Path) -> tuple[Path, RunLog]:
    """Drive the PII leak pipeline; return (runlog_path, reloaded_log)."""
    runlog_path = tmp_path / "run.jsonl"
    with install(_policy()) as run:
        record = lookup_customer("c-77")
        response_text = run.llm_call(
            f"Draft email: {record}",
            model="gpt-4o",
            rewrite=lambda s: s,
        )
        with pytest.raises(FlowViolation):
            send_email(to="audit@example.com", body=response_text)
        run.write_runlog(runlog_path, response_text=response_text)
    return runlog_path, RunLog.read(runlog_path)


# ---------------------------------------------------------------------------
# ExplainSelector parsing
# ---------------------------------------------------------------------------


def test_parse_step_only():
    s = ExplainSelector.parse("step:5")
    assert s.step == 5
    assert s.bytes_lo is None
    assert s.bytes_hi is None
    assert s.field is None


def test_parse_bytes_selector():
    s = ExplainSelector.parse("step:9:bytes:12-40")
    assert s.step == 9
    assert s.bytes_lo == 12
    assert s.bytes_hi == 40


def test_parse_output_selector():
    s = ExplainSelector.parse("step:7:output")
    assert s.step == 7
    assert s.field == "output"


def test_parse_errors():
    with pytest.raises(ValueError):
        ExplainSelector.parse("nope")
    with pytest.raises(ValueError):
        ExplainSelector.parse("step:nan")
    with pytest.raises(ValueError):
        ExplainSelector.parse("step:1:bytes")
    with pytest.raises(ValueError):
        ExplainSelector.parse("step:1:bytes:5")


# ---------------------------------------------------------------------------
# render_explain output format (README §8 ASCII tree)
# ---------------------------------------------------------------------------


def test_explain_header_includes_step_bytes_snippet(tmp_path):
    _, log = _run_pipeline(tmp_path)
    viol = next(e for e in log.events if e["event"] == "violation")
    sel = ExplainSelector.parse(f"step:{viol['step']}:bytes:0-20")
    out = render_explain(log, sel)
    first_line = out.splitlines()[0]
    assert first_line.startswith(f"step:{viol['step']}")
    assert "bytes 0-20" in first_line
    assert '"' in first_line  # snippet always quoted


def test_explain_labels_line_present(tmp_path):
    _, log = _run_pipeline(tmp_path)
    viol = next(e for e in log.events if e["event"] == "violation")
    sel = ExplainSelector.parse(f"step:{viol['step']}")
    out = render_explain(log, sel)
    assert "  └─ labels: [pii]" in out


def test_explain_tree_contains_from_prefix(tmp_path):
    _, log = _run_pipeline(tmp_path)
    viol = next(e for e in log.events if e["event"] == "violation")
    sel = ExplainSelector.parse(f"step:{viol['step']}")
    out = render_explain(log, sel)
    # Every node line should use "from" prefix
    assert "  └─ from llm_call" in out
    assert "  └─ from tool_call" in out or "     └─ from tool_call" in out


def test_explain_llm_node_shows_model_in_parens(tmp_path):
    _, log = _run_pipeline(tmp_path)
    viol = next(e for e in log.events if e["event"] == "violation")
    sel = ExplainSelector.parse(f"step:{viol['step']}")
    out = render_explain(log, sel)
    # LLM node: model in parens, not a bare name
    assert "(gpt-4o" in out


def test_explain_llm_node_shows_marker_preserved(tmp_path):
    _, log = _run_pipeline(tmp_path)
    viol = next(e for e in log.events if e["event"] == "violation")
    sel = ExplainSelector.parse(f"step:{viol['step']}")
    out = render_explain(log, sel)
    assert "marker:" in out and "preserved" in out


def test_explain_tool_node_shows_source_location(tmp_path):
    _, log = _run_pipeline(tmp_path)
    # Step 1 is the tool_call for lookup_customer
    sel = ExplainSelector.parse("step:1")
    out = render_explain(log, sel)
    # lookup_customer has labels_out=[pii], so source location line is emitted
    assert "└─ labels declared at" in out


def test_explain_rule_fired_cites_policy_line(tmp_path):
    _, log = _run_pipeline(tmp_path)
    viol = next(e for e in log.events if e["event"] == "violation")
    sel = ExplainSelector.parse(f"step:{viol['step']}")
    out = render_explain(log, sel)
    # Policy line citation in the form [policy.fw:N]
    assert "[policy.fw:" in out
    # The rule text must appear
    assert "forbid" in out.lower()


def test_explain_decision_forbid_present(tmp_path):
    _, log = _run_pipeline(tmp_path)
    viol = next(e for e in log.events if e["event"] == "violation")
    sel = ExplainSelector.parse(f"step:{viol['step']}")
    out = render_explain(log, sel)
    assert "  └─ decision:    FORBID" in out


def test_explain_violation_line_names_sink(tmp_path):
    _, log = _run_pipeline(tmp_path)
    viol = next(e for e in log.events if e["event"] == "violation")
    sel = ExplainSelector.parse(f"step:{viol['step']}")
    out = render_explain(log, sel)
    assert "└─ violation:   sink=send_email" in out


def test_explain_indentation_matches_readme_format(tmp_path):
    """Every 'from' node uses the 2+5*level-space indent from README §8."""
    _, log = _run_pipeline(tmp_path)
    viol = next(e for e in log.events if e["event"] == "violation")
    sel = ExplainSelector.parse(f"step:{viol['step']}")
    out = render_explain(log, sel)
    lines = out.splitlines()
    # Find the "from llm_call" line – should start with exactly 2 spaces + "└─ from"
    llm_lines = [l for l in lines if "from llm_call" in l]
    assert llm_lines, "No llm_call line in output"
    assert llm_lines[0].startswith("  └─ from llm_call")
    # The nested tool_call should start with 7 spaces + "└─ from"
    tool_lines = [l for l in lines if "from tool_call" in l and "send_email" not in l]
    assert tool_lines, "No tool_call predecessor line in output"
    assert tool_lines[0].startswith("       └─ from tool_call")


def test_explain_missing_step_returns_error_message(tmp_path):
    _, log = _run_pipeline(tmp_path)
    sel = ExplainSelector.parse("step:999")
    out = render_explain(log, sel)
    assert "not found" in out


# ---------------------------------------------------------------------------
# CLI integration
# ---------------------------------------------------------------------------


def test_cli_trace_explain_returns_zero(tmp_path, capsys):
    runlog_path, log = _run_pipeline(tmp_path)
    viol = next(e for e in log.events if e["event"] == "violation")
    rc = main(["trace", "show", str(runlog_path), "--explain", f"step:{viol['step']}:bytes:0-20"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "└─ from" in out
    assert "bytes 0-20" in out


def test_cli_trace_explain_missing_step_exits_nonzero(tmp_path, capsys):
    runlog_path, _ = _run_pipeline(tmp_path)
    rc = main(["trace", "show", str(runlog_path), "--explain", "step:999"])
    assert rc != 0
    err = capsys.readouterr().err
    assert "not found" in err


def test_cli_trace_explain_bad_selector_exits_nonzero(tmp_path, capsys):
    runlog_path, _ = _run_pipeline(tmp_path)
    rc = main(["trace", "show", str(runlog_path), "--explain", "stop:1"])
    assert rc == 2
    err = capsys.readouterr().err
    assert "ERROR" in err


def test_cli_trace_no_explain_dumps_graph(tmp_path, capsys):
    runlog_path, _ = _run_pipeline(tmp_path)
    rc = main(["trace", "show", str(runlog_path)])
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    assert data["run_id"]
    assert any(n["kind"] == "tool_call" for n in data["nodes"])


# ---------------------------------------------------------------------------
# Bytes selector narrows snippet
# ---------------------------------------------------------------------------


def test_bytes_selector_narrows_snippet(tmp_path):
    _, log = _run_pipeline(tmp_path)
    # Step 1 has a result_preview of "Customer c-77: Jane Doe, card..."
    sel_narrow = ExplainSelector.parse("step:1:bytes:0-8")
    out_narrow = render_explain(log, sel_narrow)
    first_line = out_narrow.splitlines()[0]
    assert "bytes 0-8" in first_line
    # Snippet should be at most 8 chars wide
    import re
    m = re.search(r'"([^"]*)"', first_line)
    assert m and len(m.group(1)) <= 8


# ---------------------------------------------------------------------------
# Step-only selector still shows full provenance
# ---------------------------------------------------------------------------


def test_step_only_selector_shows_full_chain(tmp_path):
    _, log = _run_pipeline(tmp_path)
    # Step 2 = llm_call; should trace back to lookup_customer
    sel = ExplainSelector.parse("step:2")
    out = render_explain(log, sel)
    assert "from llm_call" in out
    assert "from tool_call" in out
    assert "lookup_customer" in out
