"""Tests for compare_runs() / compare_run_files() decision-level diff.

Step 125: pin ``flowwarden/regression.py::compare_runs`` and the
``flowwarden regression-diff`` CLI subcommand.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from flowwarden import (
    FlowViolation,
    Label,
    compare_run_files,
    compare_runs,
    decision_diff_to_json,
    decision_diff_to_markdown,
    install,
    tool,
)
from flowwarden.cli import main
from flowwarden.regression import DecisionDiff, DecisionRecord, diff_to_json, diff_to_markdown
from flowwarden.runlog import RunLog
from flowwarden.tools import clear_registry


PII = Label("pii", level="confidential")


@pytest.fixture(autouse=True)
def _isolate():
    clear_registry()
    yield
    clear_registry()


def _policy() -> str:
    return (Path(__file__).parent / "fixtures" / "policy.fw").read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# Helpers — write minimal JSONL run-logs with known decision events
# ---------------------------------------------------------------------------


def _write_run(path: Path, decisions: list[dict]) -> Path:
    """Write a synthetic run-log with the given decision events."""
    events = [
        {"event": "run_start", "run_id": path.stem, "policy_version": "policy.fw@v0", "ts": 0.0},
        {"event": "run_end", "run_id": path.stem, "graph_hash": "sha256:abc", "response_text": ""},
    ]
    for i, dec in enumerate(decisions, start=1):
        events.insert(-1, {"event": "decision", "step": i, **dec})
    with path.open("w", encoding="utf-8") as fh:
        for ev in events:
            fh.write(json.dumps(ev, sort_keys=True) + "\n")
    return path


def _clean_run(tmp_path: Path, name: str) -> Path:
    """A real run-log from the flowwarden runtime (one violation)."""
    @tool(returns=PII)
    def lookup_customer(customer_id: str) -> str:
        return f"Customer {customer_id}: Jane Doe ssn 123-45-6789"

    @tool(accepts={"to": "external", "body": "external"})
    def send_email(to: str, body: str) -> None:
        return None

    runlog_path = tmp_path / f"{name}.jsonl"
    with install(_policy()) as run:
        record = lookup_customer("c-1")
        body = run.llm_call(
            f"Draft: {record}",
            model="gpt-4o-2026-03",
            rewrite=lambda s: f"Sure - {s} (end)",
        )
        with pytest.raises(FlowViolation):
            send_email(to="audit@example.com", body=body)
        run.write_runlog(runlog_path, response_text=body)
    clear_registry()
    return runlog_path


# ---------------------------------------------------------------------------
# Unit tests for compare_runs() with synthetic run-logs
# ---------------------------------------------------------------------------


def test_identical_runs_produce_clean_diff(tmp_path: Path):
    same_decs = [
        {"rule": "forbid pii flow_to email", "rule_line": 1, "fired": True, "decision": "FORBID"},
    ]
    a = _write_run(tmp_path / "a.jsonl", same_decs)
    b = _write_run(tmp_path / "b.jsonl", same_decs)
    diff = compare_run_files(a, b)
    assert diff.is_clean
    assert diff.added == []
    assert diff.removed == []
    assert diff.changed == []


def test_new_decision_in_current_appears_as_added(tmp_path: Path):
    decs_a = [{"rule": "forbid pii flow_to email", "rule_line": 1, "fired": True, "decision": "FORBID"}]
    decs_b = [
        {"rule": "forbid pii flow_to email", "rule_line": 1, "fired": True, "decision": "FORBID"},
        {"rule": "forbid secret flow_to llm_call", "rule_line": 2, "fired": True, "decision": "FORBID"},
    ]
    a = _write_run(tmp_path / "a.jsonl", decs_a)
    b = _write_run(tmp_path / "b.jsonl", decs_b)
    diff = compare_run_files(a, b)
    assert not diff.is_clean
    assert len(diff.added) == 1
    assert diff.added[0].rule == "forbid secret flow_to llm_call"
    assert diff.removed == []
    assert diff.changed == []


def test_decision_removed_from_current_appears_as_removed(tmp_path: Path):
    decs_a = [
        {"rule": "forbid pii flow_to email", "rule_line": 1, "fired": True, "decision": "FORBID"},
        {"rule": "forbid secret flow_to llm_call", "rule_line": 2, "fired": True, "decision": "FORBID"},
    ]
    decs_b = [{"rule": "forbid pii flow_to email", "rule_line": 1, "fired": True, "decision": "FORBID"}]
    a = _write_run(tmp_path / "a.jsonl", decs_a)
    b = _write_run(tmp_path / "b.jsonl", decs_b)
    diff = compare_run_files(a, b)
    assert not diff.is_clean
    assert diff.added == []
    assert len(diff.removed) == 1
    assert diff.removed[0].rule == "forbid secret flow_to llm_call"
    assert diff.changed == []


def test_changed_outcome_for_same_rule_appears_as_changed(tmp_path: Path):
    decs_a = [{"rule": "forbid pii flow_to email", "rule_line": 1, "fired": True, "decision": "ALLOW"}]
    decs_b = [{"rule": "forbid pii flow_to email", "rule_line": 1, "fired": True, "decision": "FORBID"}]
    a = _write_run(tmp_path / "a.jsonl", decs_a)
    b = _write_run(tmp_path / "b.jsonl", decs_b)
    diff = compare_run_files(a, b)
    assert not diff.is_clean
    assert diff.added == []
    assert diff.removed == []
    assert len(diff.changed) == 1
    ch = diff.changed[0]
    assert ch.rule == "forbid pii flow_to email"
    assert ch.old_decision == "ALLOW"
    assert ch.new_decision == "FORBID"


def test_count_increase_appears_as_added_entries(tmp_path: Path):
    """If the same (rule, decision) pair fires twice in B vs once in A, the extra is added."""
    dec = {"rule": "forbid pii flow_to email", "rule_line": 1, "fired": True, "decision": "FORBID"}
    a = _write_run(tmp_path / "a.jsonl", [dec])
    b = _write_run(tmp_path / "b.jsonl", [dec, dec])
    diff = compare_run_files(a, b)
    assert len(diff.added) == 1
    assert diff.removed == []
    assert diff.changed == []


def test_empty_runs_produce_clean_diff(tmp_path: Path):
    a = _write_run(tmp_path / "a.jsonl", [])
    b = _write_run(tmp_path / "b.jsonl", [])
    diff = compare_run_files(a, b)
    assert diff.is_clean


def test_compare_runs_accepts_runlog_objects(tmp_path: Path):
    """compare_runs() takes RunLog objects, not paths."""
    decs_a = [{"rule": "forbid pii flow_to email", "rule_line": 1, "fired": True, "decision": "FORBID"}]
    decs_b: list[dict] = []
    a = _write_run(tmp_path / "a.jsonl", decs_a)
    b = _write_run(tmp_path / "b.jsonl", decs_b)
    diff = compare_runs(RunLog.read(a), RunLog.read(b))
    assert len(diff.removed) == 1


# ---------------------------------------------------------------------------
# JSON / Markdown serialisation
# ---------------------------------------------------------------------------


def test_diff_to_json_clean(tmp_path: Path):
    a = _write_run(tmp_path / "a.jsonl", [])
    b = _write_run(tmp_path / "b.jsonl", [])
    diff = compare_run_files(a, b)
    obj = json.loads(diff_to_json(diff))
    assert obj == {"added": [], "removed": [], "changed": []}


def test_diff_to_json_with_changes(tmp_path: Path):
    decs_a = [{"rule": "forbid r1", "rule_line": 1, "fired": True, "decision": "FORBID"}]
    decs_b = [{"rule": "forbid r2", "rule_line": 2, "fired": True, "decision": "FORBID"}]
    a = _write_run(tmp_path / "a.jsonl", decs_a)
    b = _write_run(tmp_path / "b.jsonl", decs_b)
    diff = compare_run_files(a, b)
    obj = json.loads(diff_to_json(diff))
    assert len(obj["added"]) == 1
    assert obj["added"][0]["rule"] == "forbid r2"
    assert len(obj["removed"]) == 1
    assert obj["removed"][0]["rule"] == "forbid r1"


def test_diff_to_markdown_clean(tmp_path: Path):
    a = _write_run(tmp_path / "a.jsonl", [])
    b = _write_run(tmp_path / "b.jsonl", [])
    diff = compare_run_files(a, b)
    md = diff_to_markdown(diff)
    assert "No decision changes" in md


def test_diff_to_markdown_shows_sections(tmp_path: Path):
    decs_a = [{"rule": "forbid r1", "rule_line": 1, "fired": True, "decision": "FORBID"}]
    decs_b = [{"rule": "forbid r2", "rule_line": 2, "fired": True, "decision": "FORBID"}]
    a = _write_run(tmp_path / "a.jsonl", decs_a)
    b = _write_run(tmp_path / "b.jsonl", decs_b)
    diff = compare_run_files(a, b)
    md = diff_to_markdown(diff)
    assert "Added decisions" in md
    assert "Removed decisions" in md
    assert "forbid r2" in md
    assert "forbid r1" in md


def test_decision_diff_to_json_exported(tmp_path: Path):
    """decision_diff_to_json is exported from flowwarden package."""
    a = _write_run(tmp_path / "a.jsonl", [])
    b = _write_run(tmp_path / "b.jsonl", [])
    diff = compare_run_files(a, b)
    out = decision_diff_to_json(diff)
    assert json.loads(out) == {"added": [], "removed": [], "changed": []}


def test_decision_diff_to_markdown_exported(tmp_path: Path):
    """decision_diff_to_markdown is exported from flowwarden package."""
    a = _write_run(tmp_path / "a.jsonl", [])
    b = _write_run(tmp_path / "b.jsonl", [])
    diff = compare_run_files(a, b)
    md = decision_diff_to_markdown(diff)
    assert "No decision changes" in md


# ---------------------------------------------------------------------------
# End-to-end with real run-logs
# ---------------------------------------------------------------------------


def test_compare_real_clean_runs_is_clean(tmp_path: Path):
    """Two structurally identical clean runs produce a clean diff."""
    a = _clean_run(tmp_path, "a")
    b = _clean_run(tmp_path, "b")
    diff = compare_run_files(a, b)
    assert diff.is_clean


# ---------------------------------------------------------------------------
# CLI: flowwarden regression-diff
# ---------------------------------------------------------------------------


def test_cli_regression_diff_clean_returns_zero(tmp_path: Path):
    a = _write_run(tmp_path / "a.jsonl", [])
    b = _write_run(tmp_path / "b.jsonl", [])
    rc = main(["regression-diff", str(a), str(b)])
    assert rc == 0


def test_cli_regression_diff_with_changes_returns_zero_by_default(tmp_path: Path):
    """Without --fail-on-diff, even a non-clean diff exits 0."""
    decs_a = [{"rule": "forbid r1", "rule_line": 1, "fired": True, "decision": "FORBID"}]
    decs_b = [{"rule": "forbid r2", "rule_line": 2, "fired": True, "decision": "FORBID"}]
    a = _write_run(tmp_path / "a.jsonl", decs_a)
    b = _write_run(tmp_path / "b.jsonl", decs_b)
    rc = main(["regression-diff", str(a), str(b)])
    assert rc == 0


def test_cli_regression_diff_fail_on_diff(tmp_path: Path):
    decs_a = [{"rule": "forbid r1", "rule_line": 1, "fired": True, "decision": "FORBID"}]
    decs_b: list[dict] = []
    a = _write_run(tmp_path / "a.jsonl", decs_a)
    b = _write_run(tmp_path / "b.jsonl", decs_b)
    rc = main(["regression-diff", str(a), str(b), "--fail-on-diff"])
    assert rc == 1


def test_cli_regression_diff_json_output(tmp_path: Path):
    decs_a: list[dict] = []
    decs_b = [{"rule": "forbid r2", "rule_line": 2, "fired": True, "decision": "FORBID"}]
    a = _write_run(tmp_path / "a.jsonl", decs_a)
    b = _write_run(tmp_path / "b.jsonl", decs_b)
    out_file = tmp_path / "diff.json"
    rc = main(["regression-diff", str(a), str(b), "--format", "json", "--output", str(out_file)])
    assert rc == 0
    obj = json.loads(out_file.read_text(encoding="utf-8"))
    assert len(obj["added"]) == 1
    assert obj["added"][0]["rule"] == "forbid r2"
    assert obj["removed"] == []
    assert obj["changed"] == []


def test_cli_regression_diff_missing_file(tmp_path: Path):
    rc = main(["regression-diff", str(tmp_path / "missing.jsonl"), str(tmp_path / "also.jsonl")])
    assert rc == 2
