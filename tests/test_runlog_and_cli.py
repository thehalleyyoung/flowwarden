"""End-to-end tests for the run-log → trace → attest → verify pipeline.

This is the README §7 CLI surface plus README §8 "explain view" wired
against a real PII-leak fixture pipeline (not mocks).

Per CONSTITUTION rule 3a / runbook fc7a0f the e2e fixture path goes
through the full user-facing pipeline:

  1. Run a real agent (lookup_customer → llm_call → send_email).
  2. Persist the run as JSONL via ``AgentRun.write_runlog``.
  3. Reload via ``flowwarden trace`` and assert the explain view
     names the right tools and renders the policy decision.
  4. Sign via ``flowwarden attest`` and verify via ``flowwarden verify``.
  5. Tampering must invalidate verification.
"""
from __future__ import annotations

import json
import os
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
    return f"Customer {customer_id}: Jane Doe, ssn 123-45-6789, card 4111-1111-1111-1234"


@tool(accepts={"to": "external", "body": "external"})
def send_email(to: str, body: str) -> None:
    return None


def _drive_real_pipeline(tmp_path: Path) -> tuple[Path, str]:
    """Run the full PII pipeline and persist the run-log; return (path, run_id)."""
    runlog_path = tmp_path / "run.jsonl"
    response_text = ""
    with install(_policy()) as run:
        record = lookup_customer("c-77")
        response_text = run.llm_call(
            f"Please draft an email body using this record: {record}",
            model="gpt-4o-2026-03",
            rewrite=lambda s: f"Sure - {s} (end)",
        )
        with pytest.raises(FlowViolation):
            send_email(to="audit@example.com", body=response_text)
        run.write_runlog(runlog_path, response_text=response_text)
        run_id = run.run_id
    return runlog_path, run_id


# ---------------------------------------------------------------------------
# RunLog round-trip
# ---------------------------------------------------------------------------


def test_runlog_roundtrip_reconstructs_full_graph(tmp_path: Path):
    path, run_id = _drive_real_pipeline(tmp_path)
    log = RunLog.read(path)
    assert log.run_id() == run_id
    assert log.policy_version() == "policy.fw@v0"
    assert log.response_text().startswith("Sure - ")
    # Events present: run_start + tool_call + decision + llm_call + decision + violation + tool_call(FORBID) + run_end
    kinds = [e["event"] for e in log.events]
    assert kinds[0] == "run_start"
    assert kinds[-1] == "run_end"
    assert kinds.count("tool_call") >= 2  # lookup_customer + send_email(FORBID)
    assert kinds.count("llm_call") == 1
    assert kinds.count("violation") == 1
    # Reconstructed graph
    graph = log.to_graph()
    assert any(n.kind == "tool_call" and n.name == "lookup_customer" for n in graph.nodes)
    assert any(n.kind == "tool_call" and n.name == "send_email" and n.policy_decision == "FORBID" for n in graph.nodes)
    assert any(n.kind == "llm_call" for n in graph.nodes)
    # PII inheritance survives the roundtrip
    assert any("pii" in entry["labels"] for entry in graph.label_inheritance)


# ---------------------------------------------------------------------------
# Explain selector + trace CLI
# ---------------------------------------------------------------------------


def test_explain_selector_parser():
    s = ExplainSelector.parse("step:5")
    assert s.step == 5 and s.bytes_lo is None
    s = ExplainSelector.parse("step:7:output")
    assert s.step == 7 and s.field == "output"
    s = ExplainSelector.parse("step:9:bytes:12-40")
    assert s.step == 9 and s.bytes_lo == 12 and s.bytes_hi == 40
    with pytest.raises(ValueError):
        ExplainSelector.parse("nope")
    with pytest.raises(ValueError):
        ExplainSelector.parse("step:nan")
    with pytest.raises(ValueError):
        ExplainSelector.parse("step:1:bytes")


def test_render_explain_names_tools_and_policy(tmp_path: Path):
    path, _ = _drive_real_pipeline(tmp_path)
    log = RunLog.read(path)
    # Find the violation step.
    viol = next(e for e in log.events if e["event"] == "violation")
    sel = ExplainSelector.parse(f"step:{viol['step']}")
    out = render_explain(log, sel)
    assert "step:" in out
    assert "tool_call" in out
    assert "lookup_customer" in out
    assert "violation:" in out
    assert "send_email" in out


def test_cli_trace_explain(tmp_path: Path, capsys):
    path, _ = _drive_real_pipeline(tmp_path)
    log = RunLog.read(path)
    viol = next(e for e in log.events if e["event"] == "violation")
    rc = main(["trace", str(path), "--explain", f"step:{viol['step']}:bytes:0-20"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "lookup_customer" in out
    assert "violation:" in out
    assert "bytes 0-20" in out


def test_cli_trace_default_dumps_graph(tmp_path: Path, capsys):
    path, _ = _drive_real_pipeline(tmp_path)
    rc = main(["trace", str(path)])
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    assert data["run_id"]
    assert any(n["kind"] == "tool_call" for n in data["nodes"])


def test_cli_trace_bad_selector(tmp_path: Path, capsys):
    path, _ = _drive_real_pipeline(tmp_path)
    rc = main(["trace", str(path), "--explain", "stop:1"])
    assert rc == 2
    err = capsys.readouterr().err
    assert "ERROR" in err


# ---------------------------------------------------------------------------
# attest / verify CLI
# ---------------------------------------------------------------------------


def test_cli_attest_then_verify_roundtrip(tmp_path: Path, capsys):
    os.environ["FLOWWARDEN_SIGNING_KEY"] = "rotate-me"
    path, _ = _drive_real_pipeline(tmp_path)
    out_att = tmp_path / "attestation.json"
    rc = main(["attest", str(path), "--policy",
               str(Path(__file__).parent / "fixtures" / "policy.fw"),
               "--output", str(out_att)])
    assert rc == 0
    body = json.loads(out_att.read_text())
    assert body["sig"].startswith("hmac-sha256:")
    assert body["policy_version"].startswith("policy.fw@sha256:")
    assert body["run_id"]
    assert body["response_hash"].startswith("sha256:")
    assert body["provenance_graph_hash"].startswith("sha256:")
    # decisions in attestation
    assert any(d["decision"] == "FORBID" for d in body["policy_decisions"])

    rc = main(["verify", str(out_att)])
    assert rc == 0
    assert "verified" in capsys.readouterr().out


def test_cli_verify_detects_tampering(tmp_path: Path, capsys):
    os.environ["FLOWWARDEN_SIGNING_KEY"] = "rotate-me"
    path, _ = _drive_real_pipeline(tmp_path)
    out_att = tmp_path / "attestation.json"
    main(["attest", str(path), "--output", str(out_att)])
    body = json.loads(out_att.read_text())
    body["response_hash"] = "sha256:deadbeef"
    out_att.write_text(json.dumps(body))
    capsys.readouterr()  # drain
    rc = main(["verify", str(out_att)])
    assert rc == 1
    assert "FAIL" in capsys.readouterr().err


def test_cli_verify_wrong_key(tmp_path: Path, capsys):
    os.environ["FLOWWARDEN_SIGNING_KEY"] = "key-A"
    path, _ = _drive_real_pipeline(tmp_path)
    out_att = tmp_path / "attestation.json"
    main(["attest", str(path), "--output", str(out_att)])
    capsys.readouterr()
    os.environ["FLOWWARDEN_SIGNING_KEY"] = "key-B"
    rc = main(["verify", str(out_att)])
    assert rc == 1


# ---------------------------------------------------------------------------
# bench CLI
# ---------------------------------------------------------------------------


def test_cli_bench_reports_per_perturbation_recovery(capsys):
    rc = main(["bench", "--tools", "5", "--depth", "3", "--seed", "42"])
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    assert data["total_segments"] == 15
    by_name = {r["perturbation"]: r for r in data["results"]}
    # identity must always preserve the marker
    assert by_name["identity"]["marker_preservation"] == 1.0
    # strip_markers must always lose the marker
    assert by_name["strip_markers"]["marker_preservation"] == 0.0
    # And approx recovery should kick in for at least some stripped cases
    assert by_name["strip_markers"]["approx_recovery"] > 0.0


# ---------------------------------------------------------------------------
# static --sarif
# ---------------------------------------------------------------------------


def test_cli_static_emits_sarif(tmp_path: Path, capsys):
    src = tmp_path / "agent.py"
    src.write_text(
        "from flowwarden import tool\n"
        "@tool(returns='pii')\n"
        "def lookup(): pass\n"
        "@tool(accepts={'body': 'external'})\n"
        "def send(body): pass\n"
    )
    sarif_path = tmp_path / "out.sarif"
    rc = main(["static", str(tmp_path), "--sarif", str(sarif_path)])
    assert rc == 0
    sarif = json.loads(sarif_path.read_text())
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "flowwarden"
    rule_ids = {r["ruleId"] for r in sarif["runs"][0]["results"]}
    assert "FW0001" in rule_ids
    names = " ".join(r["message"]["text"] for r in sarif["runs"][0]["results"])
    assert "lookup" in names and "send" in names
