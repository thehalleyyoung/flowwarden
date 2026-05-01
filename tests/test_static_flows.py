"""End-to-end static dataflow analyser tests.

Drives ``flowwarden.static.analyse_flows`` over a real sample agent
(tests/fixtures/agent_app.py) plus the policy fixture, verifies the
exact source→sink flows discovered, the label propagation through
f-strings / concat / .format(), and the SARIF/JSON shape produced by
``flowwarden static --policy ... --sarif ...`` on the CLI.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from flowwarden import parse_policy
from flowwarden.cli import main
from flowwarden.static import analyse_flows, discover_tools, to_sarif


FIX = Path(__file__).parent / "fixtures"
AGENT_FILE = FIX / "agent_app.py"
POLICY_FILE = FIX / "policy.fw"


# ---------------------------------------------------------------------------
# Discovery & tool metadata
# ---------------------------------------------------------------------------


def test_discover_tools_extracts_label_hints(tmp_path: Path):
    shutil.copy(AGENT_FILE, tmp_path / "agent.py")
    tools = discover_tools(tmp_path)
    by_name = {t.name: t for t in tools}
    assert {"lookup_customer", "read_api_key", "summariser", "send_email", "write_log"} <= set(by_name)

    lc = by_name["lookup_customer"]
    assert lc.returns == "PII"
    assert [h.name for h in lc.return_labels] == ["pii"]
    assert lc.return_labels[0].attrs.get("level") == "confidential"

    se = by_name["send_email"]
    assert se.accepts == {"to": "'external'", "body": "'external'"}
    assert [h.name for h in se.accept_labels["body"]] == ["external"]


# ---------------------------------------------------------------------------
# Flow extraction
# ---------------------------------------------------------------------------


def _flows_into(result, sink):
    return [f for f in result.flows if f.sink_tool == sink]


def test_intra_procedural_flows_direct_assignment(tmp_path: Path):
    shutil.copy(AGENT_FILE, tmp_path / "agent.py")
    result = analyse_flows(tmp_path)
    email_flows = _flows_into(result, "send_email")
    # 5 handlers feed send_email: direct, fstring, format, concat, secret.
    assert len(email_flows) == 5

    pii_flows = [f for f in email_flows if "pii" in f.label_names()]
    assert len(pii_flows) == 4
    assert all(f.source_tool == "lookup_customer" for f in pii_flows)
    assert all(f.sink_arg == "body" for f in pii_flows)

    secret_flows = [f for f in email_flows if "secret" in f.label_names()]
    assert len(secret_flows) == 1
    assert secret_flows[0].source_tool == "read_api_key"


def test_summariser_flow_is_present_but_allowed(tmp_path: Path):
    shutil.copy(AGENT_FILE, tmp_path / "agent.py")
    result = analyse_flows(tmp_path)
    sumf = _flows_into(result, "summariser")
    assert len(sumf) == 1
    assert sumf[0].source_tool == "lookup_customer"
    assert sumf[0].label_names() == ["pii"]


def test_no_spurious_flows_for_pure_literals(tmp_path: Path):
    shutil.copy(AGENT_FILE, tmp_path / "agent.py")
    result = analyse_flows(tmp_path)
    # write_log is only called with a literal string, so no flows.
    assert _flows_into(result, "write_log") == []


# ---------------------------------------------------------------------------
# Policy evaluation
# ---------------------------------------------------------------------------


def test_policy_violations_match_forbidden_flows(tmp_path: Path):
    shutil.copy(AGENT_FILE, tmp_path / "agent.py")
    policy = parse_policy(POLICY_FILE.read_text())
    result = analyse_flows(tmp_path, policy=policy)

    # PII into send_email: 4 violations (direct, fstring, format, concat).
    fw0010 = [v for v in result.violations if v.rule_id == "FW0010"]
    pii_email_violations = [
        v for v in fw0010
        if v.flow.sink_tool == "send_email" and "pii" in v.flow.label_names()
    ]
    assert len(pii_email_violations) == 4

    # accepts=external on send_email is exceeded by both pii and secret —
    # FW0011 fires for the secret flow (FW0010 wins for pii flows).
    fw0011 = [v for v in result.violations if v.rule_id == "FW0011"]
    assert any(
        v.flow.sink_tool == "send_email" and "secret" in v.flow.label_names()
        for v in fw0011
    )

    # The summariser flow is policy-allowed: no violation cites it.
    assert all(v.flow.sink_tool != "summariser" for v in result.violations)

    # Policy-line back-reference is populated for forbid violations.
    for v in fw0010:
        assert v.policy_line > 0
        assert "send_email" in v.rule_text or "*" in v.rule_text or "llm_call" in v.rule_text


def test_violation_levels_and_messages_are_actionable(tmp_path: Path):
    shutil.copy(AGENT_FILE, tmp_path / "agent.py")
    policy = parse_policy(POLICY_FILE.read_text())
    result = analyse_flows(tmp_path, policy=policy)
    sample = result.violations[0]
    assert sample.level == "error"
    assert sample.flow.line > 0
    assert "->" in sample.message or "flow" in sample.message.lower()


# ---------------------------------------------------------------------------
# SARIF emission
# ---------------------------------------------------------------------------


def test_sarif_contains_rules_and_results(tmp_path: Path):
    shutil.copy(AGENT_FILE, tmp_path / "agent.py")
    policy = parse_policy(POLICY_FILE.read_text())
    result = analyse_flows(tmp_path, policy=policy)
    sarif = to_sarif(result)
    assert sarif["version"] == "2.1.0"
    rules = sarif["runs"][0]["tool"]["driver"]["rules"]
    rule_ids = {r["id"] for r in rules}
    assert {"FW0001", "FW0010", "FW0011"} <= rule_ids

    results = sarif["runs"][0]["results"]
    rule_id_counts: dict[str, int] = {}
    for r in results:
        rule_id_counts[r["ruleId"]] = rule_id_counts.get(r["ruleId"], 0) + 1
    # one FW0001 per @tool def discovered
    assert rule_id_counts["FW0001"] == len(result.tools)
    # at least the four PII-email flows + at least one secret flow
    assert rule_id_counts.get("FW0010", 0) >= 4
    assert rule_id_counts.get("FW0011", 0) >= 1

    # Each result has a physicalLocation pointing into the agent file.
    for r in results:
        loc = r["locations"][0]["physicalLocation"]
        assert loc["region"]["startLine"] >= 1
        assert loc["artifactLocation"]["uri"].endswith(".py")


# ---------------------------------------------------------------------------
# CLI plumbing — drives main() with --policy + --sarif end to end
# ---------------------------------------------------------------------------


def test_cli_static_with_policy_returns_nonzero_on_violations(tmp_path: Path, capsys):
    shutil.copy(AGENT_FILE, tmp_path / "agent.py")
    sarif_path = tmp_path / "report.sarif"
    rc = main([
        "static", str(tmp_path),
        "--policy", str(POLICY_FILE),
        "--sarif", str(sarif_path),
    ])
    assert rc == 1, "violations present should exit non-zero"
    out = capsys.readouterr().out
    report = json.loads(out)
    assert report["violations"], "report must list at least one violation"
    assert any(v["rule_id"] == "FW0010" for v in report["violations"])
    sarif_doc = json.loads(sarif_path.read_text())
    assert sarif_doc["version"] == "2.1.0"


def test_cli_static_no_fail_flag_overrides_exit(tmp_path: Path, capsys):
    shutil.copy(AGENT_FILE, tmp_path / "agent.py")
    rc = main([
        "static", str(tmp_path),
        "--policy", str(POLICY_FILE),
        "--no-fail",
    ])
    assert rc == 0


def test_cli_static_without_policy_is_pure_discovery(tmp_path: Path, capsys):
    shutil.copy(AGENT_FILE, tmp_path / "agent.py")
    rc = main(["static", str(tmp_path)])
    assert rc == 0
    out = capsys.readouterr().out
    report = json.loads(out)
    assert report["violations"] == []
    assert report["flows"], "flows must still be reported even without a policy"


def test_cli_static_bad_policy_returns_two(tmp_path: Path, capsys):
    bad = tmp_path / "broken.fw"
    bad.write_text("nonsense statement here\n")
    shutil.copy(AGENT_FILE, tmp_path / "agent.py")
    rc = main(["static", str(tmp_path), "--policy", str(bad)])
    assert rc == 2


# ---------------------------------------------------------------------------
# End-to-end: launch the CLI as a subprocess against the fixture and
# assert the SARIF report contains a forbidden-flow result for the
# canonical PII-from-CRM-to-email line in the agent.
# ---------------------------------------------------------------------------


def test_cli_subprocess_emits_actionable_sarif(tmp_path: Path):
    shutil.copy(AGENT_FILE, tmp_path / "agent.py")
    sarif_path = tmp_path / "out.sarif"
    proc = subprocess.run(
        [
            sys.executable, "-m", "flowwarden",
            "static", str(tmp_path),
            "--policy", str(POLICY_FILE),
            "--sarif", str(sarif_path),
        ],
        cwd=Path(__file__).resolve().parents[1],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 1, proc.stderr
    sarif = json.loads(sarif_path.read_text())
    fw0010_results = [r for r in sarif["runs"][0]["results"] if r["ruleId"] == "FW0010"]
    assert fw0010_results, "expected at least one FW0010 ForbiddenFlow result"
    # Each FW0010 must carry the labels and sink it caught.
    sample = fw0010_results[0]
    props = sample.get("properties", {})
    assert props["sink_tool"] == "send_email"
    assert "pii" in props["labels"]
