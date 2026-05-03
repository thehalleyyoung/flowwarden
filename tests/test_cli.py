"""CLI smoke + end-to-end tests with strict numeric thresholds."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from flowwarden.cli import main


FIXTURES = Path(__file__).parent / "fixtures"


def test_static_command(tmp_path: Path, capsys):
    (tmp_path / "a.py").write_text(
        "from flowwarden import tool\n@tool()\ndef foo(): pass\n"
    )
    rc = main(["static", str(tmp_path)])
    assert rc == 0
    out = capsys.readouterr().out
    data = json.loads(out)
    # Strict: exactly one tool, named foo, with the right shape.
    assert len(data["tools"]) == 1
    tool = data["tools"][0]
    assert tool["name"] == "foo"
    assert tool["file"].endswith("a.py")
    assert tool["line"] == 3
    assert data["version"] == "0.0.1"
    assert data["flows"] == []
    assert data["violations"] == []


def test_policy_lint(tmp_path: Path, capsys):
    p = tmp_path / "p.fw"
    p.write_text("forbid label(pii) flow_to tool(send_email).\n")
    rc = main(["policy", "lint", str(p)])
    assert rc == 0
    out = capsys.readouterr().out
    assert "OK: 1 rule" in out
    assert "forbid" in out
    assert "send_email" in out


def test_policy_lint_error(tmp_path: Path, capsys):
    p = tmp_path / "p.fw"
    p.write_text("forbid badness\n")
    rc = main(["policy", "lint", str(p)])
    assert rc == 1


def test_policy_lint_real_fixture(capsys):
    rc = main(["policy", "lint", str(FIXTURES / "policy.fw")])
    assert rc == 0
    out = capsys.readouterr().out
    # The fixture has 4 forbid/allow rules + 2 require rules = 6 rules
    # plus 1 config entry. Numeric: at least 6 rules detected.
    assert "OK: " in out
    # Parse rule count out of "OK: N rule(s), M config entries"
    head = out.splitlines()[0]
    n_rules = int(head.split("OK: ")[1].split(" rule")[0])
    n_cfg = int(head.split(", ")[1].split(" config")[0])
    assert n_rules == 6, f"expected 6 rules from fixture policy.fw, got {n_rules}"
    assert n_cfg == 1, f"expected 1 config entry, got {n_cfg}"


def test_static_e2e_real_fixture_detects_pii_violations(tmp_path: Path, capsys):
    """End-to-end: real fixture agent_app.py + real policy.fw.

    Asserts the static analyser finds the PII-to-send_email leaks the
    fixture was hand-crafted to contain (direct, f-string, format, concat
    + the SECRET-to-email leak).
    """
    # Copy fixture into an isolated dir so the analyser only sees it.
    src = (FIXTURES / "agent_app.py").read_text()
    (tmp_path / "agent.py").write_text(src)
    rc = main(
        [
            "static",
            str(tmp_path),
            "--policy",
            str(FIXTURES / "policy.fw"),
            "--no-fail",
        ]
    )
    assert rc == 0
    data = json.loads(capsys.readouterr().out)

    tool_names = {t["name"] for t in data["tools"]}
    assert {"lookup_customer", "read_api_key", "summariser",
            "send_email", "write_log"}.issubset(tool_names)
    assert len(data["tools"]) >= 5

    # Numeric threshold: the four PII handlers each produce at least
    # one PII->send_email flow. We expect strictly >= 4 such flows.
    pii_to_email = [
        f for f in data["flows"]
        if f["sink_tool"] == "send_email" and "pii" in f["labels"]
    ]
    assert len(pii_to_email) >= 4, (
        f"expected >= 4 PII->send_email flows, got {len(pii_to_email)}: "
        f"{pii_to_email}"
    )

    # And at least one secret->send_email flow.
    secret_to_email = [
        f for f in data["flows"]
        if f["sink_tool"] == "send_email" and "secret" in f["labels"]
    ]
    assert len(secret_to_email) >= 1

    # Violations: policy forbids pii->send_email, so each PII flow
    # produces a violation. >= 4 error-level violations expected.
    pii_violations = [
        v for v in data["violations"]
        if v["sink_tool"] == "send_email" and "pii" in v["labels"]
        and v["level"] == "error"
    ]
    assert len(pii_violations) >= 4, (
        f"expected >= 4 PII violations, got {len(pii_violations)}"
    )

    # Sanity: no violation falsely accuses the safe-summary handler.
    safe_violations = [
        v for v in data["violations"]
        if v["sink_tool"] == "summariser"
    ]
    assert safe_violations == [], (
        f"summariser should be allow-listed for PII, got {safe_violations}"
    )


def test_static_command_returns_nonzero_on_violation_without_no_fail(
    tmp_path: Path, capsys
):
    src = (FIXTURES / "agent_app.py").read_text()
    (tmp_path / "agent.py").write_text(src)
    rc = main(
        ["static", str(tmp_path), "--policy", str(FIXTURES / "policy.fw")]
    )
    # Errors present -> exit code 1 when --no-fail is NOT passed.
    assert rc == 1
    capsys.readouterr()


def test_static_sarif_output(tmp_path: Path, capsys):
    src = (FIXTURES / "agent_app.py").read_text()
    (tmp_path / "agent.py").write_text(src)
    sarif_path = tmp_path / "out.sarif"
    rc = main(
        [
            "static",
            str(tmp_path),
            "--policy",
            str(FIXTURES / "policy.fw"),
            "--sarif",
            str(sarif_path),
            "--no-fail",
        ]
    )
    assert rc == 0
    capsys.readouterr()
    assert sarif_path.exists()
    sarif = json.loads(sarif_path.read_text())
    # SARIF v2.1.0 must have version + runs[].
    assert sarif.get("version", "").startswith("2.")
    assert isinstance(sarif.get("runs"), list)
    assert len(sarif["runs"]) >= 1
    results = sarif["runs"][0].get("results", [])
    assert len(results) >= 4, (
        f"expected >= 4 SARIF results from fixture, got {len(results)}"
    )
