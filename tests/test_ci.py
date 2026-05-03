"""Tests for the m7 CI integration package (flowwarden.ci).

End-to-end:
* run the static analyser on the existing tests/fixtures/agent_app.py
  with the existing policy.fw (real fixture, no mocks),
* feed the SARIF through every ci helper, and
* drive the new ``flowwarden ci`` CLI surface.
"""
from __future__ import annotations

import json
import os
import shutil
from pathlib import Path

import pytest
import yaml

from flowwarden import parse_policy
from flowwarden.cli import main
from flowwarden.static import analyse_flows, to_sarif
from flowwarden.ci import (
    ACTION_YML,
    GITLAB_CI_YML,
    add_partial_fingerprints,
    diff_against_baseline,
    extract_baseline,
    fingerprint_result,
    iter_results,
    severity_filter,
    summarise,
    to_gitlab_codequality,
    to_pr_comment,
    to_step_summary,
    to_workflow_commands,
)
from flowwarden.ci.sarif import SARIF_LEVELS

FIX = Path(__file__).parent / "fixtures"
AGENT_FILE = FIX / "agent_app.py"
POLICY_FILE = FIX / "policy.fw"


# ---------------------------------------------------------------------------
# Fixture: a real SARIF document built from the real agent_app fixture
# ---------------------------------------------------------------------------


@pytest.fixture
def real_sarif(tmp_path: Path) -> dict:
    shutil.copy(AGENT_FILE, tmp_path / "agent.py")
    policy = parse_policy(POLICY_FILE.read_text(encoding="utf-8"))
    result = analyse_flows(tmp_path, policy=policy)
    sarif = to_sarif(result)
    # The agent_app fixture has multiple PII->send_email leaks; the
    # CI module is uninteresting on an empty SARIF so we sanity-check.
    assert any(r.get("ruleId") == "FW0010" for r in iter_results(sarif)), \
        "fixture should produce at least one FW0010 forbidden-flow result"
    return sarif


# ---------------------------------------------------------------------------
# Fingerprinting & severity gating
# ---------------------------------------------------------------------------


def test_fingerprint_is_stable_and_line_independent(real_sarif: dict):
    sarif = add_partial_fingerprints(real_sarif)
    fps = [r["partialFingerprints"]["flowwardenV1"] for r in iter_results(sarif)]
    assert all(isinstance(fp, str) and len(fp) == 16 for fp in fps)

    # Mutating only the line number must not change the fingerprint
    r = next(iter_results(sarif))
    fp_before = fingerprint_result(r)
    r2 = json.loads(json.dumps(r))
    r2["locations"][0]["physicalLocation"]["region"]["startLine"] = 9999
    assert fingerprint_result(r2) == fp_before


def test_severity_filter_drops_below_floor(real_sarif: dict):
    # The fixture mixes 'note' (FW0001 tool discovery) and 'error'
    # (FW0010 forbidden flows). Filtering to >=warning must drop notes.
    full = summarise(real_sarif)
    assert full["by_level"]["note"] > 0
    assert full["by_level"]["error"] > 0

    only_err = severity_filter(real_sarif, "error")
    s = summarise(only_err)
    assert s["by_level"]["note"] == 0
    assert s["by_level"]["warning"] == 0
    assert s["by_level"]["error"] == full["by_level"]["error"]

    with pytest.raises(ValueError):
        severity_filter(real_sarif, "bogus")


def test_severity_levels_constant():
    assert SARIF_LEVELS == ("note", "warning", "error")


# ---------------------------------------------------------------------------
# Baseline / diff
# ---------------------------------------------------------------------------


def test_extract_baseline_dedupes_and_is_sorted(real_sarif: dict):
    baseline = extract_baseline(real_sarif)
    assert baseline["schema"] == "flowwarden-ci-baseline"
    assert baseline["version"] == 1
    fps = [e["fingerprint"] for e in baseline["entries"]]
    assert fps == sorted(fps)
    # No duplicates after dedupe
    assert len(fps) == len(set(fps))
    # Re-extracting is byte-identical -> stable in code review
    assert extract_baseline(real_sarif) == baseline


def test_diff_against_full_baseline_marks_everything_unchanged(real_sarif):
    baseline = extract_baseline(real_sarif)
    diffed = diff_against_baseline(real_sarif, baseline, only_new=False)
    states = [r["baselineState"] for r in iter_results(diffed)]
    assert states and all(s == "unchanged" for s in states)
    s = summarise(diffed)
    assert s["new"] == 0
    assert s["unchanged"] == s["total"]


def test_diff_only_new_drops_baseline_entries(real_sarif):
    baseline = extract_baseline(real_sarif)
    diffed = diff_against_baseline(real_sarif, baseline, only_new=True)
    assert summarise(diffed)["total"] == 0


def test_diff_with_no_baseline_marks_everything_new(real_sarif):
    diffed = diff_against_baseline(real_sarif, None, only_new=False)
    s = summarise(diffed)
    assert s["new"] == s["total"] > 0


def test_diff_detects_absent_findings(real_sarif):
    baseline = extract_baseline(real_sarif)
    # Add a synthetic baseline fingerprint that does NOT appear in
    # the current SARIF -> absent_count should pick it up.
    baseline["entries"].append(
        {
            "fingerprint": "deadbeefdeadbeef",
            "ruleId": "FW0010",
            "level": "error",
            "uri": "ghost.py",
            "message": "phantom finding",
        }
    )
    diffed = diff_against_baseline(real_sarif, baseline, only_new=False)
    props = diffed["runs"][0]["properties"]["flowwardenBaseline"]
    assert props["absent_count"] >= 1
    assert props["new_count"] == 0


def test_diff_rejects_non_flowwarden_baseline(real_sarif):
    with pytest.raises(ValueError):
        diff_against_baseline(real_sarif, {"unrelated": True})


# ---------------------------------------------------------------------------
# GitHub workflow commands & markdown
# ---------------------------------------------------------------------------


def test_workflow_commands_emit_expected_shape(real_sarif):
    cmds = to_workflow_commands(real_sarif)
    assert cmds, "expected at least one workflow command"
    for line in cmds:
        assert line.startswith("::")
        assert "::" in line[2:]  # body separator
        assert "title=" in line
    # error-level results map to ::error, not ::error:: with note text
    errs = [c for c in cmds if c.startswith("::error ")]
    assert errs, "fixture has error-level FW0010 findings"


def test_workflow_command_escaping_handles_newlines_and_commas(real_sarif):
    sarif = json.loads(json.dumps(real_sarif))
    r = next(iter_results(sarif))
    r["message"]["text"] = "multi\nline, with comma"
    locs = r["locations"][0]["physicalLocation"]
    locs["artifactLocation"]["uri"] = "weird,path%name.py"
    cmds = to_workflow_commands(sarif)
    joined = "\n".join(cmds)
    # No raw newline / comma should leak into the command properties area
    # (the message *body* may contain encoded forms but not raw \n)
    first_line = cmds[0].split("::", 2)[1]
    assert "\n" not in first_line
    assert "%2C" in joined  # comma escape in file=
    assert "%0A" in joined  # newline escape in message


def test_step_summary_is_valid_markdown_table(real_sarif):
    body = to_step_summary(real_sarif)
    assert "# flowwarden CI report" in body
    assert "| Sev | Rule | File:Line | Message |" in body
    # one row per result + 2 header rows
    rows = [ln for ln in body.splitlines() if ln.startswith("| ")]
    assert len(rows) >= 2 + summarise(real_sarif)["total"]


def test_pr_comment_includes_marker_and_groups(real_sarif):
    body = to_pr_comment(real_sarif)
    assert "<!-- flowwarden-ci-comment -->" in body
    assert "flowwarden — dataflow policy report" in body
    # rules are grouped under H3 headings
    assert "### `FW0010`" in body


def test_pr_comment_clean_run_says_no_violations():
    empty = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "x"}},
                                            "results": []}]}
    body = to_pr_comment(empty)
    assert "No policy violations" in body


def test_pr_comment_marks_new_findings(real_sarif):
    diffed = diff_against_baseline(real_sarif, None, only_new=False)
    body = to_pr_comment(diffed)
    assert "(new)" in body


# ---------------------------------------------------------------------------
# GitLab Code Quality
# ---------------------------------------------------------------------------


def test_gitlab_codequality_shape_matches_codeclimate(real_sarif):
    issues = to_gitlab_codequality(add_partial_fingerprints(real_sarif))
    assert issues
    seen_severities = set()
    for it in issues:
        assert set(it.keys()) >= {"description", "check_name",
                                   "fingerprint", "severity", "location"}
        assert it["severity"] in {"info", "minor", "major", "critical",
                                   "blocker"}
        seen_severities.add(it["severity"])
        assert "path" in it["location"]
        assert "lines" in it["location"]
        assert "begin" in it["location"]["lines"]
        assert isinstance(it["fingerprint"], str) and len(it["fingerprint"]) >= 8
    # error-level fixture findings -> 'major' severity
    assert "major" in seen_severities
    # Fingerprints intentionally collapse identical flow-classes that
    # appear at multiple call-sites (line-independent by design); just
    # assert they're well-formed.
    assert all(isinstance(i["fingerprint"], str) for i in issues)


# ---------------------------------------------------------------------------
# Bundled templates
# ---------------------------------------------------------------------------


def test_action_yml_is_valid_composite_action():
    data = yaml.safe_load(ACTION_YML)
    assert data["name"] == "flowwarden"
    assert data["runs"]["using"] == "composite"
    assert any("flowwarden ci scan" in s.get("run", "")
               or "flowwarden \"${ARGS[@]}\"" in s.get("run", "")
               for s in data["runs"]["steps"])
    # Required input keys
    inputs = set(data["inputs"].keys())
    assert {"path", "policy", "baseline", "min-level",
            "fail-on-new", "sarif-output"} <= inputs


def test_gitlab_ci_template_is_valid_yaml_and_emits_reports():
    data = yaml.safe_load(GITLAB_CI_YML)
    assert "flowwarden" in data
    job = data["flowwarden"]
    assert "script" in job
    reports = job["artifacts"]["reports"]
    assert reports["sast"] == "flowwarden.sarif"
    assert reports["codequality"] == "gl-code-quality.json"


# ---------------------------------------------------------------------------
# CLI surface
# ---------------------------------------------------------------------------


def _setup_repo(tmp_path: Path) -> Path:
    src = tmp_path / "src"
    src.mkdir()
    shutil.copy(AGENT_FILE, src / "agent.py")
    return src


def test_cli_ci_scan_writes_sarif_and_summary(tmp_path: Path, capsys):
    src = _setup_repo(tmp_path)
    sarif_out = tmp_path / "out.sarif"
    rc = main([
        "ci", "scan", str(src),
        "--policy", str(POLICY_FILE),
        "--sarif", str(sarif_out),
        "--min-level", "error",
        "--no-fail-on-new",  # default flips to True; baseline absent anyway
    ])
    assert rc == 0
    sarif = json.loads(sarif_out.read_text())
    # All retained results are error-level after --min-level error
    for r in iter_results(sarif):
        assert r["level"] == "error"
        assert "partialFingerprints" in r
    # Summary went to stdout (no workflow commands / step summary flags)
    out = capsys.readouterr().out
    summary = json.loads(out)
    assert summary["by_level"]["error"] >= 1


def test_cli_ci_baseline_then_diff_only_new(tmp_path: Path):
    src = _setup_repo(tmp_path)
    sarif_path = tmp_path / "scan.sarif"
    base_path = tmp_path / "baseline.json"
    diff_path = tmp_path / "diff.sarif"

    # 1. Initial scan
    assert main([
        "ci", "scan", str(src),
        "--policy", str(POLICY_FILE),
        "--sarif", str(sarif_path),
        "--no-fail-on-new",
    ]) == 0

    # 2. Build a baseline of accepted findings
    assert main([
        "ci", "baseline",
        "--sarif", str(sarif_path),
        "--output", str(base_path),
    ]) == 0
    baseline = json.loads(base_path.read_text())
    assert baseline["count"] > 0

    # 3. Diff with --only-new -> empty
    assert main([
        "ci", "diff",
        "--sarif", str(sarif_path),
        "--baseline", str(base_path),
        "--only-new",
        "--output", str(diff_path),
    ]) == 0
    diffed = json.loads(diff_path.read_text())
    assert summarise(diffed)["total"] == 0


def test_cli_ci_scan_fails_on_new_when_baseline_missing_some(tmp_path: Path):
    """A baseline that misses one finding -> --fail-on-new exits 1."""
    src = _setup_repo(tmp_path)
    sarif_path = tmp_path / "scan.sarif"
    base_path = tmp_path / "baseline.json"
    assert main([
        "ci", "scan", str(src),
        "--policy", str(POLICY_FILE),
        "--sarif", str(sarif_path),
        "--no-fail-on-new",
    ]) == 0
    baseline = extract_baseline(json.loads(sarif_path.read_text()))
    # Drop the first entry to simulate "newly-introduced" finding
    assert len(baseline["entries"]) >= 2
    baseline["entries"] = baseline["entries"][1:]
    base_path.write_text(json.dumps(baseline))

    rc = main([
        "ci", "scan", str(src),
        "--policy", str(POLICY_FILE),
        "--sarif", str(sarif_path),
        "--baseline", str(base_path),
    ])
    assert rc == 1


def test_cli_ci_scan_step_summary_writes_to_env_path(tmp_path: Path,
                                                      monkeypatch):
    src = _setup_repo(tmp_path)
    sumfile = tmp_path / "step.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(sumfile))
    rc = main([
        "ci", "scan", str(src),
        "--policy", str(POLICY_FILE),
        "--sarif", str(tmp_path / "out.sarif"),
        "--step-summary",
        "--no-fail-on-new",
    ])
    assert rc == 0
    body = sumfile.read_text()
    assert "flowwarden CI report" in body


def test_cli_ci_scan_workflow_commands_to_stdout(tmp_path: Path, capsys):
    src = _setup_repo(tmp_path)
    rc = main([
        "ci", "scan", str(src),
        "--policy", str(POLICY_FILE),
        "--sarif", str(tmp_path / "out.sarif"),
        "--workflow-commands",
        "--min-level", "error",
        "--no-fail-on-new",
    ])
    assert rc == 0
    out = capsys.readouterr().out
    assert any(line.startswith("::error ") for line in out.splitlines())


def test_cli_ci_scan_fail_on_error(tmp_path: Path):
    src = _setup_repo(tmp_path)
    rc = main([
        "ci", "scan", str(src),
        "--policy", str(POLICY_FILE),
        "--sarif", str(tmp_path / "out.sarif"),
        "--fail-on-error",
        "--no-fail-on-new",
    ])
    assert rc == 1


def test_cli_ci_pr_comment_writes_markdown(tmp_path: Path):
    src = _setup_repo(tmp_path)
    sarif_path = tmp_path / "scan.sarif"
    md_path = tmp_path / "pr.md"
    assert main([
        "ci", "scan", str(src),
        "--policy", str(POLICY_FILE),
        "--sarif", str(sarif_path),
        "--no-fail-on-new",
    ]) == 0
    assert main([
        "ci", "pr-comment",
        "--sarif", str(sarif_path),
        "--output", str(md_path),
    ]) == 0
    body = md_path.read_text()
    assert "<!-- flowwarden-ci-comment -->" in body
    assert "FW0010" in body


def test_cli_ci_gitlab_codequality_writes_array(tmp_path: Path):
    src = _setup_repo(tmp_path)
    sarif_path = tmp_path / "scan.sarif"
    cq_path = tmp_path / "cq.json"
    assert main([
        "ci", "scan", str(src),
        "--policy", str(POLICY_FILE),
        "--sarif", str(sarif_path),
        "--no-fail-on-new",
    ]) == 0
    assert main([
        "ci", "gitlab-codequality",
        "--sarif", str(sarif_path),
        "--output", str(cq_path),
    ]) == 0
    issues = json.loads(cq_path.read_text())
    assert isinstance(issues, list) and issues
    for it in issues:
        assert {"description", "check_name", "fingerprint", "severity",
                "location"} <= set(it)


def test_cli_ci_print_template_emits_yaml(tmp_path: Path, capsys):
    rc = main(["ci", "print-template", "github-action"])
    assert rc == 0
    out = capsys.readouterr().out
    data = yaml.safe_load(out)
    assert data["name"] == "flowwarden"

    out_path = tmp_path / "gl.yml"
    rc = main(["ci", "print-template", "gitlab-ci", "--output", str(out_path)])
    assert rc == 0
    assert "flowwarden" in yaml.safe_load(out_path.read_text())
