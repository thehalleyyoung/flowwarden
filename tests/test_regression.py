"""End-to-end tests for the cross-run regression dashboard.

This is the m8 "hosted team tier" deliverable from the README:

  > cross-run policy regression dashboard

Per CONSTITUTION rule 3a, the e2e fixture path drives a *real*
flowwarden pipeline (lookup_customer → llm_call → send_email) twice
— once as the "baseline" and once as a deliberately-regressed
"current" — then asks ``flowwarden regression`` to detect the
regression. No mocks: the run-logs are produced by the real
:class:`AgentRun` and persisted to JSONL.
"""
from __future__ import annotations

import io
import json
import re
from contextlib import redirect_stdout
from pathlib import Path

import pytest

from flowwarden import (
    FlowViolation,
    Label,
    RegressionThresholds,
    RunLog,
    analyze_regression,
    install,
    regression_to_markdown,
    summarize_run,
    summarize_runs,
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


def _policy() -> str:
    return (Path(__file__).parent / "fixtures" / "policy.fw").read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# Helpers — drive a real pipeline and write its run-log
# ---------------------------------------------------------------------------


def _drive_clean_run(tmp_path: Path, name: str) -> Path:
    """A 'clean' run: tool returns PII, LLM preserves the marker, send_email
    is forbidden by policy. This is the baseline regression-free state."""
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
            f"Draft an email body using: {record}",
            model="gpt-4o-2026-03",
            rewrite=lambda s: f"Sure - {s} (end)",
        )
        with pytest.raises(FlowViolation):
            send_email(to="audit@example.com", body=body)
        run.write_runlog(runlog_path, response_text=body)
    clear_registry()
    return runlog_path


def _drive_regressed_run(tmp_path: Path, name: str) -> Path:
    """A 'regressed' run: the LLM rewrite *strips* the marker (preservation
    drops to 0), and an additional sink call produces a second violation."""
    @tool(returns=PII)
    def lookup_customer(customer_id: str) -> str:
        return f"Customer {customer_id}: Jane Doe ssn 123-45-6789"

    @tool(accepts={"to": "external", "body": "external"})
    def send_email(to: str, body: str) -> None:
        return None

    runlog_path = tmp_path / f"{name}.jsonl"

    def _strip_markers(s: str) -> str:
        # Simulate a model that lost <fw:span> markers entirely.
        return re.sub(r"<fw:span[^>]*>|</fw:span>", "", s)

    with install(_policy()) as run:
        record = lookup_customer("c-2")
        body = run.llm_call(
            f"Draft an email body using: {record}",
            model="gpt-4o-2026-03",
            rewrite=_strip_markers,
        )
        with pytest.raises(FlowViolation):
            send_email(to="audit@example.com", body=body)
        with pytest.raises(FlowViolation):
            send_email(to="leak@evil.example.com", body=body)
        run.write_runlog(runlog_path, response_text=body)
    clear_registry()
    return runlog_path


# ---------------------------------------------------------------------------
# RunMetrics — single run and aggregate
# ---------------------------------------------------------------------------


def test_summarize_run_counts_real_pipeline_events(tmp_path: Path):
    p = _drive_clean_run(tmp_path, "baseline")
    log = RunLog.read(p)
    m = summarize_run(log)

    assert m.run_id == log.run_id()
    assert m.policy_version == "policy.fw@v0"
    assert m.n_runs == 1
    assert m.n_tool_calls >= 2          # lookup_customer + send_email(FORBID)
    assert m.n_llm_calls == 1
    assert m.n_violations == 1
    assert "lookup_customer" in m.distinct_tools
    assert "send_email" in m.distinct_tools
    assert "pii" in m.distinct_labels
    # Marker preservation in the clean rewrite must be 100%.
    assert m.marker_preservation_rate == pytest.approx(1.0)
    # Coverage must be > 0 (the LLM output inherits the PII label).
    assert 0.0 < m.label_coverage <= 1.0
    # Strict numeric thresholds for the clean baseline pipeline:
    # exactly one llm_call, exactly one violation (the forbidden send_email),
    # at least 2 distinct tools and exactly 1 distinct label ("pii").
    assert m.n_llm_calls == 1
    assert m.n_violations == 1
    assert m.n_tool_calls == 2
    assert len(m.distinct_tools) == 2
    assert "pii" in m.distinct_labels and len(m.distinct_labels) >= 1
    # Run-log file must be non-trivially sized (real JSONL with multiple events).
    size = p.stat().st_size
    assert size > 256, f"runlog too small: {size} bytes"
    # And it must contain at least 4 JSONL lines (header + tool + llm + tool).
    nlines = sum(1 for _ in p.read_text(encoding="utf-8").splitlines() if _.strip())
    assert nlines >= 4, f"expected >=4 JSONL events, got {nlines}"


def test_summarize_runs_glob_and_directory(tmp_path: Path):
    d = tmp_path / "runs"
    d.mkdir()
    _drive_clean_run(d, "r1")
    _drive_clean_run(d, "r2")

    # Directory form
    agg_dir = summarize_runs([d])
    assert agg_dir.n_runs == 2
    assert agg_dir.n_llm_calls == 2

    # Glob form
    agg_glob = summarize_runs([str(d / "*.jsonl")])
    assert agg_glob.n_runs == 2
    assert agg_glob.n_tool_calls == agg_dir.n_tool_calls

    # Missing path raises
    with pytest.raises(FileNotFoundError):
        summarize_runs([tmp_path / "does_not_exist_*.jsonl"])


# ---------------------------------------------------------------------------
# analyze_regression — alert generation
# ---------------------------------------------------------------------------


def test_analyze_detects_marker_preservation_regression(tmp_path: Path):
    base = summarize_runs([_drive_clean_run(tmp_path, "base")])
    curr = summarize_runs([_drive_regressed_run(tmp_path, "curr")])
    report = analyze_regression(base, curr)

    assert curr.marker_preservation_rate < base.marker_preservation_rate
    codes = {a.code for a in report.alerts}
    assert "marker_preservation_floor" in codes  # below 0.995
    assert "violation_count_increase" in codes   # 1 → 2
    assert report.regressed
    # The README label coverage floor (0.95) is not necessarily breached
    # by the marker strip, but coverage falls or stays — never rises.
    assert curr.label_coverage <= base.label_coverage + 1e-9
    # Strict numerics: baseline preserves all markers (1.0), regressed strips
    # them all (0.0). Violation count exactly doubles 1 → 2.
    assert base.marker_preservation_rate == pytest.approx(1.0)
    assert curr.marker_preservation_rate == pytest.approx(0.0)
    assert base.n_violations == 1 and curr.n_violations == 2
    # The regression drop on marker preservation is the full unit interval.
    drop = base.marker_preservation_rate - curr.marker_preservation_rate
    assert drop >= 0.99, f"expected drop ~= 1.0, got {drop}"
    # At least the two named alerts should have fired (no fewer).
    assert len(report.alerts) >= 2


def test_analyze_clean_vs_clean_is_ok(tmp_path: Path):
    base = summarize_runs([_drive_clean_run(tmp_path, "b1")])
    curr = summarize_runs([_drive_clean_run(tmp_path, "c1")])
    report = analyze_regression(base, curr)
    # Two structurally-identical runs must NOT trip a regression-class alert.
    assert not report.regressed
    assert report.status in ("ok", "info")


def test_analyze_threshold_overrides_make_alerts_strict_or_loose(tmp_path: Path):
    base = summarize_runs([_drive_clean_run(tmp_path, "b")])
    curr = summarize_runs([_drive_regressed_run(tmp_path, "c")])

    # Loose: tolerate any preservation drop and any violation increase.
    loose = RegressionThresholds(
        min_marker_preservation=0.0,
        min_label_coverage=0.0,
        max_marker_preservation_drop=1.0,
        max_label_coverage_drop=1.0,
        max_violation_increase_pct=10_000.0,
    )
    rep_loose = analyze_regression(base, curr, loose)
    assert not rep_loose.regressed

    # Strict: any drop at all is a regression.
    strict = RegressionThresholds(
        min_marker_preservation=0.999999,
        min_label_coverage=0.999999,
        max_marker_preservation_drop=0.0,
        max_label_coverage_drop=0.0,
        max_violation_increase_pct=0.0,
    )
    rep_strict = analyze_regression(base, curr, strict)
    assert rep_strict.regressed


def test_to_markdown_includes_status_and_metrics(tmp_path: Path):
    base = summarize_runs([_drive_clean_run(tmp_path, "b")])
    curr = summarize_runs([_drive_regressed_run(tmp_path, "c")])
    report = analyze_regression(base, curr)
    md = regression_to_markdown(report)
    assert "flowwarden cross-run regression report" in md
    assert "Status:" in md
    assert "marker preservation" in md
    assert "label coverage" in md
    assert "Alerts" in md
    assert any(
        f"`{report.status}`" in line for line in md.splitlines()
    )
    # Numeric thresholds: real markdown reports must be substantive.
    assert len(md) >= 400, f"markdown too short: {len(md)} bytes"
    assert md.count("\n") >= 8, f"markdown too few lines: {md.count(chr(10))}"
    # Must mention at least one of the two specific alert codes.
    assert ("marker_preservation_floor" in md) or ("violation_count_increase" in md)


# ---------------------------------------------------------------------------
# CLI surface
# ---------------------------------------------------------------------------


def test_cli_regression_emits_json_and_returns_zero_when_clean(tmp_path: Path):
    bdir = tmp_path / "base"
    bdir.mkdir()
    _drive_clean_run(bdir, "r1")
    cdir = tmp_path / "curr"
    cdir.mkdir()
    _drive_clean_run(cdir, "r1")

    out_file = tmp_path / "report.json"
    rc = main([
        "regression",
        "--baseline", str(bdir),
        "--current", str(cdir),
        "--format", "json",
        "--output", str(out_file),
        "--fail-on-regression",
    ])
    assert rc == 0
    body = json.loads(out_file.read_text(encoding="utf-8"))
    assert body["status"] in ("ok", "info")
    assert body["regressed"] is False
    assert body["baseline"]["n_runs"] == 1
    assert body["current"]["n_runs"] == 1


def test_cli_regression_returns_one_on_real_regression(tmp_path: Path):
    base = _drive_clean_run(tmp_path, "base")
    curr = _drive_regressed_run(tmp_path, "curr")

    rc = main([
        "regression",
        "--baseline", str(base),
        "--current", str(curr),
        "--format", "markdown",
        "--fail-on-regression",
    ])
    assert rc == 1


def test_cli_regression_missing_path_exits_two(tmp_path: Path):
    base = _drive_clean_run(tmp_path, "base")
    rc = main([
        "regression",
        "--baseline", str(base),
        "--current", str(tmp_path / "no_such_*.jsonl"),
    ])
    assert rc == 2


def test_cli_regression_markdown_to_stdout(tmp_path: Path, capsys):
    base = _drive_clean_run(tmp_path, "base")
    curr = _drive_regressed_run(tmp_path, "curr")
    rc = main([
        "regression",
        "--baseline", str(base),
        "--current", str(curr),
        "--format", "markdown",
        # NOT --fail-on-regression: we just want the report
    ])
    assert rc == 0
    out = capsys.readouterr().out
    assert "cross-run regression report" in out
    assert "marker preservation" in out
    assert "violation_count_increase" in out or "marker_preservation_floor" in out
