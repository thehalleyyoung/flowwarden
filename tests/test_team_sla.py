"""Tests for the flowwarden hosted team tier (step 106 of 100_STEPS.md).

Covers:
* flowwarden.sla — SLATarget, SLAResult, SLAReport, evaluate_sla,
                    to_json, to_markdown
* flowwarden team sla  CLI command
* flowwarden team dashboard CLI command
* flowwarden team registry CLI command
* policy_version_string available from flowwarden top-level package
"""
from __future__ import annotations

import io
import json
import re
from contextlib import redirect_stdout
from pathlib import Path

import pytest

from flowwarden.regression import RunMetrics
from flowwarden.sla import (
    DEFAULT_TARGETS,
    SLAReport,
    SLAResult,
    SLATarget,
    evaluate_sla,
    to_json,
    to_markdown,
)
from flowwarden.cli import main


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_metrics(**kwargs) -> RunMetrics:
    defaults = dict(
        n_runs=5,
        n_tool_calls=100,
        n_llm_calls=50,
        n_violations=0,
        n_redactions=0,
        marker_preservation_rate=0.999,
        label_coverage=0.97,
        policy_version="v1",
        response_bytes=5000,
    )
    defaults.update(kwargs)
    return RunMetrics(**defaults)


# ---------------------------------------------------------------------------
# SLATarget.evaluate
# ---------------------------------------------------------------------------


class TestSLATargetEvaluate:
    def test_ge_met(self):
        t = SLATarget(name="x", metric="marker_preservation_rate",
                      threshold=0.99, direction="ge")
        r = t.evaluate(_make_metrics(marker_preservation_rate=0.999))
        assert r.met is True
        assert r.actual == pytest.approx(0.999)

    def test_ge_missed(self):
        t = SLATarget(name="x", metric="marker_preservation_rate",
                      threshold=0.999, direction="ge")
        r = t.evaluate(_make_metrics(marker_preservation_rate=0.990))
        assert r.met is False

    def test_le_met(self):
        t = SLATarget(name="vr", metric="n_violations",
                      threshold=5, direction="le")
        r = t.evaluate(_make_metrics(n_violations=3))
        assert r.met is True

    def test_le_missed(self):
        t = SLATarget(name="vr", metric="n_violations",
                      threshold=5, direction="le")
        r = t.evaluate(_make_metrics(n_violations=10))
        assert r.met is False

    def test_callable_metric(self):
        def _custom(m: RunMetrics) -> float:
            return m.n_violations / max(m.n_tool_calls, 1)

        t = SLATarget(name="vr", metric=_custom, threshold=0.0, direction="le")
        r = t.evaluate(_make_metrics(n_violations=0, n_tool_calls=100))
        assert r.met is True

    def test_callable_metric_missed(self):
        def _custom(m: RunMetrics) -> float:
            return m.n_violations / max(m.n_tool_calls, 1)

        t = SLATarget(name="vr", metric=_custom, threshold=0.0, direction="le")
        r = t.evaluate(_make_metrics(n_violations=5, n_tool_calls=100))
        assert r.met is False

    def test_invalid_direction_raises(self):
        t = SLATarget(name="x", metric="n_violations", threshold=5, direction="bad")
        with pytest.raises(ValueError, match="direction"):
            t.evaluate(_make_metrics())


# ---------------------------------------------------------------------------
# SLAReport
# ---------------------------------------------------------------------------


class TestSLAReport:
    def _report(self, *, missed_critical=False, missed_warning=False) -> SLAReport:
        t_crit = SLATarget(name="a", metric="marker_preservation_rate",
                           threshold=0.999, direction="ge", severity="critical")
        t_warn = SLATarget(name="b", metric="n_violations",
                           threshold=0, direction="le", severity="warning")
        m = _make_metrics(
            marker_preservation_rate=0.990 if missed_critical else 0.999,
            n_violations=5 if missed_warning else 0,
        )
        results = [t_crit.evaluate(m), t_warn.evaluate(m)]
        return SLAReport(period="2026-05", n_runs=5, results=results)

    def test_status_ok(self):
        r = self._report()
        assert r.status == "ok"

    def test_status_warning(self):
        r = self._report(missed_warning=True)
        assert r.status == "warning"

    def test_status_critical(self):
        r = self._report(missed_critical=True)
        assert r.status == "critical"

    def test_compliance_pct_all_met(self):
        r = self._report()
        assert r.compliance_pct == 100.0

    def test_compliance_pct_one_missed(self):
        r = self._report(missed_warning=True)
        assert r.compliance_pct == 50.0

    def test_to_json_schema(self):
        r = self._report()
        d = r.to_json()
        assert d["status"] == "ok"
        assert d["compliance_pct"] == 100.0
        assert "results" in d
        assert "generated_at" in d

    def test_to_json_roundtrip(self):
        r = self._report(missed_warning=True)
        raw = json.loads(to_json(r))
        assert raw["status"] == "warning"
        assert len(raw["results"]) == 2

    def test_targets_met_count(self):
        r = self._report(missed_critical=True)
        assert r.targets_met == 1
        assert r.targets_total == 2


# ---------------------------------------------------------------------------
# evaluate_sla
# ---------------------------------------------------------------------------


class TestEvaluateSLA:
    def test_clean_run_passes_defaults(self):
        m = _make_metrics(marker_preservation_rate=0.999,
                          label_coverage=0.97, n_violations=0)
        r = evaluate_sla(m)
        assert r.status == "ok"

    def test_bad_marker_preservation_fails(self):
        m = _make_metrics(marker_preservation_rate=0.90, label_coverage=0.97)
        r = evaluate_sla(m)
        assert r.status == "critical"

    def test_bad_label_coverage_fails(self):
        m = _make_metrics(marker_preservation_rate=0.999, label_coverage=0.50)
        r = evaluate_sla(m)
        assert r.status == "critical"

    def test_violations_trigger_warning(self):
        m = _make_metrics(marker_preservation_rate=0.999, label_coverage=0.97,
                          n_violations=3, n_tool_calls=100, n_llm_calls=50)
        r = evaluate_sla(m)
        # violation_rate target is severity=warning
        assert r.status == "warning"

    def test_period_defaults_to_current_month(self):
        import datetime
        m = _make_metrics()
        r = evaluate_sla(m)
        expected = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m")
        assert r.period == expected

    def test_custom_period(self):
        m = _make_metrics()
        r = evaluate_sla(m, period="2026-W19")
        assert r.period == "2026-W19"

    def test_metrics_summary_populated(self):
        m = _make_metrics(n_runs=7)
        r = evaluate_sla(m)
        assert r.metrics_summary["n_runs"] == 7

    def test_custom_targets(self):
        t = SLATarget(name="custom", metric="n_tool_calls",
                      threshold=50, direction="ge", severity="warning")
        m = _make_metrics(n_tool_calls=10)
        r = evaluate_sla(m, [t])
        assert r.status == "warning"
        assert not r.results[0].met


# ---------------------------------------------------------------------------
# to_markdown
# ---------------------------------------------------------------------------


class TestToMarkdown:
    def test_has_title(self):
        m = _make_metrics()
        r = evaluate_sla(m, period="2026-05")
        md = to_markdown(r)
        assert "flowwarden SLA Report" in md
        assert "2026-05" in md

    def test_contains_table(self):
        m = _make_metrics()
        r = evaluate_sla(m)
        md = to_markdown(r)
        assert "|" in md
        assert "marker_preservation" in md
        assert "label_coverage" in md

    def test_ok_badge(self):
        m = _make_metrics(marker_preservation_rate=0.999,
                          label_coverage=0.97, n_violations=0)
        r = evaluate_sla(m)
        md = to_markdown(r)
        assert "🟢" in md

    def test_critical_badge(self):
        m = _make_metrics(marker_preservation_rate=0.5, label_coverage=0.97)
        r = evaluate_sla(m)
        md = to_markdown(r)
        assert "🔴" in md

    def test_met_checkmarks_present(self):
        m = _make_metrics(marker_preservation_rate=0.999,
                          label_coverage=0.97, n_violations=0)
        r = evaluate_sla(m)
        md = to_markdown(r)
        assert "✅" in md

    def test_missed_cross_present(self):
        m = _make_metrics(marker_preservation_rate=0.5, label_coverage=0.97)
        r = evaluate_sla(m)
        md = to_markdown(r)
        assert "❌" in md


# ---------------------------------------------------------------------------
# CLI: flowwarden team sla
# ---------------------------------------------------------------------------


@pytest.fixture()
def run_log(tmp_path: Path) -> Path:
    """Write a minimal valid run-log JSONL for CLI tests."""
    import json as _json

    log_path = tmp_path / "run.jsonl"
    events = [
        {"event": "run_start", "run_id": "test-run-1",
         "policy_version": "policy.fw@v1", "ts": 1000.0},
        {"event": "tool_call", "step": 1, "node_id": "t1", "name": "lookup",
         "labels_in": [], "labels_out": ["pii"],
         "policy_decision": "ALLOW", "byte_range": [0, 30],
         "markers_in": ["span-1"], "markers_out": ["span-1"]},
        {"event": "llm_call", "step": 2, "node_id": "l1",
         "model": "gpt-4o", "labels_in": ["pii"], "labels_out": ["pii"],
         "markers_in": ["span-1"], "markers_out": ["span-1"],
         "byte_range": [0, 50]},
        {"event": "run_end", "run_id": "test-run-1",
         "graph_hash": "sha256:" + "0" * 64, "response_text": "output text"},
    ]
    with log_path.open("w") as fh:
        for ev in events:
            fh.write(_json.dumps(ev) + "\n")
    return log_path


class TestCLITeamSLA:
    def test_sla_markdown(self, run_log: Path, capsys):
        rc = main(["team", "sla", str(run_log)])
        captured = capsys.readouterr().out
        assert rc == 0
        assert "flowwarden SLA Report" in captured

    def test_sla_json(self, run_log: Path, capsys):
        rc = main(["team", "sla", str(run_log), "--format", "json"])
        captured = capsys.readouterr().out
        assert rc == 0
        data = json.loads(captured)
        assert "status" in data
        assert "results" in data

    def test_sla_output_file(self, run_log: Path, tmp_path: Path):
        out = tmp_path / "report.md"
        rc = main(["team", "sla", str(run_log), "--output", str(out)])
        assert rc == 0
        assert out.exists()
        assert "flowwarden SLA Report" in out.read_text()

    def test_sla_fail_on_miss_clean(self, run_log: Path):
        rc = main(["team", "sla", str(run_log), "--fail-on-miss"])
        # Clean run should meet targets → exit 0
        assert rc == 0

    def test_sla_custom_period(self, run_log: Path, capsys):
        rc = main(["team", "sla", str(run_log), "--period", "2026-W19"])
        out = capsys.readouterr().out
        assert rc == 0
        assert "2026-W19" in out

    def test_sla_missing_file(self, tmp_path: Path, capsys):
        rc = main(["team", "sla", str(tmp_path / "nonexistent.jsonl")])
        assert rc == 2


# ---------------------------------------------------------------------------
# CLI: flowwarden team dashboard
# ---------------------------------------------------------------------------


class TestCLITeamDashboard:
    def test_dashboard_runs_only(self, run_log: Path, capsys):
        rc = main(["team", "dashboard", "--runs", str(run_log)])
        out = capsys.readouterr().out
        assert rc == 0
        assert "flowwarden" in out.lower()

    def test_dashboard_output_file(self, run_log: Path, tmp_path: Path):
        out = tmp_path / "dash.md"
        rc = main(["team", "dashboard", "--runs", str(run_log), "--output", str(out)])
        assert rc == 0
        assert out.exists()

    def test_dashboard_no_args(self, capsys):
        rc = main(["team", "dashboard"])
        assert rc == 2

    def test_dashboard_baseline_current(self, run_log: Path, capsys):
        rc = main([
            "team", "dashboard",
            "--baseline", str(run_log),
            "--current", str(run_log),
        ])
        out = capsys.readouterr().out
        assert rc == 0

    def test_dashboard_json(self, run_log: Path, capsys):
        rc = main([
            "team", "dashboard",
            "--runs", str(run_log),
            "--format", "json",
        ])
        out = capsys.readouterr().out
        assert rc == 0


# ---------------------------------------------------------------------------
# CLI: flowwarden team registry
# ---------------------------------------------------------------------------


class TestCLITeamRegistry:
    def _make_registry(self, tmp_path: Path):
        """Create a small registry with two tenants."""
        import hashlib
        from flowwarden.transparency import MultiTenantTransparencyRegistry
        from flowwarden.provenance.attestation import ProvenanceAttestation, sign_attestation

        reg = MultiTenantTransparencyRegistry(tmp_path)
        body = b"test attestation body"
        att = ProvenanceAttestation(
            run_id="run-1",
            response_hash="sha256:" + hashlib.sha256(body).hexdigest(),
            provenance_graph_hash="sha256:" + "0" * 64,
            label_inheritance=[],
            policy_version="policy.fw@test",
            policy_decisions=[],
        )
        sign_attestation(att, b"shared-secret")
        reg.anchor("tenant-a", att)
        reg.anchor("tenant-b", att)
        reg.save()
        return tmp_path

    def test_registry_status(self, tmp_path: Path, capsys):
        root = self._make_registry(tmp_path)
        rc = main(["team", "registry", "--root", str(root)])
        out = capsys.readouterr().out
        assert rc == 0
        assert "tenant-a" in out
        assert "tenant-b" in out

    def test_registry_list(self, tmp_path: Path, capsys):
        root = self._make_registry(tmp_path)
        rc = main(["team", "registry", "--root", str(root), "list"])
        out = capsys.readouterr().out
        assert rc == 0
        assert "tenant-a" in out

    def test_registry_empty(self, tmp_path: Path, capsys):
        empty = tmp_path / "empty"
        empty.mkdir()
        rc = main(["team", "registry", "--root", str(empty), "list"])
        out = capsys.readouterr().out
        assert rc == 0
        assert "no tenants" in out


# ---------------------------------------------------------------------------
# policy_version_string top-level import (compat fix)
# ---------------------------------------------------------------------------


def test_policy_version_string_importable():
    from flowwarden import policy_version_string
    result = policy_version_string("policy.fw", "forbid pii flow_to email\n")
    assert isinstance(result, str)
    assert "sha256:" in result
