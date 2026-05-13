"""Tests for flowwarden.evidence_report — generate_evidence_report() and friends.

Covers:
- JSON output structure and round-trip
- HTML output structure (required keys present)
- PDF stubs (UnsupportedFormatError without weasyprint)
- build_quarterly_evidence_report() basics
- generate_evidence_report() with output= path writes the file
- Error cases: invalid period, unknown framework, unsupported format
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from flowwarden.evidence_report import (
    EVIDENCE_REPORT_FORMAT_VERSION,
    EVIDENCE_REPORT_SCHEMA,
    EvidenceReport,
    EvidenceReportSummary,
    EvidenceReportVerification,
    GeneratedReport,
    InvalidPeriodError,
    RunEntry,
    UnknownFrameworkError,
    UnsupportedFormatError,
    build_quarterly_evidence_report,
    generate_evidence_report,
    load_evidence_report,
    verify_evidence_report,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _minimal_report(
    *,
    framework_id: str = "HIPAA",
    period: str = "2026-Q1",
    report_id: str = "test-report-id-001",
    created_at: str = "2026-01-01T00:00:00Z",
) -> EvidenceReport:
    return build_quarterly_evidence_report(
        framework_id=framework_id,
        period=period,
        report_id=report_id,
        created_at=created_at,
    )


def _report_with_attestation(*, violation_count: int = 0) -> EvidenceReport:
    att = {
        "run_id": "run-abc",
        "policy_decisions": [
            {"decision": "forbid", "rule_id": "phi-disclosure"}
        ] * violation_count,
    }
    return build_quarterly_evidence_report(
        framework_id="HIPAA",
        period="2026-Q2",
        attestation_dicts=[att],
        report_id="ev-report-001",
        created_at="2026-04-01T00:00:00Z",
    )


# ---------------------------------------------------------------------------
# JSON output
# ---------------------------------------------------------------------------

class TestGenerateEvidenceReportJson:
    def test_returns_generated_report(self) -> None:
        report = _minimal_report()
        gen = generate_evidence_report(report)
        assert isinstance(gen, GeneratedReport)
        assert gen.fmt == "json"
        assert gen.report is report

    def test_content_is_string(self) -> None:
        report = _minimal_report()
        gen = generate_evidence_report(report, fmt="json")
        assert isinstance(gen.content, str)

    def test_content_parses_as_json(self) -> None:
        report = _minimal_report()
        gen = generate_evidence_report(report, fmt="json")
        parsed = json.loads(gen.content)
        assert isinstance(parsed, dict)

    def test_json_has_body_and_signature_chain(self) -> None:
        report = _minimal_report()
        gen = generate_evidence_report(report, fmt="json")
        parsed = json.loads(gen.content)
        assert "body" in parsed
        assert "signature_chain" in parsed

    def test_json_body_schema(self) -> None:
        report = _minimal_report()
        gen = generate_evidence_report(report, fmt="json")
        parsed = json.loads(gen.content)
        body = parsed["body"]
        assert body["schema"] == EVIDENCE_REPORT_SCHEMA
        assert body["format_version"] == EVIDENCE_REPORT_FORMAT_VERSION

    def test_json_body_has_required_fields(self) -> None:
        report = _minimal_report()
        gen = generate_evidence_report(report, fmt="json")
        parsed = json.loads(gen.content)
        body = parsed["body"]
        for key in (
            "report_id", "created_at", "flowwarden_version",
            "framework_id", "framework_citation",
            "period", "period_start", "period_end",
            "policy_digest", "runs", "summary",
        ):
            assert key in body, f"missing body key: {key!r}"

    def test_json_summary_structure(self) -> None:
        report = _report_with_attestation(violation_count=2)
        gen = generate_evidence_report(report, fmt="json")
        parsed = json.loads(gen.content)
        summary = parsed["body"]["summary"]
        assert summary["run_count"] >= 1
        assert summary["total_violations"] == 2
        assert "violations_by_rule" in summary
        assert summary["violations_by_rule"]["phi-disclosure"] == 2

    def test_json_runs_structure(self) -> None:
        report = _report_with_attestation(violation_count=1)
        gen = generate_evidence_report(report, fmt="json")
        parsed = json.loads(gen.content)
        runs = parsed["body"]["runs"]
        assert len(runs) == 1
        run = runs[0]
        for key in (
            "run_id", "source", "attestation_hash", "custody_hash",
            "verified", "verification_note", "violation_count",
            "violations_by_rule",
        ):
            assert key in run, f"missing run key: {key!r}"
        assert run["violation_count"] == 1

    def test_json_round_trip(self) -> None:
        report = _minimal_report()
        gen = generate_evidence_report(report, fmt="json")
        parsed = json.loads(gen.content)
        restored = EvidenceReport.from_json(parsed)
        assert restored.report_id == report.report_id
        assert restored.framework_id == report.framework_id
        assert restored.period == report.period

    def test_json_written_to_disk(self, tmp_path: Path) -> None:
        out = tmp_path / "report.evidence.json"
        report = _minimal_report()
        gen = generate_evidence_report(report, fmt="json", output=out)
        assert out.exists()
        content = out.read_text(encoding="utf-8")
        parsed = json.loads(content)
        assert parsed["body"]["report_id"] == "test-report-id-001"

    def test_json_creates_parent_directories(self, tmp_path: Path) -> None:
        out = tmp_path / "a" / "b" / "report.json"
        report = _minimal_report()
        generate_evidence_report(report, fmt="json", output=out)
        assert out.exists()

    def test_json_default_format(self) -> None:
        """Calling with no fmt should default to JSON."""
        report = _minimal_report()
        gen = generate_evidence_report(report)
        assert gen.fmt == "json"
        json.loads(gen.content)  # must be valid JSON


# ---------------------------------------------------------------------------
# HTML output
# ---------------------------------------------------------------------------

class TestGenerateEvidenceReportHtml:
    def test_returns_generated_report_html(self) -> None:
        report = _minimal_report()
        gen = generate_evidence_report(report, fmt="html")
        assert isinstance(gen, GeneratedReport)
        assert gen.fmt == "html"

    def test_content_is_string(self) -> None:
        report = _minimal_report()
        gen = generate_evidence_report(report, fmt="html")
        assert isinstance(gen.content, str)

    def test_html_starts_with_doctype(self) -> None:
        report = _minimal_report()
        gen = generate_evidence_report(report, fmt="html")
        assert gen.content.strip().startswith("<!DOCTYPE html>")

    def test_html_contains_required_sections(self) -> None:
        report = _minimal_report()
        gen = generate_evidence_report(report, fmt="html")
        html = gen.content
        assert "<title>" in html
        assert "Evidence Report" in html
        assert "HIPAA" in html
        assert "2026-Q1" in html

    def test_html_contains_summary_table(self) -> None:
        report = _report_with_attestation(violation_count=3)
        gen = generate_evidence_report(report, fmt="html")
        html = gen.content
        assert "Summary" in html
        assert "Total violations" in html

    def test_html_contains_runs_section(self) -> None:
        report = _report_with_attestation(violation_count=1)
        gen = generate_evidence_report(report, fmt="html")
        html = gen.content
        assert "Runs" in html
        assert "run-abc" in html

    def test_html_contains_metadata(self) -> None:
        report = _minimal_report(report_id="unique-report-xyz")
        gen = generate_evidence_report(report, fmt="html")
        html = gen.content
        assert "unique-report-xyz" in html
        assert "policy_digest" in html or "Policy digest" in html

    def test_html_unsigned_note(self) -> None:
        report = _minimal_report()
        gen = generate_evidence_report(report, fmt="html")
        assert "Unsigned" in gen.content or "no signature" in gen.content.lower()

    def test_html_written_to_disk(self, tmp_path: Path) -> None:
        out = tmp_path / "report.html"
        report = _minimal_report()
        generate_evidence_report(report, fmt="html", output=out)
        assert out.exists()
        content = out.read_text(encoding="utf-8")
        assert "<!DOCTYPE html>" in content

    def test_html_case_insensitive_format(self) -> None:
        report = _minimal_report()
        gen = generate_evidence_report(report, fmt="HTML")
        assert gen.fmt == "html"
        assert "<!DOCTYPE html>" in gen.content


# ---------------------------------------------------------------------------
# PDF stub (no weasyprint installed → UnsupportedFormatError)
# ---------------------------------------------------------------------------

class TestGenerateEvidenceReportPdf:
    def test_pdf_raises_without_weasyprint(self) -> None:
        """Without weasyprint installed, PDF raises UnsupportedFormatError."""
        try:
            import weasyprint  # noqa: F401
            pytest.skip("weasyprint is installed; PDF path is live, not stubbed")
        except ImportError:
            pass

        report = _minimal_report()
        with pytest.raises(UnsupportedFormatError, match="weasyprint"):
            generate_evidence_report(report, fmt="pdf")


# ---------------------------------------------------------------------------
# build_quarterly_evidence_report
# ---------------------------------------------------------------------------

class TestBuildQuarterlyEvidenceReport:
    def test_returns_evidence_report(self) -> None:
        report = build_quarterly_evidence_report("HIPAA", "2026-Q1")
        assert isinstance(report, EvidenceReport)

    def test_framework_metadata(self) -> None:
        report = build_quarterly_evidence_report("HIPAA", "2026-Q1")
        assert report.framework_id == "HIPAA"
        assert "45 CFR" in report.framework_citation or "HIPAA" in report.framework_citation

    def test_period_bounds_q1(self) -> None:
        report = build_quarterly_evidence_report("HIPAA", "2026-Q1")
        assert report.period_start == "2026-01-01T00:00:00Z"
        assert report.period_end == "2026-03-31T23:59:59Z"

    def test_period_bounds_q4(self) -> None:
        report = build_quarterly_evidence_report("HIPAA", "2026-Q4")
        assert report.period_start == "2026-10-01T00:00:00Z"
        assert report.period_end == "2026-12-31T23:59:59Z"

    def test_unknown_framework_raises(self) -> None:
        with pytest.raises(UnknownFrameworkError):
            build_quarterly_evidence_report("UNKNOWN_FRAMEWORK", "2026-Q1")

    def test_invalid_period_raises(self) -> None:
        with pytest.raises(InvalidPeriodError):
            build_quarterly_evidence_report("HIPAA", "2026-Q5")

    def test_invalid_period_format(self) -> None:
        with pytest.raises(InvalidPeriodError):
            build_quarterly_evidence_report("HIPAA", "not-a-period")

    def test_attestation_dicts_summarised(self) -> None:
        att = {
            "run_id": "my-run",
            "policy_decisions": [
                {"decision": "forbid", "rule_id": "phi-disclosure"},
                {"decision": "forbid", "rule_id": "phi-disclosure"},
                {"decision": "allow", "rule_id": "phi-disclosure"},
            ],
        }
        report = build_quarterly_evidence_report("HIPAA", "2026-Q1", attestation_dicts=[att])
        assert report.summary.run_count == 1
        assert report.summary.total_violations == 2
        assert report.summary.violations_by_rule["phi-disclosure"] == 2

    def test_policy_digest_stable(self) -> None:
        r1 = build_quarterly_evidence_report("HIPAA", "2026-Q1", policy_source="forbid X")
        r2 = build_quarterly_evidence_report("HIPAA", "2026-Q1", policy_source="forbid X")
        assert r1.policy_digest == r2.policy_digest

    def test_policy_digest_changes_with_policy(self) -> None:
        r1 = build_quarterly_evidence_report("HIPAA", "2026-Q1", policy_source="forbid X")
        r2 = build_quarterly_evidence_report("HIPAA", "2026-Q1", policy_source="allow Y")
        assert r1.policy_digest != r2.policy_digest

    def test_deterministic_report_id(self) -> None:
        r = build_quarterly_evidence_report("HIPAA", "2026-Q1", report_id="deterministic-id")
        assert r.report_id == "deterministic-id"

    def test_auto_generated_report_id(self) -> None:
        r = build_quarterly_evidence_report("HIPAA", "2026-Q1")
        assert r.report_id  # not empty

    def test_unsigned_by_default(self) -> None:
        r = build_quarterly_evidence_report("HIPAA", "2026-Q1")
        assert r.signature_chain == []

    def test_multiple_attestations(self) -> None:
        atts = [
            {"run_id": f"run-{i}", "policy_decisions": []} for i in range(5)
        ]
        r = build_quarterly_evidence_report("HIPAA", "2026-Q1", attestation_dicts=atts)
        assert r.summary.run_count == 5
        assert r.summary.total_violations == 0


# ---------------------------------------------------------------------------
# Error cases
# ---------------------------------------------------------------------------

class TestErrorCases:
    def test_unsupported_format(self) -> None:
        report = _minimal_report()
        with pytest.raises(UnsupportedFormatError, match="unsupported format"):
            generate_evidence_report(report, fmt="xml")

    def test_invalid_period_non_numeric(self) -> None:
        with pytest.raises(InvalidPeriodError):
            build_quarterly_evidence_report("HIPAA", "twenty-Q1")

    def test_invalid_period_year_out_of_range(self) -> None:
        with pytest.raises(InvalidPeriodError):
            build_quarterly_evidence_report("HIPAA", "1999-Q1")


# ---------------------------------------------------------------------------
# verify_evidence_report
# ---------------------------------------------------------------------------

class TestVerifyEvidenceReport:
    def test_unsigned_report_ok_with_warning(self) -> None:
        report = _minimal_report()
        result = verify_evidence_report(report)
        assert result.ok
        assert any("unsigned" in w.lower() or "no signature" in w.lower() for w in result.warnings)

    def test_invalid_schema_gives_error(self) -> None:
        report = _minimal_report()
        # Patch internal state to make body() return wrong schema.
        original_body = report.body

        def bad_body() -> dict:
            d = original_body()
            d["schema"] = "wrong.schema"
            return d

        report.body = bad_body  # type: ignore[method-assign]
        result = verify_evidence_report(report)
        assert not result.ok
        assert result.errors

    def test_from_dict_roundtrip(self) -> None:
        report = _minimal_report()
        d = report.to_json()
        result = verify_evidence_report(d)
        assert result.ok
        assert result.report is not None
        assert result.report.report_id == report.report_id


# ---------------------------------------------------------------------------
# load_evidence_report
# ---------------------------------------------------------------------------

class TestLoadEvidenceReport:
    def test_load_roundtrip(self, tmp_path: Path) -> None:
        out = tmp_path / "report.evidence.json"
        report = _minimal_report()
        gen = generate_evidence_report(report, fmt="json", output=out)
        loaded, verification = load_evidence_report(out, verify=True)
        assert loaded.report_id == report.report_id
        assert verification.ok

    def test_load_no_verify(self, tmp_path: Path) -> None:
        out = tmp_path / "report.evidence.json"
        report = _minimal_report()
        generate_evidence_report(report, fmt="json", output=out)
        loaded, verification = load_evidence_report(out, verify=False)
        assert loaded.report_id == report.report_id
        assert verification.ok  # ok=True when verify=False
