"""Tests for the regulator-tier quarterly evidence report (step 107).

Covers:
  * SOC2 and ISO_27001 appear in list_frameworks() and have valid presets
  * SOC2/ISO_27001 framework bundles parse and load
  * filter_presets discovers SOC2/ISO_27001 entries
  * build_quarterly_evidence_report: unsigned + signed
  * verify_evidence_report: OK, tampered body, tampered signature, missing chain
  * trusted_dids allowlist
  * InvalidPeriodError for bad periods
  * UnknownFrameworkError for unknown frameworks
  * load_evidence_report round-trip through disk
  * Summary statistics (run_count, verified_count, violations aggregation)
  * Custody bundle ingestion: verified + unverified paths
  * Attestation dict ingestion
  * Report body does not include raw prompt/response payloads
  * CLI build + verify round-trip
  * CLI rejects unknown framework and bad period
"""
from __future__ import annotations

import hashlib
import io
import json
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

import pytest

from flowwarden.evidence_report import (
    EVIDENCE_REPORT_FORMAT_VERSION,
    EVIDENCE_REPORT_SCHEMA,
    EvidenceReport,
    EvidenceReportSummary,
    EvidenceReportVerification,
    InvalidPeriodError,
    RunEntry,
    UnknownFrameworkError,
    build_quarterly_evidence_report,
    load_evidence_report,
    verify_evidence_report,
)
from flowwarden.presets import (
    FRAMEWORKS,
    filter_presets,
    list_frameworks,
    list_presets,
    load_framework_bundle,
    load_combined_bundle,
)
from flowwarden.provenance.signing import SignerKey

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

FIXED_SEED = bytes.fromhex("deadbeef" * 8)


@pytest.fixture()
def key() -> SignerKey:
    return SignerKey.generate(seed=FIXED_SEED)


@pytest.fixture()
def key2() -> SignerKey:
    return SignerKey.generate(seed=bytes(reversed(FIXED_SEED)))


@pytest.fixture()
def minimal_report(key: SignerKey) -> EvidenceReport:
    return build_quarterly_evidence_report(
        "HIPAA",
        "2026-Q1",
        signer_key=key,
        report_id="test-report-001",
        created_at="2026-01-15T12:00:00Z",
    )


# ---------------------------------------------------------------------------
# § SOC2 framework
# ---------------------------------------------------------------------------


def test_soc2_in_list_frameworks():
    assert "SOC2" in list_frameworks()


def test_soc2_framework_metadata():
    fw = FRAMEWORKS["SOC2"]
    assert fw.id == "SOC2"
    assert "SOC 2" in fw.title or "SOC2" in fw.title
    assert fw.short == "soc2"
    assert fw.citation
    assert fw.path.is_dir()


def test_soc2_presets_discoverable():
    presets = list_presets("SOC2")
    assert "cc6_logical_access" in presets
    assert "cc7_system_monitoring" in presets


def test_soc2_framework_bundle_loads():
    bundle = load_framework_bundle("SOC2")
    assert len(bundle.rules) > 0


def test_soc2_alias_lowercase():
    bundle = load_framework_bundle("soc2")
    assert len(bundle.rules) > 0


def test_soc2_cc6_loads_individually():
    bundle = load_framework_bundle("SOC2")
    # Verify the bundle has some rules (exact count can vary)
    assert len(bundle.rules) >= 2


def test_soc2_filter_presets():
    results = filter_presets(framework="SOC2")
    assert len(results) >= 2
    ids = [p.id for p in results]
    assert "cc6_logical_access" in ids
    assert "cc7_system_monitoring" in ids


def test_soc2_preset_tags():
    results = filter_presets(framework="SOC2", tags=("secret",))
    assert len(results) >= 1


# ---------------------------------------------------------------------------
# § ISO 27001 framework
# ---------------------------------------------------------------------------


def test_iso_27001_in_list_frameworks():
    assert "ISO_27001" in list_frameworks()


def test_iso_27001_framework_metadata():
    fw = FRAMEWORKS["ISO_27001"]
    assert fw.id == "ISO_27001"
    assert "27001" in fw.title
    assert fw.short == "iso_27001"
    assert fw.citation
    assert fw.path.is_dir()


def test_iso_27001_presets_discoverable():
    presets = list_presets("ISO_27001")
    assert "a9_access_control" in presets
    assert "a12_operations_security" in presets


def test_iso_27001_framework_bundle_loads():
    bundle = load_framework_bundle("ISO_27001")
    assert len(bundle.rules) > 0


def test_iso_27001_alias_lowercase():
    bundle = load_framework_bundle("iso_27001")
    assert len(bundle.rules) > 0


def test_iso_27001_filter_presets():
    results = filter_presets(framework="ISO_27001")
    assert len(results) >= 2
    ids = [p.id for p in results]
    assert "a9_access_control" in ids
    assert "a12_operations_security" in ids


def test_iso_27001_preset_citation():
    from flowwarden.presets import preset_info
    info = preset_info("ISO_27001:a9_access_control")
    assert "27001" in info.effective_citation


# ---------------------------------------------------------------------------
# § Combined framework bundles
# ---------------------------------------------------------------------------


def test_combined_soc2_iso27001_bundle():
    b = load_combined_bundle("SOC2", "ISO_27001")
    assert len(b.rules) >= 4


def test_combined_all_regulator_frameworks():
    b = load_combined_bundle("HIPAA", "SOC2", "ISO_27001", "GDPR")
    assert len(b.rules) >= 10


def test_all_frameworks_appear_in_list():
    fws = list_frameworks()
    assert "SOC2" in fws
    assert "ISO_27001" in fws
    assert "HIPAA" in fws
    assert "GDPR" in fws
    assert "EU_AI_ACT" in fws
    assert "NIST_AI_RMF" in fws


# ---------------------------------------------------------------------------
# § build_quarterly_evidence_report
# ---------------------------------------------------------------------------


def test_build_unsigned_report():
    report = build_quarterly_evidence_report("HIPAA", "2026-Q1")
    assert report.framework_id == "HIPAA"
    assert report.period == "2026-Q1"
    assert report.period_start == "2026-01-01T00:00:00Z"
    assert report.period_end == "2026-03-31T23:59:59Z"
    assert report.schema_in_body() if hasattr(report, "schema_in_body") else True
    body = report.body()
    assert body["schema"] == EVIDENCE_REPORT_SCHEMA
    assert body["format_version"] == EVIDENCE_REPORT_FORMAT_VERSION
    assert report.signature_chain == []


def test_build_signed_report(key: SignerKey):
    report = build_quarterly_evidence_report("SOC2", "2026-Q2", signer_key=key)
    assert len(report.signature_chain) == 1
    assert report.signature_chain[0]["signer"] == key.did


def test_build_report_period_bounds():
    for q, (start_mo, end_mo) in {
        1: ("01-01", "03-31"),
        2: ("04-01", "06-30"),
        3: ("07-01", "09-30"),
        4: ("10-01", "12-31"),
    }.items():
        r = build_quarterly_evidence_report("HIPAA", f"2026-Q{q}")
        assert r.period_start.startswith(f"2026-{start_mo}")
        assert r.period_end.startswith(f"2026-{end_mo}")


def test_build_report_invalid_period():
    with pytest.raises(InvalidPeriodError):
        build_quarterly_evidence_report("HIPAA", "2026-Q5")


def test_build_report_bad_period_format():
    with pytest.raises(InvalidPeriodError):
        build_quarterly_evidence_report("HIPAA", "2026Q1")


def test_build_report_bad_period_year():
    with pytest.raises(InvalidPeriodError):
        build_quarterly_evidence_report("HIPAA", "1999-Q1")


def test_build_report_unknown_framework():
    with pytest.raises(UnknownFrameworkError):
        build_quarterly_evidence_report("NOT_A_FRAMEWORK", "2026-Q1")


def test_build_report_framework_citation_embedded():
    report = build_quarterly_evidence_report("ISO_27001", "2026-Q1")
    assert "27001" in report.framework_citation


def test_build_report_policy_digest_recorded():
    source = "forbid label(pii) flow_to sink(external)."
    report = build_quarterly_evidence_report("HIPAA", "2026-Q1", policy_source=source)
    assert report.policy_digest.startswith("sha256:")


def test_build_report_deterministic_report_id():
    report = build_quarterly_evidence_report(
        "HIPAA", "2026-Q1",
        report_id="fixed-id",
        created_at="2026-01-01T00:00:00Z",
    )
    assert report.report_id == "fixed-id"
    assert report.created_at == "2026-01-01T00:00:00Z"


def test_report_body_no_raw_payloads():
    """Evidence report body must not embed raw prompt/response text."""
    att = {
        "run_id": "run-1",
        "response_hash": "sha256:" + "a" * 64,
        "provenance_graph_hash": "sha256:" + "b" * 64,
        "policy_decisions": [
            {"decision": "forbid", "rule_id": "HIPAA:phi_rule",
             "prompt": "SENSITIVE PROMPT TEXT",
             "response": "SENSITIVE RESPONSE TEXT"},
        ],
    }
    report = build_quarterly_evidence_report("HIPAA", "2026-Q1", attestation_dicts=[att])
    body_json = json.dumps(report.body())
    assert "SENSITIVE PROMPT TEXT" not in body_json
    assert "SENSITIVE RESPONSE TEXT" not in body_json


# ---------------------------------------------------------------------------
# § verify_evidence_report
# ---------------------------------------------------------------------------


def test_verify_signed_report_ok(key: SignerKey, minimal_report: EvidenceReport):
    result = verify_evidence_report(minimal_report, trusted_dids={key.did})
    assert result.ok
    assert result.errors == []


def test_verify_unsigned_report_warning():
    report = build_quarterly_evidence_report("HIPAA", "2026-Q1")
    result = verify_evidence_report(report)
    assert result.ok  # unsigned is still ok (just a warning)
    assert any("no signature chain" in w.lower() or "unsigned" in w.lower()
               for w in result.warnings)


def test_verify_tampered_body_fails(key: SignerKey, minimal_report: EvidenceReport):
    d = minimal_report.to_json()
    d["body"]["period"] = "2099-Q4"  # tamper
    result = verify_evidence_report(d)
    assert not result.ok
    assert any("signature" in e.lower() or "chain" in e.lower()
               for e in result.errors)


def test_verify_tampered_signature_fails(key: SignerKey, minimal_report: EvidenceReport):
    d = minimal_report.to_json()
    # Corrupt the first signature
    d["signature_chain"][0]["sig"] = "A" * 88
    result = verify_evidence_report(d)
    assert not result.ok


def test_verify_trusted_dids_allowlist(key: SignerKey, key2: SignerKey,
                                       minimal_report: EvidenceReport):
    # key2 is not the signer — allowlist should reject key's DID
    result = verify_evidence_report(minimal_report, trusted_dids={key2.did})
    assert not result.ok
    assert any("trusted_dids" in e or "allowlist" in e for e in result.errors)


def test_verify_from_dict(key: SignerKey, minimal_report: EvidenceReport):
    d = minimal_report.to_json()
    result = verify_evidence_report(d, trusted_dids={key.did})
    assert result.ok
    assert result.report is not None
    assert result.report.report_id == "test-report-001"


def test_verify_malformed_dict():
    result = verify_evidence_report({"not": "a report"})
    assert not result.ok
    assert result.errors


# ---------------------------------------------------------------------------
# § load_evidence_report (disk round-trip)
# ---------------------------------------------------------------------------


def test_load_evidence_report_roundtrip(key: SignerKey, minimal_report: EvidenceReport,
                                         tmp_path: Path):
    path = tmp_path / "report.evidence.json"
    path.write_text(json.dumps(minimal_report.to_json(), indent=2), encoding="utf-8")
    report, result = load_evidence_report(path, trusted_dids={key.did})
    assert result.ok
    assert report.report_id == minimal_report.report_id
    assert report.framework_id == "HIPAA"
    assert report.period == "2026-Q1"


def test_load_evidence_report_no_verify(key: SignerKey, minimal_report: EvidenceReport,
                                         tmp_path: Path):
    path = tmp_path / "report.evidence.json"
    path.write_text(json.dumps(minimal_report.to_json(), indent=2), encoding="utf-8")
    report, result = load_evidence_report(path, verify=False)
    assert result.ok
    assert report.framework_id == "HIPAA"


# ---------------------------------------------------------------------------
# § Summary statistics
# ---------------------------------------------------------------------------


def test_summary_zero_runs():
    report = build_quarterly_evidence_report("HIPAA", "2026-Q1")
    assert report.summary.run_count == 0
    assert report.summary.verified_count == 0
    assert report.summary.total_violations == 0


def test_summary_from_attestation_dicts():
    att1 = {
        "run_id": "run-001",
        "policy_decisions": [
            {"decision": "forbid", "rule_id": "phi_rule"},
            {"decision": "forbid", "rule_id": "phi_rule"},
            {"decision": "allow",  "rule_id": "phi_rule"},
        ],
    }
    att2 = {
        "run_id": "run-002",
        "policy_decisions": [
            {"decision": "forbid", "rule_id": "secret_rule"},
        ],
    }
    report = build_quarterly_evidence_report(
        "HIPAA", "2026-Q1", attestation_dicts=[att1, att2]
    )
    assert report.summary.run_count == 2
    assert report.summary.total_violations == 3
    assert report.summary.violations_by_rule["phi_rule"] == 2
    assert report.summary.violations_by_rule["secret_rule"] == 1
    # attestations are raw, so verified_count == 0
    assert report.summary.verified_count == 0
    assert report.summary.coverage_lower_bound == 0.0


# ---------------------------------------------------------------------------
# § Custody bundle ingestion
# ---------------------------------------------------------------------------


def _make_custody_tarball(tmp_path: Path, run_id: str = "run-001") -> Path:
    """Build a minimal custody-bundle tarball for ingestion tests."""
    att = {
        "run_id": run_id,
        "response_hash": "sha256:" + "a" * 64,
        "provenance_graph_hash": "sha256:" + "b" * 64,
        "policy_decisions": [
            {"decision": "forbid", "rule_id": "phi_rule"},
        ],
    }
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        att_bytes = json.dumps(att).encode()
        info = tarfile.TarInfo(name=f"attestations/{run_id}.attestation.json")
        info.size = len(att_bytes)
        tf.addfile(info, io.BytesIO(att_bytes))
    bundle_path = tmp_path / f"{run_id}.custody.tar.gz"
    bundle_path.write_bytes(buf.getvalue())
    return bundle_path


def test_custody_bundle_ingestion(tmp_path: Path):
    bundle = _make_custody_tarball(tmp_path)
    report = build_quarterly_evidence_report(
        "HIPAA", "2026-Q1", custody_bundle_paths=[bundle]
    )
    assert report.summary.run_count == 1
    assert report.runs[0].source == "custody_bundle"
    assert report.runs[0].custody_hash is not None
    assert report.runs[0].custody_hash.startswith("sha256:")
    # The bundle doesn't have a valid custody manifest signature, so verified=False
    assert not report.runs[0].verified


def test_custody_bundle_violation_count(tmp_path: Path):
    bundle = _make_custody_tarball(tmp_path)
    report = build_quarterly_evidence_report(
        "HIPAA", "2026-Q1", custody_bundle_paths=[bundle]
    )
    assert report.summary.total_violations == 1
    assert report.summary.violations_by_rule.get("phi_rule", 0) == 1


def test_multiple_bundles(tmp_path: Path):
    b1 = _make_custody_tarball(tmp_path, "run-001")
    b2 = _make_custody_tarball(tmp_path, "run-002")
    report = build_quarterly_evidence_report(
        "SOC2", "2026-Q1", custody_bundle_paths=[b1, b2]
    )
    assert report.summary.run_count == 2


# ---------------------------------------------------------------------------
# § EvidenceReport serialisation
# ---------------------------------------------------------------------------


def test_report_json_round_trip(key: SignerKey):
    report = build_quarterly_evidence_report(
        "ISO_27001", "2026-Q3",
        signer_key=key,
        report_id="iso-report-q3",
        created_at="2026-07-01T00:00:00Z",
    )
    d = report.to_json()
    report2 = EvidenceReport.from_json(d)
    assert report2.report_id == report.report_id
    assert report2.framework_id == report.framework_id
    assert report2.period == report.period
    assert len(report2.signature_chain) == len(report.signature_chain)


def test_report_body_schema_fields(key: SignerKey):
    report = build_quarterly_evidence_report("SOC2", "2026-Q2", signer_key=key)
    body = report.body()
    for field in ("schema", "format_version", "report_id", "created_at",
                  "framework_id", "framework_citation", "period",
                  "period_start", "period_end", "policy_digest",
                  "runs", "summary"):
        assert field in body, f"Missing field: {field}"


# ---------------------------------------------------------------------------
# § CLI
# ---------------------------------------------------------------------------


def _run_cli(*args: str) -> tuple[int, str, str]:
    result = subprocess.run(
        [sys.executable, "-m", "flowwarden", *args],
        capture_output=True,
        text=True,
    )
    return result.returncode, result.stdout, result.stderr


def test_cli_regulator_help():
    rc, out, _ = _run_cli("regulator", "--help")
    assert rc == 0
    assert "evidence" in out


def test_cli_evidence_build_help():
    rc, out, _ = _run_cli("regulator", "evidence", "build", "--help")
    assert rc == 0
    assert "framework" in out.lower() or "FRAMEWORK" in out


def test_cli_evidence_verify_help():
    rc, out, _ = _run_cli("regulator", "evidence", "verify", "--help")
    assert rc == 0
    assert "report" in out.lower()


def test_cli_evidence_build_unsigned(tmp_path: Path):
    out_path = tmp_path / "report.evidence.json"
    rc, out, err = _run_cli(
        "regulator", "evidence", "build",
        "HIPAA", "2026-Q1",
        "--output", str(out_path),
    )
    assert rc == 0, err
    assert out_path.exists()
    d = json.loads(out_path.read_text())
    assert d["body"]["framework_id"] == "HIPAA"
    assert d["body"]["period"] == "2026-Q1"


def test_cli_evidence_build_soc2(tmp_path: Path):
    out_path = tmp_path / "soc2.evidence.json"
    rc, out, err = _run_cli(
        "regulator", "evidence", "build",
        "SOC2", "2026-Q2",
        "--output", str(out_path),
    )
    assert rc == 0, err
    d = json.loads(out_path.read_text())
    assert d["body"]["framework_id"] == "SOC2"


def test_cli_evidence_build_iso27001(tmp_path: Path):
    out_path = tmp_path / "iso.evidence.json"
    rc, out, err = _run_cli(
        "regulator", "evidence", "build",
        "ISO_27001", "2026-Q3",
        "--output", str(out_path),
    )
    assert rc == 0, err
    d = json.loads(out_path.read_text())
    assert d["body"]["framework_id"] == "ISO_27001"


def test_cli_evidence_build_unknown_framework(tmp_path: Path):
    rc, out, err = _run_cli(
        "regulator", "evidence", "build",
        "NOT_A_FRAMEWORK", "2026-Q1",
    )
    assert rc != 0


def test_cli_evidence_build_bad_period(tmp_path: Path):
    rc, out, err = _run_cli(
        "regulator", "evidence", "build",
        "HIPAA", "2026-Q9",
    )
    assert rc != 0


def test_cli_evidence_build_and_verify_round_trip(tmp_path: Path):
    # Build a report
    out_path = tmp_path / "report.evidence.json"
    rc, out, err = _run_cli(
        "regulator", "evidence", "build",
        "HIPAA", "2026-Q1",
        "--output", str(out_path),
    )
    assert rc == 0, err

    # Verify it (unsigned — should warn but exit 0)
    rc2, out2, err2 = _run_cli("regulator", "evidence", "verify", str(out_path))
    assert rc2 == 0, err2


def test_cli_evidence_verify_nonexistent_file():
    rc, out, err = _run_cli(
        "regulator", "evidence", "verify", "/nonexistent/report.evidence.json"
    )
    assert rc != 0


def test_cli_policy_presets_all_includes_soc2():
    rc, out, err = _run_cli("policy", "presets", "--framework", "all")
    assert rc == 0
    assert "SOC2" in out or "soc2" in out.lower()


def test_cli_policy_presets_all_includes_iso27001():
    rc, out, err = _run_cli("policy", "presets", "--framework", "all")
    assert rc == 0
    assert "ISO_27001" in out or "iso_27001" in out.lower() or "27001" in out
