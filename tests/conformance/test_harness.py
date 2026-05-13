"""Tests for the reusable FW-IFC conformance harness (100_STEPS §52).

These tests pin three things:

1. The Python reference target produces a clean run against every
   on-disk vector. This is a stricter check than
   ``tests/test_fw_ifc_vectors.py``: it goes through the
   ``ConformanceTarget`` dispatch path that external adapters use,
   not just the byte-level read.
2. The harness's pluggable surface is honest — partially-implemented,
   broken, and exception-raising targets are categorised correctly
   (``SKIP`` / ``FAIL`` / ``ERROR``).
3. The JSON test-plan / external-report wire format is stable and
   round-trips through ``verify_external_report``.
"""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

from .harness import (
    HARNESS_FORMAT_VERSION,
    SUPPORTED_KINDS,
    ConformanceReport,
    ConformanceTarget,
    ConformanceVector,
    NotImplementedForKind,
    PythonReferenceTarget,
    VectorOutcome,
    VectorResult,
    load_vectors,
    run_conformance,
    verify_external_report,
)
from .harness import test_plan as build_test_plan


# ---------------------------------------------------------------------------
# Vector loading
# ---------------------------------------------------------------------------


def test_load_vectors_returns_every_kind():
    vectors = load_vectors()
    assert vectors, "no vectors loaded; specs/fw-ifc/v0.1/vectors/ missing?"
    kinds = {v.kind for v in vectors}
    # Every spec-bearing kind must be represented in the suite. The
    # harness deliberately ignores spec-descriptors (handled by
    # tests/test_fw_ifc_vectors.py).
    assert kinds == set(SUPPORTED_KINDS), (
        f"vector kinds {kinds} != harness SUPPORTED_KINDS {SUPPORTED_KINDS}"
    )


def test_load_vectors_filtered_by_kind():
    only_labels = load_vectors(kinds=["label-lattice"])
    assert only_labels
    assert {v.kind for v in only_labels} == {"label-lattice"}


def test_load_vectors_returns_stable_order():
    a = load_vectors()
    b = load_vectors()
    assert [v.vector_id for v in a] == [v.vector_id for v in b]


def test_load_vectors_skips_index_and_spec_descriptors():
    paths = {v.path for v in load_vectors()}
    assert "INDEX.json" not in paths
    assert not any("spec-descriptors" in p for p in paths)


def test_load_vectors_raises_when_root_missing(tmp_path):
    with pytest.raises(FileNotFoundError):
        load_vectors(root=tmp_path / "does-not-exist")


# ---------------------------------------------------------------------------
# Python reference target — the full suite must be clean
# ---------------------------------------------------------------------------


def test_python_reference_target_is_clean():
    report = run_conformance(PythonReferenceTarget())
    assert report.is_clean, "\n".join(
        f"{r.vector_id}: {r.outcome.value} — {r.message}"
        for r in report.failed
    )
    # Every kind has at least one passing vector.
    passing_kinds = {r.kind for r in report.passed}
    assert passing_kinds == set(SUPPORTED_KINDS)
    # Reference target claims everything; no skips expected.
    assert not report.skipped


def test_python_reference_summary_mentions_target_and_spec():
    report = run_conformance(PythonReferenceTarget())
    summary = report.summary()
    assert "flowwarden-python-reference" in summary
    assert "fw-ifc-v0.1-draft" in summary


# ---------------------------------------------------------------------------
# Harness behaviour for partial / broken / erroring targets
# ---------------------------------------------------------------------------


class _MarkersOnlyTarget(ConformanceTarget):
    name = "markers-only"
    language = "python"

    def supports_kind(self, kind: str) -> bool:
        return kind == "marker-codec"

    def encode_marker_codec(self, vector: ConformanceVector) -> str:
        # Delegate to the Python reference to keep the test focused
        # on the harness's dispatch + skip semantics.
        return PythonReferenceTarget().encode_marker_codec(vector)


def test_partial_target_is_clean_and_skips_other_kinds():
    report = run_conformance(_MarkersOnlyTarget())
    assert report.is_clean
    assert report.skipped, "non-marker kinds must be skipped"
    assert {r.kind for r in report.passed} == {"marker-codec"}
    skipped_kinds = {r.kind for r in report.skipped}
    assert "marker-codec" not in skipped_kinds
    assert skipped_kinds.issubset(set(SUPPORTED_KINDS))


class _BrokenLabelsTarget(ConformanceTarget):
    name = "broken-labels"
    language = "python"

    def supports_kind(self, kind: str) -> bool:
        return kind == "label-lattice"

    def encode_label_lattice(self, vector: ConformanceVector) -> str:
        # Deliberately wrong: empty object is never a valid encoding.
        return "{}"


def test_broken_target_is_not_clean():
    report = run_conformance(_BrokenLabelsTarget())
    assert not report.is_clean
    assert all(r.outcome is VectorOutcome.FAIL for r in report.failed)
    for r in report.failed:
        assert r.actual_digest_sha256 == hashlib.sha256(b"{}").hexdigest()
        assert r.expected_digest_sha256 != r.actual_digest_sha256


class _RaisingTarget(ConformanceTarget):
    name = "raising"
    language = "python"

    def supports_kind(self, kind: str) -> bool:
        return kind == "policy-ir"

    def encode_policy_ir(self, vector: ConformanceVector) -> str:
        raise RuntimeError("simulated encoder bug")


def test_raising_target_is_categorised_as_error():
    report = run_conformance(_RaisingTarget())
    errs = [r for r in report.results if r.outcome is VectorOutcome.ERROR]
    assert errs, "encoder exceptions must surface as ERROR"
    for r in errs:
        assert "RuntimeError" in r.message
        assert "simulated encoder bug" in r.message
    assert not report.is_clean


class _NonStringTarget(ConformanceTarget):
    name = "non-string"
    language = "python"

    def supports_kind(self, kind: str) -> bool:
        return kind == "label-lattice"

    def encode_label_lattice(self, vector: ConformanceVector):  # type: ignore[override]
        return {"not": "a string"}


def test_non_string_return_is_categorised_as_error():
    report = run_conformance(_NonStringTarget())
    errs = [r for r in report.results if r.outcome is VectorOutcome.ERROR]
    assert errs
    assert all("must return canonical-JSON str" in r.message for r in errs)


# ---------------------------------------------------------------------------
# Report shape & determinism
# ---------------------------------------------------------------------------


def test_report_to_json_is_sorted_and_deterministic():
    a = run_conformance(PythonReferenceTarget()).to_json()
    b = run_conformance(PythonReferenceTarget()).to_json()
    assert a == b
    parsed = json.loads(a)
    assert parsed["harness_format_version"] == HARNESS_FORMAT_VERSION
    assert parsed["target"]["name"] == "flowwarden-python-reference"
    assert parsed["summary"]["passed"] == parsed["summary"]["total"]
    assert parsed["summary"]["failed"] == 0
    assert parsed["summary"]["errored"] == 0


def test_report_summary_counts_match_results():
    report = run_conformance(_BrokenLabelsTarget())
    body = report.to_dict()
    assert body["summary"]["passed"] == len(report.passed)
    assert body["summary"]["failed"] == sum(
        1 for r in report.results if r.outcome is VectorOutcome.FAIL
    )
    assert body["summary"]["errored"] == sum(
        1 for r in report.results if r.outcome is VectorOutcome.ERROR
    )
    assert body["summary"]["skipped"] == len(report.skipped)
    assert body["summary"]["total"] == len(report.results)


# ---------------------------------------------------------------------------
# JSON test plan & external report verification
# ---------------------------------------------------------------------------


def test_test_plan_round_trips_through_verify_external_report():
    plan = build_test_plan()
    assert plan["harness_format_version"] == HARNESS_FORMAT_VERSION
    assert plan["vectors"], "test plan has no vectors"
    # A simulated "binding" simply echoes the expected canonical JSON
    # for every vector — that's exactly what a correct encoder would
    # do, so the round-trip must be clean.
    fake_report = {
        "harness_format_version": HARNESS_FORMAT_VERSION,
        "spec_version": plan["spec_version"],
        "target": {"name": "echo-binding", "language": "imaginary"},
        "outputs": [
            {
                "vector_id": v["vector_id"],
                "actual_canonical_json": v["expected_canonical_json"],
            }
            for v in plan["vectors"]
        ],
    }
    verdict = verify_external_report(fake_report)
    assert verdict.is_clean
    assert verdict.target_name == "echo-binding"
    assert verdict.target_language == "imaginary"
    # No skips in this scenario — the fake binding "implemented"
    # every vector.
    assert len(verdict.passed) == len(plan["vectors"])


def test_verify_external_report_rejects_wrong_harness_version():
    bad = {
        "harness_format_version": "wrong-version",
        "spec_version": "fw-ifc-v0.1-draft",
        "target": {"name": "x", "language": "x"},
        "outputs": [],
    }
    with pytest.raises(ValueError):
        verify_external_report(bad)


def test_verify_external_report_marks_missing_outputs_as_skipped():
    plan = build_test_plan()
    one_vid = plan["vectors"][0]["vector_id"]
    one_canonical = plan["vectors"][0]["expected_canonical_json"]
    minimal_report = {
        "harness_format_version": HARNESS_FORMAT_VERSION,
        "spec_version": plan["spec_version"],
        "target": {"name": "tiny", "language": "rust"},
        "outputs": [
            {"vector_id": one_vid, "actual_canonical_json": one_canonical},
        ],
    }
    verdict = verify_external_report(minimal_report)
    assert len(verdict.passed) == 1
    assert verdict.is_clean  # SKIP doesn't block is_clean
    skipped_ids = {r.vector_id for r in verdict.skipped}
    assert one_vid not in skipped_ids
    assert len(verdict.skipped) == len(plan["vectors"]) - 1


def test_verify_external_report_flags_byte_mismatch_as_fail():
    plan = build_test_plan()
    bad_report = {
        "harness_format_version": HARNESS_FORMAT_VERSION,
        "spec_version": plan["spec_version"],
        "target": {"name": "broken-binding", "language": "rust"},
        "outputs": [
            {
                "vector_id": v["vector_id"],
                "actual_canonical_json": "{\"bogus\":true}",
            }
            for v in plan["vectors"]
        ],
    }
    verdict = verify_external_report(bad_report)
    assert not verdict.is_clean
    assert all(r.outcome is VectorOutcome.FAIL for r in verdict.failed)


def test_verify_external_report_flags_non_string_actual_as_error():
    plan = build_test_plan()
    one_vid = plan["vectors"][0]["vector_id"]
    bad_report = {
        "harness_format_version": HARNESS_FORMAT_VERSION,
        "spec_version": plan["spec_version"],
        "target": {"name": "bad", "language": "rust"},
        "outputs": [
            {"vector_id": one_vid, "actual_canonical_json": 42},
        ],
    }
    verdict = verify_external_report(bad_report)
    errs = [r for r in verdict.results if r.outcome is VectorOutcome.ERROR]
    assert len(errs) == 1
    assert errs[0].vector_id == one_vid


# ---------------------------------------------------------------------------
# CLI surface (`python -m tests.conformance ...`)
# ---------------------------------------------------------------------------


def _run_cli(*args: str) -> subprocess.CompletedProcess:
    repo_root = Path(__file__).resolve().parents[2]
    return subprocess.run(
        [sys.executable, "-m", "tests.conformance", *args],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        check=False,
    )


def test_cli_plan_emits_well_formed_json():
    res = _run_cli("plan")
    assert res.returncode == 0, res.stderr
    plan = json.loads(res.stdout)
    assert plan["harness_format_version"] == HARNESS_FORMAT_VERSION
    assert plan["vectors"]


def test_cli_self_succeeds_for_python_reference():
    res = _run_cli("self")
    assert res.returncode == 0, res.stderr
    assert "flowwarden-python-reference" in res.stdout


def test_cli_verify_returns_zero_for_clean_external_report(tmp_path):
    plan_res = _run_cli("plan")
    plan = json.loads(plan_res.stdout)
    fake_report = {
        "harness_format_version": HARNESS_FORMAT_VERSION,
        "spec_version": plan["spec_version"],
        "target": {"name": "echo", "language": "imaginary"},
        "outputs": [
            {
                "vector_id": v["vector_id"],
                "actual_canonical_json": v["expected_canonical_json"],
            }
            for v in plan["vectors"]
        ],
    }
    report_path = tmp_path / "report.json"
    report_path.write_text(json.dumps(fake_report), encoding="utf-8")
    res = _run_cli("verify", "--report", str(report_path))
    assert res.returncode == 0, res.stderr


def test_cli_verify_returns_nonzero_for_dirty_report(tmp_path):
    plan_res = _run_cli("plan")
    plan = json.loads(plan_res.stdout)
    bad_report = {
        "harness_format_version": HARNESS_FORMAT_VERSION,
        "spec_version": plan["spec_version"],
        "target": {"name": "broken", "language": "rust"},
        "outputs": [
            {
                "vector_id": v["vector_id"],
                "actual_canonical_json": "{}",
            }
            for v in plan["vectors"]
        ],
    }
    report_path = tmp_path / "bad.json"
    report_path.write_text(json.dumps(bad_report), encoding="utf-8")
    res = _run_cli("verify", "--report", str(report_path))
    assert res.returncode != 0
