"""tests/test_slsa_provenance.py

Offline tests for the SLSA Level 3 build-provenance infrastructure
added in step 96 of 100_STEPS.md.

Covers:
  1. scripts/release/attest_scorecard.py — in-toto Statement generation
     (pure Python, no network, no cosign required).
  2. Workflow YAML structural checks — verifies that the required files
     exist and reference the expected tools/generators.
  3. release.yml integration — confirms the SLSA provenance job is wired
     in and the build-python job exposes artifact hashes.
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
# Allow importing scripts/release/attest_scorecard without installing it.
sys.path.insert(0, str(REPO_ROOT))

from scripts.release.attest_scorecard import (  # noqa: E402
    PREDICATE_TYPE,
    STATEMENT_TYPE,
    build_statement,
    sha256_file,
)


# ── helpers ───────────────────────────────────────────────────────────────────


def _sample_scorecard(
    tmp_path: Path,
    quarter: str = "2026-Q2",
    fw_version: str = "0.1.0",
) -> Path:
    """Write a minimal valid scorecard JSON and return the path."""
    sc = {
        "schema_version": "1",
        "quarter": quarter,
        "generated_at": "2026-05-12T00:00:00Z",
        "flowwarden_version": fw_version,
        "corpus_sha256": "sha256:abc123deadbeef",
        "rows": [],
    }
    p = tmp_path / f"{quarter}.scorecard.json"
    p.write_text(json.dumps(sc), encoding="utf-8")
    return p


# ── sha256_file ───────────────────────────────────────────────────────────────


def test_sha256_file_correct_hex(tmp_path: Path) -> None:
    content = b'{"key": "value"}\n'
    f = tmp_path / "data.json"
    f.write_bytes(content)
    expected_hex = hashlib.sha256(content).hexdigest()
    assert sha256_file(f) == f"sha256:{expected_hex}"


def test_sha256_file_different_contents_different_digests(tmp_path: Path) -> None:
    a = tmp_path / "a.json"
    b = tmp_path / "b.json"
    a.write_bytes(b"aaa")
    b.write_bytes(b"bbb")
    assert sha256_file(a) != sha256_file(b)


# ── build_statement ───────────────────────────────────────────────────────────


def test_build_statement_top_level_type(tmp_path: Path) -> None:
    sc = _sample_scorecard(tmp_path)
    stmt = build_statement(sc)
    assert stmt["_type"] == STATEMENT_TYPE


def test_build_statement_predicate_type(tmp_path: Path) -> None:
    sc = _sample_scorecard(tmp_path)
    stmt = build_statement(sc)
    assert stmt["predicateType"] == PREDICATE_TYPE


def test_build_statement_single_subject(tmp_path: Path) -> None:
    sc = _sample_scorecard(tmp_path)
    stmt = build_statement(sc)
    assert len(stmt["subject"]) == 1


def test_build_statement_subject_name_is_basename(tmp_path: Path) -> None:
    sc = _sample_scorecard(tmp_path)
    stmt = build_statement(sc)
    assert stmt["subject"][0]["name"] == sc.name


def test_build_statement_subject_digest_matches_file(tmp_path: Path) -> None:
    sc = _sample_scorecard(tmp_path)
    stmt = build_statement(sc)
    expected_hex = hashlib.sha256(sc.read_bytes()).hexdigest()
    assert stmt["subject"][0]["digest"]["sha256"] == expected_hex


def test_build_statement_predicate_quarter(tmp_path: Path) -> None:
    sc = _sample_scorecard(tmp_path, quarter="2099-Q4")
    stmt = build_statement(sc)
    assert stmt["predicate"]["quarter"] == "2099-Q4"


def test_build_statement_predicate_version_from_scorecard(tmp_path: Path) -> None:
    sc = _sample_scorecard(tmp_path, fw_version="0.5.0")
    stmt = build_statement(sc)
    assert stmt["predicate"]["flowwardenVersion"] == "0.5.0"


def test_build_statement_predicate_version_override(tmp_path: Path) -> None:
    sc = _sample_scorecard(tmp_path, fw_version="0.5.0")
    stmt = build_statement(sc, flowwarden_version="9.9.9")
    assert stmt["predicate"]["flowwardenVersion"] == "9.9.9"


def test_build_statement_attested_at_utc_format(tmp_path: Path) -> None:
    sc = _sample_scorecard(tmp_path)
    stmt = build_statement(sc)
    attested = stmt["predicate"]["attestedAt"]
    assert re.match(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$", attested), (
        f"attestedAt has unexpected format: {attested!r}"
    )


def test_build_statement_corpus_sha256_preserved(tmp_path: Path) -> None:
    sc = _sample_scorecard(tmp_path)
    stmt = build_statement(sc)
    assert stmt["predicate"]["corpusSha256"] == "sha256:abc123deadbeef"


def test_build_statement_json_serializable(tmp_path: Path) -> None:
    sc = _sample_scorecard(tmp_path)
    stmt = build_statement(sc)
    roundtripped = json.loads(json.dumps(stmt))
    assert roundtripped["predicateType"] == PREDICATE_TYPE


def test_build_statement_stable_subject_digest_across_calls(tmp_path: Path) -> None:
    """Same file → same digest on every call (no random salt)."""
    sc = _sample_scorecard(tmp_path)
    s1 = build_statement(sc)
    s2 = build_statement(sc)
    assert (
        s1["subject"][0]["digest"]["sha256"]
        == s2["subject"][0]["digest"]["sha256"]
    )


# ── main (CLI entry point) ────────────────────────────────────────────────────


def test_main_creates_output_file(tmp_path: Path) -> None:
    from scripts.release.attest_scorecard import main

    sc = _sample_scorecard(tmp_path)
    out = tmp_path / "stmt.json"
    rc = main(["--scorecard", str(sc), "--out", str(out)])
    assert rc == 0
    assert out.is_file()
    parsed = json.loads(out.read_text())
    assert parsed["_type"] == STATEMENT_TYPE


def test_main_output_is_pretty_json(tmp_path: Path) -> None:
    """Output must be indented (human-readable), not a single-line blob."""
    from scripts.release.attest_scorecard import main

    sc = _sample_scorecard(tmp_path)
    out = tmp_path / "stmt.json"
    main(["--scorecard", str(sc), "--out", str(out)])
    text = out.read_text()
    # Pretty-printing means at least one newline inside the object.
    assert "\n" in text


def test_main_version_override(tmp_path: Path) -> None:
    from scripts.release.attest_scorecard import main

    sc = _sample_scorecard(tmp_path, fw_version="0.0.1")
    out = tmp_path / "stmt.json"
    main(["--scorecard", str(sc), "--out", str(out), "--version", "1.0.0"])
    parsed = json.loads(out.read_text())
    assert parsed["predicate"]["flowwardenVersion"] == "1.0.0"


def test_main_missing_scorecard_returns_1(tmp_path: Path) -> None:
    from scripts.release.attest_scorecard import main

    rc = main(
        [
            "--scorecard",
            str(tmp_path / "nonexistent.scorecard.json"),
            "--out",
            str(tmp_path / "out.json"),
        ]
    )
    assert rc == 1


def test_main_creates_parent_directories(tmp_path: Path) -> None:
    from scripts.release.attest_scorecard import main

    sc = _sample_scorecard(tmp_path)
    out = tmp_path / "nested" / "deep" / "stmt.json"
    rc = main(["--scorecard", str(sc), "--out", str(out)])
    assert rc == 0
    assert out.is_file()


# ── workflow YAML structural checks ──────────────────────────────────────────


def _workflow_text(name: str) -> str:
    path = REPO_ROOT / ".github" / "workflows" / name
    assert path.is_file(), f"Missing workflow: {path}"
    return path.read_text(encoding="utf-8")


def test_slsa_provenance_workflow_exists() -> None:
    _workflow_text("slsa-provenance.yml")


def test_slsa_provenance_workflow_references_generator() -> None:
    text = _workflow_text("slsa-provenance.yml")
    assert "slsa-framework/slsa-github-generator" in text, (
        "slsa-provenance.yml must call slsa-framework/slsa-github-generator"
    )


def test_slsa_provenance_workflow_has_id_token_write() -> None:
    text = _workflow_text("slsa-provenance.yml")
    assert "id-token: write" in text


def test_slsa_provenance_workflow_uses_generator_generic_slsa3() -> None:
    text = _workflow_text("slsa-provenance.yml")
    assert "generator_generic_slsa3" in text, (
        "slsa-provenance.yml must use the generic SLSA3 generator workflow"
    )


def test_attest_scorecards_workflow_exists() -> None:
    _workflow_text("attest-scorecards.yml")


def test_attest_scorecards_workflow_triggers_on_scorecard_push() -> None:
    text = _workflow_text("attest-scorecards.yml")
    assert "scorecard" in text
    assert "push" in text


def test_attest_scorecards_workflow_uses_cosign() -> None:
    text = _workflow_text("attest-scorecards.yml")
    assert "cosign" in text.lower()


def test_attest_scorecards_workflow_references_attest_scorecard_script() -> None:
    text = _workflow_text("attest-scorecards.yml")
    assert "attest_scorecard.py" in text


def test_release_workflow_has_slsa_python_job() -> None:
    text = _workflow_text("release.yml")
    assert "slsa-python" in text, (
        "release.yml must contain a 'slsa-python' job for SLSA Level 3 provenance"
    )


def test_release_workflow_build_python_outputs_hashes() -> None:
    text = _workflow_text("release.yml")
    assert "hashes" in text, (
        "release.yml build-python job must expose artifact hashes for SLSA generator"
    )


def test_release_workflow_publishes_intoto_jsonl() -> None:
    text = _workflow_text("release.yml")
    assert "intoto.jsonl" in text, (
        "release.yml publish-release must include the SLSA provenance .intoto.jsonl file"
    )


def test_attest_scorecard_script_exists() -> None:
    p = REPO_ROOT / "scripts" / "release" / "attest_scorecard.py"
    assert p.is_file(), f"Missing: {p}"
