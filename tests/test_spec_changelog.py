"""Tests for flowwarden.spec_changelog (100_STEPS.md §31).

These tests are the contract that keeps the per-spec-object
wire-format changelog and INDEX.json in lockstep with the live
:mod:`flowwarden.spec` descriptors. Every recorded
``(kind, spec_version, digest_sha256)`` row must match what the live
descriptor produces today; if the descriptor changes without a
corresponding changelog entry, the build fails here.
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from flowwarden import spec_changelog
from flowwarden.spec import (
    ATTESTATION_BUNDLE_SPEC,
    LABEL_LATTICE_SPEC,
    MARKER_CODEC_SPEC,
    POLICY_IR_SPEC,
)


REPO_ROOT = Path(__file__).resolve().parents[1]
CHANGELOG_DIR = REPO_ROOT / "specs" / "fw-ifc" / "changelog"


def test_changelog_directory_layout() -> None:
    """The on-disk layout matches the names referenced everywhere."""
    assert (CHANGELOG_DIR / "INDEX.json").is_file()
    for name in ("label-lattice", "marker-codec", "policy-ir", "attestation-bundle"):
        assert (CHANGELOG_DIR / f"{name}.md").is_file(), name
    # Top-level overview.
    assert (REPO_ROOT / "specs" / "fw-ifc" / "CHANGELOG.md").is_file()


def test_load_changelog_basic() -> None:
    cl = spec_changelog.load_changelog()
    assert cl.schema == spec_changelog.CHANGELOG_INDEX_SCHEMA
    kinds = cl.kinds()
    assert set(kinds) == {
        "fw-ifc/label-lattice",
        "fw-ifc/marker-codec",
        "fw-ifc/policy-ir",
        "fw-ifc/attestation-bundle",
    }
    for kind in kinds:
        obj = cl.by_kind(kind)
        assert obj.versions, f"{kind} has no recorded versions"
        latest = obj.latest()
        assert latest.spec_version.startswith("fw-ifc-")
        assert len(latest.digest_sha256) == 64
        bytes.fromhex(latest.digest_sha256)
        assert latest.status in {"draft", "candidate", "stable", "superseded"}


@pytest.mark.parametrize(
    "kind, live_spec",
    [
        ("fw-ifc/label-lattice", LABEL_LATTICE_SPEC),
        ("fw-ifc/marker-codec", MARKER_CODEC_SPEC),
        ("fw-ifc/policy-ir", POLICY_IR_SPEC),
        ("fw-ifc/attestation-bundle", ATTESTATION_BUNDLE_SPEC),
    ],
)
def test_recorded_digest_matches_live_descriptor(kind, live_spec) -> None:
    """The headline contract: changelog INDEX.json digests must match
    whatever ``flowwarden.spec.<KIND>_SPEC.digest()`` returns at the
    *current* spec_version. Otherwise the spec drifted without a
    changelog bump.
    """
    cl = spec_changelog.load_changelog()
    entry = cl.by_kind(kind).at(live_spec.spec_version)
    assert entry.digest_sha256 == live_spec.digest(), (
        f"{kind} {live_spec.spec_version}: changelog records "
        f"{entry.digest_sha256!r} but live descriptor digest is "
        f"{live_spec.digest()!r}. Update specs/fw-ifc/changelog/."
    )


def test_verify_against_live_specs_clean() -> None:
    assert spec_changelog.verify_against_live_specs() == ()


def test_changelog_md_files_reference_their_digest() -> None:
    """Each per-object markdown must literally contain the recorded
    digest string. Otherwise a reader who consults the markdown alone
    sees a different value from INDEX.json."""
    cl = spec_changelog.load_changelog()
    for obj in cl.objects:
        md_path = REPO_ROOT / obj.changelog
        text = md_path.read_text(encoding="utf-8")
        for v in obj.versions:
            assert v.digest_sha256 in text, (
                f"{obj.changelog}: missing recorded digest "
                f"{v.digest_sha256} for {v.spec_version}"
            )
            assert v.spec_version in text, (
                f"{obj.changelog}: missing version header "
                f"{v.spec_version}"
            )


def test_descriptor_vector_path_resolves() -> None:
    cl = spec_changelog.load_changelog()
    for obj in cl.objects:
        for v in obj.versions:
            p = REPO_ROOT / v.descriptor_vector
            assert p.is_file(), f"missing descriptor vector {p}"
            blob = json.loads(p.read_text(encoding="utf-8"))
            assert blob["expected"]["digest_sha256"] == v.digest_sha256


def test_latest_entry_helper() -> None:
    e = spec_changelog.latest_entry("fw-ifc/policy-ir")
    assert e.spec_version == POLICY_IR_SPEC.spec_version
    assert e.digest_sha256 == POLICY_IR_SPEC.digest()


def test_diff_versions_self_diff_is_same() -> None:
    """Diffing v0.1 against itself yields a no-op diff."""
    v = LABEL_LATTICE_SPEC.spec_version
    d = spec_changelog.diff_versions("fw-ifc/label-lattice", v, v)
    assert d.same is True
    assert d.added_keys == ()
    assert d.removed_keys == ()
    assert d.changed_keys == ()
    assert d.from_digest == d.to_digest == LABEL_LATTICE_SPEC.digest()


def test_diff_versions_unknown_version_raises() -> None:
    with pytest.raises(KeyError):
        spec_changelog.diff_versions(
            "fw-ifc/label-lattice",
            "fw-ifc-v0.1-draft",
            "fw-ifc-v0.99-imaginary",
        )


def test_invalid_index_rejected(tmp_path) -> None:
    """The loader rejects an INDEX.json with the wrong schema string."""
    fake = tmp_path / "specs" / "fw-ifc" / "changelog"
    fake.mkdir(parents=True)
    (fake / "label-lattice.md").write_text("# stub", encoding="utf-8")
    (fake / "INDEX.json").write_text(json.dumps({
        "schema": "wrong/schema/v9",
        "objects": [{
            "kind": "fw-ifc/label-lattice",
            "changelog": "specs/fw-ifc/changelog/label-lattice.md",
            "python_class": "x",
            "versions": [{
                "spec_version": "fw-ifc-v0.1-draft",
                "released": "2025-01-15",
                "status": "draft",
                "digest_sha256": "0" * 64,
                "vectors_path": "x", "descriptor_vector": "x",
            }],
        }],
    }), encoding="utf-8")
    with pytest.raises(ValueError, match="unsupported schema"):
        spec_changelog.load_changelog(root=tmp_path)


def test_invalid_index_bad_digest_rejected(tmp_path) -> None:
    fake = tmp_path / "specs" / "fw-ifc" / "changelog"
    fake.mkdir(parents=True)
    (fake / "label-lattice.md").write_text("# stub", encoding="utf-8")
    (fake / "INDEX.json").write_text(json.dumps({
        "schema": spec_changelog.CHANGELOG_INDEX_SCHEMA,
        "objects": [{
            "kind": "fw-ifc/label-lattice",
            "changelog": "specs/fw-ifc/changelog/label-lattice.md",
            "python_class": "x",
            "versions": [{
                "spec_version": "fw-ifc-v0.1-draft",
                "released": "2025-01-15",
                "status": "draft",
                "digest_sha256": "not-hex",  # too short, non-hex
                "vectors_path": "x", "descriptor_vector": "x",
            }],
        }],
    }), encoding="utf-8")
    with pytest.raises(ValueError, match="bad digest_sha256"):
        spec_changelog.load_changelog(root=tmp_path)


def test_loader_via_env_var(monkeypatch, tmp_path) -> None:
    """FLOWWARDEN_SPECS_ROOT lets a wheel install point at a vendored copy."""
    # Round-trip the real layout into tmp_path, then point the env var at it.
    import shutil
    shutil.copytree(
        REPO_ROOT / "specs",
        tmp_path / "specs",
    )
    monkeypatch.setenv("FLOWWARDEN_SPECS_ROOT", str(tmp_path))
    cl = spec_changelog.load_changelog()
    assert cl.schema == spec_changelog.CHANGELOG_INDEX_SCHEMA


# ---- CLI smoke tests --------------------------------------------------------


def _run_cli(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "flowwarden", *args],
        capture_output=True,
        text=True,
        cwd=REPO_ROOT,
        check=False,
    )


def test_cli_changelog_lists_rows() -> None:
    cp = _run_cli("conformance", "changelog", "--json")
    assert cp.returncode == 0, cp.stderr
    body = json.loads(cp.stdout)
    assert body["schema"] == spec_changelog.CHANGELOG_INDEX_SCHEMA
    assert body["mismatches"] == []
    kinds = {r["kind"] for r in body["rows"]}
    assert "fw-ifc/policy-ir" in kinds


def test_cli_changelog_verify_clean() -> None:
    cp = _run_cli("conformance", "changelog", "--verify", "--json")
    assert cp.returncode == 0, cp.stderr + cp.stdout
    body = json.loads(cp.stdout)
    assert body["ok"] is True
    assert body["mismatches"] == []


def test_cli_changelog_self_diff() -> None:
    v = LABEL_LATTICE_SPEC.spec_version
    cp = _run_cli(
        "conformance", "changelog",
        "--kind", "fw-ifc/label-lattice",
        "--diff", f"{v}..{v}",
        "--json",
    )
    assert cp.returncode == 0, cp.stderr
    body = json.loads(cp.stdout)
    assert body["same"] is True
    assert body["added_keys"] == []
    assert body["removed_keys"] == []
