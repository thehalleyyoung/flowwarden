"""Tests for the release tooling under scripts/release/.

These tests exercise the release helper scripts directly (no GitHub
Actions needed) so that step #18 of 100_STEPS.md — signed release
artifacts — has the same regression-test floor as the rest of the
codebase.

Coverage:

* ``scripts/release/checksums.sh`` produces a deterministic, GNU
  sha256sum-compatible manifest, skips its own output, and exits
  non-zero on an empty input directory.
* ``scripts/release/verify_tag.sh`` fails closed when no maintainer
  keys are present, accepts an SSH-signed tag against a generated
  allowed_signers entry, and rejects an unsigned (lightweight) tag.
* ``scripts/release/release_notes.py`` renders a release body that
  embeds the SHA256SUMS table, the IMAGE_DIGESTS table, the resolved
  CHANGELOG section, and the sigstore + cosign verification commands.
* ``.github/workflows/release.yml`` references every helper script the
  jobs depend on, sets the correct OIDC permissions, and gates the
  publish job behind verify-tag.
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest


REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = REPO_ROOT / "scripts" / "release"
WORKFLOW = REPO_ROOT / ".github" / "workflows" / "release.yml"


# ---------------------------------------------------------------------------
# checksums.sh
# ---------------------------------------------------------------------------


def _sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def test_checksums_sh_writes_deterministic_manifest(tmp_path: Path) -> None:
    dist = tmp_path / "dist"
    dist.mkdir()
    (dist / "flowwarden-0.0.1-py3-none-any.whl").write_bytes(b"wheel-bytes")
    (dist / "flowwarden-0.0.1.tar.gz").write_bytes(b"sdist-bytes")
    sbom_dir = dist / "sbom"
    sbom_dir.mkdir()
    (sbom_dir / "flowwarden-python.cdx.json").write_bytes(b'{"a": 1}')

    subprocess.run(
        ["bash", str(SCRIPTS / "checksums.sh"), str(dist)],
        check=True,
        capture_output=True,
    )

    sums = (dist / "SHA256SUMS").read_text(encoding="utf-8").splitlines()
    by_name = {}
    for line in sums:
        digest, _, name = line.partition("  ")
        by_name[name] = digest

    assert by_name["flowwarden-0.0.1-py3-none-any.whl"] == _sha256(
        dist / "flowwarden-0.0.1-py3-none-any.whl"
    )
    assert by_name["flowwarden-0.0.1.tar.gz"] == _sha256(
        dist / "flowwarden-0.0.1.tar.gz"
    )
    # Nested SBOMs are picked up too.
    assert "sbom/flowwarden-python.cdx.json" in by_name

    # Manifest must not list itself, even on a re-run.
    assert "SHA256SUMS" not in by_name
    subprocess.run(
        ["bash", str(SCRIPTS / "checksums.sh"), str(dist)],
        check=True,
        capture_output=True,
    )
    sums2 = (dist / "SHA256SUMS").read_text(encoding="utf-8").splitlines()
    assert sums == sums2, "second run must produce identical manifest"

    # Determinism: filenames must be sorted.
    names = [line.partition("  ")[2] for line in sums]
    assert names == sorted(names)


def test_checksums_sh_fails_on_empty_dir(tmp_path: Path) -> None:
    empty = tmp_path / "empty"
    empty.mkdir()
    res = subprocess.run(
        ["bash", str(SCRIPTS / "checksums.sh"), str(empty)],
        capture_output=True,
    )
    assert res.returncode != 0
    assert b"no artifacts" in res.stderr


# ---------------------------------------------------------------------------
# verify_tag.sh
# ---------------------------------------------------------------------------


def _git(cwd: Path, *args: str, env: dict | None = None) -> str:
    return subprocess.check_output(
        ["git", *args], cwd=str(cwd), text=True, env=env
    ).strip()


def _make_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "config", "user.email", "test@flowwarden.dev")
    _git(repo, "config", "user.name", "Test")
    (repo / "README.md").write_text("hi", encoding="utf-8")
    _git(repo, "add", "README.md")
    _git(repo, "commit", "-q", "-m", "init")

    # Mirror docs/maintainer-keys/ layout.
    (repo / "docs" / "maintainer-keys").mkdir(parents=True)
    (repo / "scripts" / "release").mkdir(parents=True)
    shutil.copy(SCRIPTS / "verify_tag.sh", repo / "scripts" / "release" / "verify_tag.sh")
    return repo


def test_verify_tag_rejects_unsigned_lightweight_tag(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    _git(repo, "tag", "v9.9.9")  # lightweight, no signature
    res = subprocess.run(
        ["bash", "scripts/release/verify_tag.sh", "v9.9.9"],
        cwd=str(repo),
        capture_output=True,
    )
    assert res.returncode != 0
    assert b"not an annotated tag" in res.stderr


def test_verify_tag_rejects_when_no_keys_present(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    _git(repo, "tag", "-a", "-m", "unsigned annotated", "v9.9.9")
    res = subprocess.run(
        ["bash", "scripts/release/verify_tag.sh", "v9.9.9"],
        cwd=str(repo),
        capture_output=True,
    )
    assert res.returncode != 0
    assert b"failed to verify" in res.stderr


def test_verify_tag_accepts_ssh_signed_tag(tmp_path: Path) -> None:
    if shutil.which("ssh-keygen") is None:
        pytest.skip("ssh-keygen not available")
    repo = _make_repo(tmp_path)

    # Generate an ed25519 keypair and configure git to sign with it.
    keydir = tmp_path / "ssh"
    keydir.mkdir()
    privkey = keydir / "id_ed25519"
    subprocess.run(
        ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(privkey),
         "-C", "tester@flowwarden.dev"],
        check=True,
    )
    pubkey = (privkey.with_suffix(".pub")).read_text(encoding="utf-8").strip()
    allowed = repo / "docs" / "maintainer-keys" / "allowed_signers"
    allowed.write_text(
        f"tester@flowwarden.dev,maintainer {pubkey}\n",
        encoding="utf-8",
    )

    _git(repo, "config", "gpg.format", "ssh")
    _git(repo, "config", "user.signingkey", str(privkey))
    _git(repo, "tag", "-s", "-m", "signed test", "v9.9.9")

    res = subprocess.run(
        ["bash", "scripts/release/verify_tag.sh", "v9.9.9"],
        cwd=str(repo),
        capture_output=True,
    )
    assert res.returncode == 0, res.stderr.decode()
    assert b"verified against SSH" in res.stdout


# ---------------------------------------------------------------------------
# release_notes.py
# ---------------------------------------------------------------------------


def _import_release_notes():
    sys.path.insert(0, str(SCRIPTS))
    try:
        import release_notes  # type: ignore
    finally:
        sys.path.pop(0)
    return release_notes


def test_release_notes_render_includes_all_sections(tmp_path: Path) -> None:
    rn = _import_release_notes()
    body = rn.render(
        tag="v0.1.0",
        commit="deadbeef",
        changelog_section="## [0.1.0]\n- did stuff",
        sums_table="| File | SHA-256 |\n| --- | --- |\n| `x.whl` | `abc` |",
        images_table="| Image | Digest |\n| --- | --- |\n| `proxy:v0.1.0` | `sha256:1` |",
        slug="flowwarden/flowwarden",
        build_time="2025-01-01T00:00:00+00:00",
    )
    assert "# flowwarden v0.1.0" in body
    assert "Tag commit: `deadbeef`" in body
    assert "## Changelog" in body and "did stuff" in body
    assert "## Artifact checksums" in body and "x.whl" in body
    assert "## Container images" in body and "proxy:v0.1.0" in body
    assert "## Verifying this release" in body
    # Verification recipes — keep them stable; users copy-paste these.
    assert "git tag --verify v0.1.0" in body
    assert "python -m sigstore verify github" in body
    assert "cosign verify ghcr.io/flowwarden/flowwarden-proxy:v0.1.0" in body
    assert "cosign verify-attestation --type slsaprovenance" in body
    # Identity regex must be exact: a permissive cert-identity is the
    # most common "verified but not actually" mistake when copy-pasting.
    assert (
        "https://github.com/flowwarden/flowwarden/.github/workflows/release.yml@refs/tags/v.*"
        in body
    )


def test_release_notes_omits_image_section_when_no_digests() -> None:
    rn = _import_release_notes()
    body = rn.render(
        tag="v0.1.0",
        commit="deadbeef",
        changelog_section="",
        sums_table="| File | SHA-256 |\n| --- | --- |\n| `x.whl` | `abc` |",
        images_table="",
        slug="flowwarden/flowwarden",
        build_time="2025-01-01T00:00:00+00:00",
    )
    assert "## Container images" not in body


def test_release_notes_changelog_lookup(tmp_path: Path) -> None:
    rn = _import_release_notes()
    cl = tmp_path / "CHANGELOG.md"
    cl.write_text(
        "# Changelog\n\n"
        "## [Unreleased]\n- pending\n\n"
        "## [0.1.0] - 2025-01-01\n- first signed release\n\n"
        "## [0.0.1]\n- initial\n",
        encoding="utf-8",
    )
    section = rn._changelog_section(cl, "v0.1.0")
    assert "first signed release" in section
    assert "[0.0.1]" not in section
    # Falls back to Unreleased for an unknown tag.
    fallback = rn._changelog_section(cl, "v9.9.9")
    assert "pending" in fallback


def test_release_notes_sha256sums_table(tmp_path: Path) -> None:
    rn = _import_release_notes()
    sums = tmp_path / "SHA256SUMS"
    sums.write_text(
        "abc123  flowwarden-0.1.0-py3-none-any.whl\n"
        "def456  flowwarden-0.1.0.tar.gz\n",
        encoding="utf-8",
    )
    table = rn._sha256sums_table(sums)
    assert "| `flowwarden-0.1.0-py3-none-any.whl` | `abc123` |" in table
    assert "| `flowwarden-0.1.0.tar.gz` | `def456` |" in table


def test_release_notes_image_digests_table(tmp_path: Path) -> None:
    rn = _import_release_notes()
    f = tmp_path / "IMAGE_DIGESTS"
    f.write_text(
        "ghcr.io/flowwarden/flowwarden-proxy:v0.1.0@sha256:abc\n"
        "ghcr.io/flowwarden/flowwarden-bench:v0.1.0@sha256:def\n",
        encoding="utf-8",
    )
    table = rn._image_digests(f)
    assert "ghcr.io/flowwarden/flowwarden-proxy:v0.1.0" in table
    assert "sha256:abc" in table


# ---------------------------------------------------------------------------
# .github/workflows/release.yml structural checks
# ---------------------------------------------------------------------------


def test_release_workflow_wires_signing_correctly() -> None:
    text = WORKFLOW.read_text(encoding="utf-8")

    # Must trigger only on tag pushes (or manual dispatch with a tag).
    assert "tags: ['v*']" in text
    assert "workflow_dispatch" in text

    # Verify-tag job exists and runs verify_tag.sh.
    assert "verify-tag:" in text
    assert "scripts/release/verify_tag.sh" in text

    # Sigstore action signs both Python artifacts and SHA256SUMS.
    sigstore_uses = re.findall(
        r"sigstore/gh-action-sigstore-python@", text
    )
    assert len(sigstore_uses) >= 2, "expected sigstore signing for both python dists and SHA256SUMS"
    assert "dist/SHA256SUMS" in text
    assert "scripts/release/checksums.sh" in text

    # Cosign + SLSA provenance for container images.
    assert "sigstore/cosign-installer@" in text
    assert "cosign sign --yes" in text
    assert "actions/attest-build-provenance@" in text

    # OIDC permission must be granted on every signing job.
    # (id-token: write is required for sigstore keyless and cosign keyless.)
    for job in ("build-python", "build-images", "publish-release"):
        # The block for each job must contain id-token: write.
        m = re.search(rf"  {job}:\n.*?(?=^  [a-z]|\Z)", text, re.DOTALL | re.MULTILINE)
        assert m, f"job {job} not found in release.yml"
        assert "id-token: write" in m.group(0), f"{job} missing id-token: write"

    # Publish job depends on verify-tag (transitively through needs).
    # We search for the publish-release job block and verify the required
    # dependencies are listed in its `needs:` clause (in any order, and
    # allow additional dependencies such as bench-overhead-gate).
    m_pub = re.search(
        r"  publish-release:.*?(?=^  [a-zA-Z]|\Z)", text, re.DOTALL | re.MULTILINE
    )
    assert m_pub, "publish-release job not found in release.yml"
    pub_block = m_pub.group(0)
    needs_m = re.search(r"needs:\s*\[([^\]]+)\]", pub_block)
    assert needs_m, "publish-release is missing a 'needs:' list"
    needs_list = [n.strip() for n in needs_m.group(1).split(",")]
    for required in ("verify-tag", "build-python", "build-images"):
        assert required in needs_list, (
            f"publish-release needs: is missing {required!r}; got {needs_list}"
        )

    # Release notes generator is invoked.
    assert "scripts/release/release_notes.py" in text

    # Final upload must include the sigstore bundle and SHA256SUMS so
    # end users can verify without rebuilding the world.
    assert "dist/SHA256SUMS.sigstore" in text
    assert "dist/IMAGE_DIGESTS" in text


def test_release_helper_scripts_are_executable() -> None:
    for name in ("checksums.sh", "verify_tag.sh", "verify_artifacts.sh"):
        p = SCRIPTS / name
        assert p.exists(), p
        assert os.access(p, os.X_OK), f"{p} should be executable"
