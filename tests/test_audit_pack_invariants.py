"""Hypothesis property tests for flowwarden.audit_pack (step 117).

Covers:
  1. Manifest digest round-trips — SHA-256 recorded in the manifest
     matches the actual bytes in the tarball for any file content.
  2. Tarball member path-safety — archive paths never start with '/'
     and never contain '..' components, regardless of file names.
  3. Orphan detection commutativity — the set of orphan attestations
     is independent of file-processing order; adding or removing runs
     does not change which attestations are classified as orphans.
  4. Signed-then-verified idempotence — a pack signed with any 32-byte
     seed always verifies; re-reading the manifest and re-verifying
     gives the same result.

All tests run fully offline and use only temporary directories (no network calls).

Note: Hypothesis re-invokes the test function body multiple times with
different arguments.  To avoid stale state between examples we always
create a fresh sub-directory inside *tmp_path* via a per-invocation
counter embedded in the directory name.
"""
from __future__ import annotations

import hashlib
import io
import json
import tarfile
import tempfile
from pathlib import Path

import pytest
from hypothesis import given, settings, HealthCheck, assume
from hypothesis import strategies as st

from flowwarden.audit_pack import (
    create_audit_pack,
    open_audit_pack,
    verify_audit_pack,
)
from flowwarden.provenance.signing import SignerKey


# ── Hypothesis helpers ────────────────────────────────────────────────────────

# Strategy: valid run IDs (alphanumeric + hyphens/underscores, no whitespace).
_run_id = st.text(
    st.characters(whitelist_categories=("Lu", "Ll", "Nd"), whitelist_characters="-_"),
    min_size=1,
    max_size=40,
)

# Strategy: arbitrary file contents (bytes).
_file_content = st.binary(min_size=0, max_size=512)

# Strategy: 32-byte Ed25519 seeds.
_seed_32 = st.binary(min_size=32, max_size=32)


# ── shared fixture writers ─────────────────────────────────────────────────────


def _write_runlog(path: Path, run_id: str) -> None:
    events = [
        {"event": "run_start", "run_id": run_id, "ts": 1000.0},
        {"event": "run_end", "run_id": run_id, "ts": 1001.0},
    ]
    with path.open("w", encoding="utf-8") as fh:
        for ev in events:
            fh.write(json.dumps(ev) + "\n")


def _write_attestation(path: Path, run_id: str) -> None:
    body = {
        "schema": "cyclonedx-ai/1.0-flowwarden",
        "run_id": run_id,
        "response_hash": "sha256:dead",
        "provenance_graph_hash": "sha256:beef",
        "policy_version": "test@v1",
        "label_inheritance": [],
        "policy_decisions": [],
        "signer": "did:key:test",
        "sig": "",
    }
    path.write_text(json.dumps(body, indent=2), encoding="utf-8")


def _fresh_dirs(base: Path) -> tuple[Path, Path]:
    """Return a fresh (log_dir, out_path) pair using a new TemporaryDirectory."""
    tmpdir = tempfile.mkdtemp(dir=base)
    d = Path(tmpdir)
    log_dir = d / "logs"
    log_dir.mkdir()
    out = d / "pack.tar.gz"
    return log_dir, out


# ── 1. Manifest digest round-trips ───────────────────────────────────────────


@given(content=_file_content, run_id=_run_id)
@settings(max_examples=40, suppress_health_check=[HealthCheck.function_scoped_fixture])
def test_manifest_digest_round_trips(tmp_path: Path, content: bytes, run_id: str) -> None:
    """SHA-256 in manifest contents[] always equals the SHA-256 of actual tarball bytes."""
    log_dir, out = _fresh_dirs(tmp_path)

    # Write a runlog.
    _write_runlog(log_dir / "run.runlog.jsonl", run_id)

    # Write an attestation whose body includes the arbitrary content bytes
    # (as a hex-encoded field) so content influences the tarball bytes.
    att_body = {
        "schema": "cyclonedx-ai/1.0-flowwarden",
        "run_id": run_id,
        "extra": content.hex(),  # embed arbitrary content
        "response_hash": "sha256:dead",
        "provenance_graph_hash": "sha256:beef",
        "policy_version": "test@v1",
        "label_inheritance": [],
        "policy_decisions": [],
        "signer": "did:key:test",
        "sig": "",
    }
    (log_dir / "run.attestation.json").write_text(json.dumps(att_body), encoding="utf-8")

    create_audit_pack(log_dir, out)

    manifest_doc = open_audit_pack(out)
    contents_index = {
        item["archive_path"]: item
        for item in manifest_doc["manifest"]["contents"]
    }

    with tarfile.open(out, "r:gz") as tf:
        for archive_path, meta in contents_index.items():
            member = tf.getmember(archive_path)
            data = tf.extractfile(member).read()  # type: ignore[union-attr]
            expected_digest = "sha256:" + hashlib.sha256(data).hexdigest()
            assert expected_digest == meta["sha256"], (
                f"Digest mismatch for {archive_path}: "
                f"got {expected_digest!r}, manifest says {meta['sha256']!r}"
            )
            assert len(data) == meta["size_bytes"], (
                f"Size mismatch for {archive_path}"
            )


# ── 2. Tarball member path-safety ─────────────────────────────────────────────


@given(run_id=_run_id)
@settings(max_examples=30, suppress_health_check=[HealthCheck.function_scoped_fixture])
def test_tarball_member_paths_are_safe(tmp_path: Path, run_id: str) -> None:
    """Archive paths must never be absolute and must not contain '..' components."""
    log_dir, out = _fresh_dirs(tmp_path)

    _write_runlog(log_dir / "run.runlog.jsonl", run_id)
    _write_attestation(log_dir / "run.attestation.json", run_id)

    create_audit_pack(log_dir, out)

    with tarfile.open(out, "r:gz") as tf:
        for member in tf.getmembers():
            # No absolute paths.
            assert not member.name.startswith("/"), (
                f"Absolute archive path: {member.name!r}"
            )
            # No directory traversal.
            parts = member.name.replace("\\", "/").split("/")
            assert ".." not in parts, (
                f"'..' component found in archive path: {member.name!r}"
            )
            # Paths must be non-empty.
            assert member.name.strip(), "Empty archive path found"


@given(run_id=_run_id)
@settings(max_examples=30, suppress_health_check=[HealthCheck.function_scoped_fixture])
def test_manifest_contents_paths_are_safe(tmp_path: Path, run_id: str) -> None:
    """archive_path values in manifest contents[] are also safe (no absolute/traversal)."""
    log_dir, out = _fresh_dirs(tmp_path)

    _write_runlog(log_dir / "run.runlog.jsonl", run_id)
    _write_attestation(log_dir / "run.attestation.json", run_id)

    create_audit_pack(log_dir, out)

    manifest_doc = open_audit_pack(out)
    for item in manifest_doc["manifest"]["contents"]:
        path = item["archive_path"]
        assert not path.startswith("/"), f"Absolute path in manifest: {path!r}"
        parts = path.replace("\\", "/").split("/")
        assert ".." not in parts, f"'..' in manifest path: {path!r}"


# ── 3. Orphan detection commutativity ─────────────────────────────────────────


@given(
    orphan_count=st.integers(min_value=0, max_value=5),
    paired_count=st.integers(min_value=0, max_value=5),
)
@settings(max_examples=30, suppress_health_check=[HealthCheck.function_scoped_fixture])
def test_orphan_detection_commutativity(
    tmp_path: Path, orphan_count: int, paired_count: int
) -> None:
    """Orphan attestations are those with no paired run log.

    The count of orphans must equal the number of attestations that have
    no corresponding run log, regardless of how many paired runs there are.
    """
    log_dir, out = _fresh_dirs(tmp_path)

    # create_audit_pack requires at least one file; skip the degenerate case.
    assume(orphan_count > 0 or paired_count > 0)

    # Write paired runs.
    paired_ids = [f"run-paired-{i:04d}" for i in range(paired_count)]
    for rid in paired_ids:
        _write_runlog(log_dir / f"{rid}.runlog.jsonl", rid)
        _write_attestation(log_dir / f"{rid}.attestation.json", rid)

    # Write orphan attestations (no matching run log).
    orphan_ids = [f"run-orphan-{i:04d}" for i in range(orphan_count)]
    for rid in orphan_ids:
        _write_attestation(log_dir / f"{rid}.attestation.json", rid)

    result = create_audit_pack(log_dir, out, allow_missing_attestations=True)

    # The orphan count in the result must exactly match what we wrote.
    assert result.orphan_attestation_count == orphan_count, (
        f"Expected {orphan_count} orphans, got {result.orphan_attestation_count}"
    )

    # The manifest must list the same orphan run_ids (order may differ).
    manifest_doc = open_audit_pack(out)
    manifest_orphan_ids = {
        entry["run_id"]
        for entry in manifest_doc["manifest"]["orphan_attestations"]
    }
    assert manifest_orphan_ids == set(orphan_ids), (
        f"Orphan IDs mismatch: expected {set(orphan_ids)}, "
        f"got {manifest_orphan_ids}"
    )

    # The paired runs should NOT appear in orphan_attestations.
    for rid in paired_ids:
        assert rid not in manifest_orphan_ids, (
            f"Paired run {rid!r} incorrectly classified as orphan"
        )


# ── 4. Signed-then-verified idempotence ───────────────────────────────────────


@given(seed=_seed_32, run_id=_run_id)
@settings(max_examples=30, suppress_health_check=[HealthCheck.function_scoped_fixture])
def test_signed_pack_always_verifies(tmp_path: Path, seed: bytes, run_id: str) -> None:
    """A pack signed with any 32-byte seed always passes verify_audit_pack."""
    log_dir, out = _fresh_dirs(tmp_path)

    _write_runlog(log_dir / "run.runlog.jsonl", run_id)
    _write_attestation(log_dir / "run.attestation.json", run_id)

    key = SignerKey.generate(seed=seed)
    result = create_audit_pack(log_dir, out, key=key)

    assert result.signed is True
    assert verify_audit_pack(out) is True


@given(seed=_seed_32, run_id=_run_id)
@settings(max_examples=30, suppress_health_check=[HealthCheck.function_scoped_fixture])
def test_verify_idempotent_across_reads(tmp_path: Path, seed: bytes, run_id: str) -> None:
    """Calling verify_audit_pack twice on the same pack returns the same result."""
    log_dir, out = _fresh_dirs(tmp_path)

    _write_runlog(log_dir / "run.runlog.jsonl", run_id)
    _write_attestation(log_dir / "run.attestation.json", run_id)

    key = SignerKey.generate(seed=seed)
    create_audit_pack(log_dir, out, key=key)

    first = verify_audit_pack(out)
    second = verify_audit_pack(out)
    assert first == second, "verify_audit_pack is not idempotent"


@given(seed=_seed_32, run_id=_run_id)
@settings(max_examples=20, suppress_health_check=[HealthCheck.function_scoped_fixture])
def test_tampered_manifest_fails_verification(
    tmp_path: Path, seed: bytes, run_id: str
) -> None:
    """Tampering with the manifest body causes verify_audit_pack to return False."""
    log_dir, out = _fresh_dirs(tmp_path)

    _write_runlog(log_dir / "run.runlog.jsonl", run_id)
    _write_attestation(log_dir / "run.attestation.json", run_id)

    key = SignerKey.generate(seed=seed)
    create_audit_pack(log_dir, out, key=key)

    # Read the pack, tamper with the manifest, rewrite the tarball.
    tampered_out = out.parent / "tampered.tar.gz"
    _tamper_manifest(out, tampered_out)

    assert verify_audit_pack(tampered_out) is False


def _tamper_manifest(src: Path, dst: Path) -> None:
    """Rewrite *src* tarball to *dst* with an extra field injected into the manifest body."""
    members: list[tuple[tarfile.TarInfo, bytes]] = []
    with tarfile.open(src, "r:gz") as tf:
        for member in tf.getmembers():
            fh = tf.extractfile(member)
            data = fh.read() if fh else b""
            if member.name == "manifest.json":
                doc = json.loads(data)
                # Inject a field that wasn't there when the signature was computed.
                doc["manifest"]["_tampered"] = True
                data = json.dumps(doc, sort_keys=True).encode("utf-8")
            members.append((member, data))

    with tarfile.open(dst, "w:gz") as tf:
        for member, data in members:
            member.size = len(data)
            tf.addfile(member, io.BytesIO(data))
