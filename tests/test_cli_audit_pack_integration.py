"""End-to-end integration test for the audit-pack CLI workflow (step 122).

Tests: create a pack → corrupt the manifest → verify fails → fix manifest →
verify succeeds.  All offline, using only tmp_path.
"""
from __future__ import annotations

import gzip
import io
import json
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest

from flowwarden.audit_pack import (
    MANIFEST_FILENAME,
    create_audit_pack,
    open_audit_pack,
    verify_audit_pack,
)
from flowwarden.provenance.signing import SignerKey


# ── fixture helpers ──────────────────────────────────────────────────────────


def _write_runlog(path: Path, run_id: str) -> None:
    events = [
        {"event": "run_start", "run_id": run_id, "policy_version": "test@v1", "ts": 1.0},
        {"event": "run_end", "run_id": run_id, "graph_hash": "sha256:abc", "ts": 2.0},
    ]
    with path.open("w", encoding="utf-8") as fh:
        for ev in events:
            fh.write(json.dumps(ev, sort_keys=True) + "\n")


def _write_attestation(path: Path, run_id: str) -> None:
    body = {
        "schema": "cyclonedx-ai/1.0-flowwarden",
        "run_id": run_id,
        "response_hash": "sha256:dead",
        "provenance_graph_hash": "sha256:beef",
        "policy_version": "test@v1",
        "label_inheritance": [],
        "policy_decisions": [],
        "signer": "did:key:flowwarden-test",
        "sig": "",
    }
    path.write_text(json.dumps(body, indent=2), encoding="utf-8")


def _write_policy(path: Path) -> None:
    path.write_text('forbid label(pii) flow_to sink(email);\n', encoding="utf-8")


def _make_log_dir(tmp_path: Path, run_id: str) -> Path:
    log_dir = tmp_path / "logs"
    log_dir.mkdir()
    _write_runlog(log_dir / f"{run_id}.runlog.jsonl", run_id)
    _write_attestation(log_dir / f"{run_id}.attestation.json", run_id)
    _write_policy(log_dir / "starter.fw")
    return log_dir


# ── helpers for tarball surgery ───────────────────────────────────────────────


def _rewrite_manifest(pack_path: Path, new_manifest_doc: dict) -> None:
    """Replace the manifest.json inside a .tar.gz with new_manifest_doc."""
    new_bytes = json.dumps(new_manifest_doc, sort_keys=True, indent=2).encode("utf-8")

    # Read all existing members except manifest.json
    members: list[tuple[tarfile.TarInfo, bytes]] = []
    with tarfile.open(pack_path, "r:gz") as tf:
        for member in tf.getmembers():
            if member.name == MANIFEST_FILENAME:
                continue
            fh = tf.extractfile(member)
            data = fh.read() if fh else b""
            members.append((member, data))

    # Re-write tarball with updated manifest
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        ti = tarfile.TarInfo(name=MANIFEST_FILENAME)
        ti.size = len(new_bytes)
        tf.addfile(ti, io.BytesIO(new_bytes))
        for member, data in members:
            member.size = len(data)
            tf.addfile(member, io.BytesIO(data))
    pack_path.write_bytes(buf.getvalue())


def _corrupt_manifest_signature(pack_path: Path) -> None:
    """Flip a byte in the first signature inside the pack's manifest."""
    doc = open_audit_pack(pack_path)
    chain = doc.get("signature_chain", [])
    if not chain:
        # No signature — inject a fake invalid one.
        doc["signature_chain"] = [{"alg": "ed25519", "signer": "did:key:z1", "sig": "ed25519:0000", "prev": None}]
    else:
        sig_str: str = chain[0].get("sig", "ed25519:")
        # Flip the last hex character.
        if sig_str.endswith("a"):
            chain[0]["sig"] = sig_str[:-1] + "b"
        else:
            chain[0]["sig"] = sig_str[:-1] + "a"
    _rewrite_manifest(pack_path, doc)


# ── tests ─────────────────────────────────────────────────────────────────────


class TestAuditPackIntegration:
    """Full create→corrupt→fix lifecycle, all offline."""

    def test_create_pack_verifies_clean(self, tmp_path: Path) -> None:
        """A freshly-created signed pack should verify successfully."""
        run_id = "run-integ-001"
        log_dir = _make_log_dir(tmp_path, run_id)
        pack = tmp_path / "pack.tar.gz"
        key = SignerKey.generate()

        result = create_audit_pack(log_dir, pack, key=key)

        assert result.signed
        assert result.run_count == 1
        assert verify_audit_pack(pack)

    def test_corrupt_manifest_signature_fails_verify(self, tmp_path: Path) -> None:
        """Corrupting the manifest's signature should make verify return False."""
        run_id = "run-integ-002"
        log_dir = _make_log_dir(tmp_path, run_id)
        pack = tmp_path / "pack.tar.gz"
        key = SignerKey.generate()

        create_audit_pack(log_dir, pack, key=key)

        # Sanity: valid before corruption.
        assert verify_audit_pack(pack)

        _corrupt_manifest_signature(pack)

        # Now verification must fail.
        assert not verify_audit_pack(pack)

    def test_fix_pack_restores_verify(self, tmp_path: Path) -> None:
        """Re-creating the pack from the same inputs restores successful verification."""
        run_id = "run-integ-003"
        log_dir = _make_log_dir(tmp_path, run_id)
        pack = tmp_path / "pack.tar.gz"
        key = SignerKey.generate()

        create_audit_pack(log_dir, pack, key=key)
        assert verify_audit_pack(pack)

        # Corrupt
        _corrupt_manifest_signature(pack)
        assert not verify_audit_pack(pack)

        # Fix: recreate the pack with the same key.
        pack.unlink()
        create_audit_pack(log_dir, pack, key=key)

        # Should pass again.
        assert verify_audit_pack(pack)

    def test_unsigned_pack_fails_verify(self, tmp_path: Path) -> None:
        """A pack created without a key has an empty signature chain and fails verify."""
        run_id = "run-integ-004"
        log_dir = _make_log_dir(tmp_path, run_id)
        pack = tmp_path / "pack.tar.gz"

        result = create_audit_pack(log_dir, pack, key=None)

        assert not result.signed
        assert not verify_audit_pack(pack)

    def test_open_pack_returns_manifest_body(self, tmp_path: Path) -> None:
        """open_audit_pack should return the manifest dict without verifying."""
        run_id = "run-integ-005"
        log_dir = _make_log_dir(tmp_path, run_id)
        pack = tmp_path / "pack.tar.gz"
        key = SignerKey.generate()

        create_audit_pack(log_dir, pack, key=key)
        # Corrupt the signature — open should still work.
        _corrupt_manifest_signature(pack)

        doc = open_audit_pack(pack)
        assert "manifest" in doc
        assert doc["manifest"]["runs"][0]["run_id"] == run_id

    def test_corrupt_manifest_json_raises_on_open(self, tmp_path: Path) -> None:
        """Replacing manifest bytes with invalid JSON should raise on open."""
        run_id = "run-integ-006"
        log_dir = _make_log_dir(tmp_path, run_id)
        pack = tmp_path / "pack.tar.gz"
        key = SignerKey.generate()

        create_audit_pack(log_dir, pack, key=key)

        # Overwrite the tarball with a version containing a corrupt manifest.
        members: list[tuple[tarfile.TarInfo, bytes]] = []
        with tarfile.open(pack, "r:gz") as tf:
            for member in tf.getmembers():
                if member.name == MANIFEST_FILENAME:
                    continue
                fh = tf.extractfile(member)
                data = fh.read() if fh else b""
                members.append((member, data))

        invalid_json = b"NOT_JSON{"
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tf:
            ti = tarfile.TarInfo(name=MANIFEST_FILENAME)
            ti.size = len(invalid_json)
            tf.addfile(ti, io.BytesIO(invalid_json))
            for member, data in members:
                member.size = len(data)
                tf.addfile(member, io.BytesIO(data))
        pack.write_bytes(buf.getvalue())

        with pytest.raises((json.JSONDecodeError, ValueError)):
            open_audit_pack(pack)


# ── CLI subprocess path ───────────────────────────────────────────────────────


class TestAuditPackCLI:
    """Drive the same lifecycle through the flowwarden CLI subprocess."""

    def _run(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-m", "flowwarden", *args],
            capture_output=True,
            text=True,
        )

    def test_cli_create_and_verify(self, tmp_path: Path) -> None:
        """CLI audit-pack + audit-pack-verify round-trip."""
        run_id = "run-cli-001"
        log_dir = _make_log_dir(tmp_path, run_id)
        pack = tmp_path / "pack.tar.gz"

        result = self._run("audit-pack", str(log_dir), "--output", str(pack))
        assert result.returncode == 0, result.stderr

        verify = self._run("audit-pack-verify", str(pack))
        # Without a key the pack has no signature → verify exits 1.
        # That is the documented contract (no key → no chain → fails verify).
        assert verify.returncode == 1

    def test_cli_corrupt_manifest_verify_fails(self, tmp_path: Path) -> None:
        """Corrupt the manifest via the Python API, then check CLI verify fails."""
        run_id = "run-cli-002"
        log_dir = _make_log_dir(tmp_path, run_id)
        pack = tmp_path / "pack.tar.gz"

        # Create pack without a signing key (for simplicity).
        self._run("audit-pack", str(log_dir), "--output", str(pack))

        # Inject a bogus signature chain.
        doc = open_audit_pack(pack)
        doc["signature_chain"] = [
            {"alg": "ed25519", "signer": "did:key:z1", "sig": "ed25519:badbad", "prev": None}
        ]
        _rewrite_manifest(pack, doc)

        verify = self._run("audit-pack-verify", str(pack))
        assert verify.returncode == 1

    def test_cli_open_pack_prints_json(self, tmp_path: Path) -> None:
        """audit-pack-open should print parseable JSON to stdout."""
        run_id = "run-cli-003"
        log_dir = _make_log_dir(tmp_path, run_id)
        pack = tmp_path / "pack.tar.gz"

        self._run("audit-pack", str(log_dir), "--output", str(pack))

        result = self._run("audit-pack-open", str(pack))
        assert result.returncode == 0, result.stderr

        parsed = json.loads(result.stdout)
        assert "manifest" in parsed
        assert parsed["manifest"]["runs"][0]["run_id"] == run_id
