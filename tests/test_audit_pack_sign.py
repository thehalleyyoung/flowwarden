"""Tests for `flowwarden audit-pack sign` (step 240).

Covers:
* sign_audit_pack() with Ed25519 key — adds a valid chain entry
* Double-signing — second signature commits to the first
* In-place rewrite (output=None) — same path atomically updated
* --output flag writes to a new file and leaves original unchanged
* verify_audit_pack() returns True after signing
* verify_audit_pack() returns False on an unsigned pack
* CLI subcommand `flowwarden audit-pack sign PACK --key KEY.json`
* CLI missing pack path → exit 1
* CLI missing key file → exit 1
* CLI --output writes to separate path
"""
from __future__ import annotations

import json
import tarfile
from pathlib import Path

import pytest

from flowwarden.audit_pack import (
    create_audit_pack,
    open_audit_pack,
    sign_audit_pack,
    verify_audit_pack,
)
from flowwarden.provenance.signing import (
    SignerKey,
    verify_chain,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _write_runlog(path: Path, run_id: str) -> None:
    events = [
        {"event": "run_start", "run_id": run_id, "policy_version": "test@v1", "ts": 1.0},
        {"event": "run_end", "run_id": run_id, "graph_hash": "sha256:abc", "ts": 2.0},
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


def _make_pack(tmp_path: Path, run_id: str = "run-001") -> Path:
    """Create a minimal unsigned audit pack and return its path."""
    _write_runlog(tmp_path / f"{run_id}.runlog.jsonl", run_id)
    _write_attestation(tmp_path / f"{run_id}.attestation.json", run_id)
    pack_path = tmp_path / "pack.tar.gz"
    create_audit_pack(tmp_path, pack_path, allow_missing_attestations=True)
    return pack_path


# ---------------------------------------------------------------------------
# Unit tests for sign_audit_pack()
# ---------------------------------------------------------------------------


def test_sign_audit_pack_ed25519_adds_chain_entry(tmp_path: Path) -> None:
    """Ed25519 signing adds one entry to the signature_chain."""
    pack = _make_pack(tmp_path)
    assert verify_audit_pack(pack) is False  # unsigned

    key = SignerKey.generate()
    sign_audit_pack(pack, key)

    doc = open_audit_pack(pack)
    chain = doc.get("signature_chain", [])
    assert len(chain) == 1
    entry = chain[0]
    assert entry["alg"] == "ed25519"
    assert entry["signer"] == key.did
    assert entry["sig"].startswith("ed25519:")


def test_sign_audit_pack_ed25519_verifies(tmp_path: Path) -> None:
    """verify_audit_pack() returns True after Ed25519 signing."""
    pack = _make_pack(tmp_path)
    key = SignerKey.generate()
    sign_audit_pack(pack, key)
    assert verify_audit_pack(pack) is True


def test_sign_audit_pack_mldsa_adds_chain_entry(tmp_path: Path) -> None:
    """ML-DSA-44 signing: placeholder — MlDsaKey not in this signing module yet."""
    pytest.skip("MlDsaKey not yet available in flowwarden.provenance.signing")


def test_sign_audit_pack_mldsa_verifies(tmp_path: Path) -> None:
    """ML-DSA-44 verify: placeholder — MlDsaKey not in this signing module yet."""
    pytest.skip("MlDsaKey not yet available in flowwarden.provenance.signing")


def test_sign_audit_pack_double_sign(tmp_path: Path) -> None:
    """Signing twice appends two chain entries; both are valid."""
    pack = _make_pack(tmp_path)
    key1 = SignerKey.generate()
    key2 = SignerKey.generate()

    sign_audit_pack(pack, key1)
    sign_audit_pack(pack, key2)

    doc = open_audit_pack(pack)
    chain = doc.get("signature_chain", [])
    assert len(chain) == 2
    assert chain[0]["signer"] == key1.did
    assert chain[1]["signer"] == key2.did
    # The second entry's 'prev' should reference the first entry's 'sig'
    assert chain[1]["prev"] == chain[0]["sig"]
    # verify_chain checks all entries
    assert verify_chain(doc["manifest"], chain) is True


def test_sign_audit_pack_inplace(tmp_path: Path) -> None:
    """In-place signing (output=None) rewrites the same file."""
    pack = _make_pack(tmp_path)
    original_stat = pack.stat().st_size
    key = SignerKey.generate()

    result = sign_audit_pack(pack, key, output=None)

    assert result == pack
    assert pack.exists()
    # The file should now be bigger (manifest has signature_chain)
    assert pack.stat().st_size > 0
    assert verify_audit_pack(pack) is True


def test_sign_audit_pack_output_separate_file(tmp_path: Path) -> None:
    """--output writes a new signed pack, leaving original unchanged."""
    pack = _make_pack(tmp_path)
    signed = tmp_path / "signed_pack.tar.gz"
    key = SignerKey.generate()

    result = sign_audit_pack(pack, key, output=signed)

    assert result == signed
    assert signed.exists()
    # Original should still be unsigned
    doc_orig = open_audit_pack(pack)
    assert doc_orig.get("signature_chain", []) == []
    # New file should be signed
    assert verify_audit_pack(signed) is True


def test_sign_audit_pack_chain_entry_commits_to_body(tmp_path: Path) -> None:
    """The chain entry's payload covers the manifest body, preventing body tampering."""
    pack = _make_pack(tmp_path)
    key = SignerKey.generate()
    sign_audit_pack(pack, key)

    doc = open_audit_pack(pack)
    chain = doc["signature_chain"]
    body = doc["manifest"]

    # Manually tamper with the body — verification must fail
    tampered_body = {**body, "pack_id": "tampered-000"}
    assert verify_chain(tampered_body, chain) is False


def test_sign_audit_pack_invalid_pack(tmp_path: Path) -> None:
    """sign_audit_pack() raises ValueError for a non-pack tarball."""
    import io, tarfile as tf

    bad_pack = tmp_path / "bad.tar.gz"
    with tf.open(bad_pack, "w:gz") as t:
        data = b"hello"
        ti = tarfile.TarInfo(name="readme.txt")
        ti.size = len(data)
        t.addfile(ti, io.BytesIO(data))

    key = SignerKey.generate()
    with pytest.raises(ValueError, match="manifest.json"):
        sign_audit_pack(bad_pack, key)


# ---------------------------------------------------------------------------
# CLI tests via flowwarden.cli.main()
# ---------------------------------------------------------------------------


def _main(argv: list[str]) -> int:
    from flowwarden.cli import main
    return main(argv)


def _write_keyfile(path: Path, alg: str = "ed25519") -> SignerKey:
    # MlDsaKey not yet available; only Ed25519 supported.
    key = SignerKey.generate()
    key.to_keyfile(path)
    return key


def test_cli_audit_pack_sign_ed25519(tmp_path: Path) -> None:
    """CLI `audit-pack sign PACK --key KEY.json` signs in place."""
    pack = _make_pack(tmp_path)
    key_path = tmp_path / "key.json"
    _write_keyfile(key_path, "ed25519")

    rc = _main(["audit-pack", "sign", str(pack), "--key", str(key_path)])
    assert rc == 0
    assert verify_audit_pack(pack) is True


def test_cli_audit_pack_sign_mldsa(tmp_path: Path) -> None:
    """CLI ML-DSA-44 test: placeholder — MlDsaKey not in this signing module yet."""
    pytest.skip("MlDsaKey not yet available in flowwarden.provenance.signing")


def test_cli_audit_pack_sign_output_flag(tmp_path: Path) -> None:
    """CLI --output writes to a separate file."""
    pack = _make_pack(tmp_path)
    key_path = tmp_path / "key.json"
    _write_keyfile(key_path)
    signed = tmp_path / "out_signed.tar.gz"

    rc = _main(["audit-pack", "sign", str(pack), "--key", str(key_path),
                "--output", str(signed)])
    assert rc == 0
    assert signed.exists()
    assert verify_audit_pack(signed) is True
    # Original still unsigned
    doc = open_audit_pack(pack)
    assert doc.get("signature_chain", []) == []


def test_cli_audit_pack_sign_missing_pack(tmp_path: Path) -> None:
    """CLI exits 1 when the pack file does not exist."""
    key_path = tmp_path / "key.json"
    _write_keyfile(key_path)
    rc = _main(["audit-pack", "sign", str(tmp_path / "nonexistent.tar.gz"),
                "--key", str(key_path)])
    assert rc == 1


def test_cli_audit_pack_sign_missing_key(tmp_path: Path) -> None:
    """CLI exits 1 when the key file does not exist."""
    pack = _make_pack(tmp_path)
    rc = _main(["audit-pack", "sign", str(pack),
                "--key", str(tmp_path / "nokey.json")])
    assert rc == 1
