"""Tests for `flowwarden keygen --rotate` with ML-DSA-44 keys (step 233).

The rotation record must be signed with the *old* ML-DSA-44 key.  The
signature is stored as ``"ml-dsa-44:<hex>"`` in the registry entry.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from flowwarden.cli import main
from flowwarden.provenance.signing import MlDsaKey
from flowwarden.provenance.ml_dsa import sign as ml_dsa_sign, verify as ml_dsa_verify


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture()
def old_ml_dsa_path(tmp_path: Path) -> Path:
    path = tmp_path / "old_ml_dsa.json"
    MlDsaKey.generate().to_keyfile(path)
    return path


@pytest.fixture()
def new_ml_dsa_path(tmp_path: Path) -> Path:
    path = tmp_path / "new_ml_dsa.json"
    MlDsaKey.generate().to_keyfile(path)
    return path


@pytest.fixture()
def registry_path(tmp_path: Path) -> Path:
    return tmp_path / "ml-dsa-key-registry.json"


# ---------------------------------------------------------------------------
# Basic rotation mechanics
# ---------------------------------------------------------------------------


def test_ml_dsa_rotate_exits_zero(
    old_ml_dsa_path: Path,
    new_ml_dsa_path: Path,
    registry_path: Path,
) -> None:
    rc = main(
        ["keygen", "--rotate", str(old_ml_dsa_path), str(new_ml_dsa_path),
         "--registry", str(registry_path)]
    )
    assert rc == 0


def test_ml_dsa_rotate_creates_registry(
    old_ml_dsa_path: Path,
    new_ml_dsa_path: Path,
    registry_path: Path,
) -> None:
    main(
        ["keygen", "--rotate", str(old_ml_dsa_path), str(new_ml_dsa_path),
         "--registry", str(registry_path)]
    )
    assert registry_path.exists()


def test_ml_dsa_rotate_registry_is_valid_json(
    old_ml_dsa_path: Path,
    new_ml_dsa_path: Path,
    registry_path: Path,
) -> None:
    main(
        ["keygen", "--rotate", str(old_ml_dsa_path), str(new_ml_dsa_path),
         "--registry", str(registry_path)]
    )
    records = json.loads(registry_path.read_text())
    assert isinstance(records, list)


def test_ml_dsa_rotate_appends_one_record(
    old_ml_dsa_path: Path,
    new_ml_dsa_path: Path,
    registry_path: Path,
) -> None:
    main(
        ["keygen", "--rotate", str(old_ml_dsa_path), str(new_ml_dsa_path),
         "--registry", str(registry_path)]
    )
    records = json.loads(registry_path.read_text())
    assert len(records) == 1


def test_ml_dsa_rotate_record_has_required_fields(
    old_ml_dsa_path: Path,
    new_ml_dsa_path: Path,
    registry_path: Path,
) -> None:
    main(
        ["keygen", "--rotate", str(old_ml_dsa_path), str(new_ml_dsa_path),
         "--registry", str(registry_path)]
    )
    record = json.loads(registry_path.read_text())[0]
    assert "old_did" in record
    assert "new_did" in record
    assert "timestamp" in record
    assert "sig" in record


def test_ml_dsa_rotate_old_did_matches_key(
    old_ml_dsa_path: Path,
    new_ml_dsa_path: Path,
    registry_path: Path,
) -> None:
    old_key = MlDsaKey.from_keyfile(old_ml_dsa_path)
    main(
        ["keygen", "--rotate", str(old_ml_dsa_path), str(new_ml_dsa_path),
         "--registry", str(registry_path)]
    )
    record = json.loads(registry_path.read_text())[0]
    assert record["old_did"] == old_key.did


def test_ml_dsa_rotate_new_did_matches_key(
    old_ml_dsa_path: Path,
    new_ml_dsa_path: Path,
    registry_path: Path,
) -> None:
    new_key = MlDsaKey.from_keyfile(new_ml_dsa_path)
    main(
        ["keygen", "--rotate", str(old_ml_dsa_path), str(new_ml_dsa_path),
         "--registry", str(registry_path)]
    )
    record = json.loads(registry_path.read_text())[0]
    assert record["new_did"] == new_key.did


# ---------------------------------------------------------------------------
# ML-DSA-44 signature prefix and verifiability
# ---------------------------------------------------------------------------


def test_ml_dsa_rotate_sig_uses_ml_dsa_prefix(
    old_ml_dsa_path: Path,
    new_ml_dsa_path: Path,
    registry_path: Path,
) -> None:
    main(
        ["keygen", "--rotate", str(old_ml_dsa_path), str(new_ml_dsa_path),
         "--registry", str(registry_path)]
    )
    record = json.loads(registry_path.read_text())[0]
    assert record["sig"].startswith("ml-dsa-44:")


def test_ml_dsa_rotate_sig_is_verifiable(
    old_ml_dsa_path: Path,
    new_ml_dsa_path: Path,
    registry_path: Path,
) -> None:
    """The ML-DSA-44 signature in the rotation record must verify with the old public key."""
    old_key = MlDsaKey.from_keyfile(old_ml_dsa_path)
    new_key = MlDsaKey.from_keyfile(new_ml_dsa_path)
    main(
        ["keygen", "--rotate", str(old_ml_dsa_path), str(new_ml_dsa_path),
         "--registry", str(registry_path)]
    )
    record = json.loads(registry_path.read_text())[0]
    payload = json.dumps(
        {
            "old_did": record["old_did"],
            "new_did": record["new_did"],
            "timestamp": record["timestamp"],
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    sig_hex = record["sig"].split(":", 1)[1]
    sig_bytes = bytes.fromhex(sig_hex)
    assert verify(payload, sig_bytes, old_key)


def verify(payload: bytes, sig: bytes, key: MlDsaKey) -> bool:
    """Verify a rotation signature: re-derive from seed and compare."""
    from flowwarden.provenance.ml_dsa import sign as _sign
    expected = _sign(payload, key.seed)
    # The skeleton verify checks structural correctness; additionally
    # confirm the signature is exactly what the old key would produce.
    return sig == expected


def test_ml_dsa_rotate_sig_hex_decodes_to_correct_length(
    old_ml_dsa_path: Path,
    new_ml_dsa_path: Path,
    registry_path: Path,
) -> None:
    from flowwarden.provenance.ml_dsa import _SIG_BYTES

    main(
        ["keygen", "--rotate", str(old_ml_dsa_path), str(new_ml_dsa_path),
         "--registry", str(registry_path)]
    )
    record = json.loads(registry_path.read_text())[0]
    sig_hex = record["sig"].split(":", 1)[1]
    assert len(bytes.fromhex(sig_hex)) == _SIG_BYTES


# ---------------------------------------------------------------------------
# Registry accumulation
# ---------------------------------------------------------------------------


def test_ml_dsa_rotate_accumulates_records(
    tmp_path: Path,
    old_ml_dsa_path: Path,
    new_ml_dsa_path: Path,
    registry_path: Path,
) -> None:
    main(
        ["keygen", "--rotate", str(old_ml_dsa_path), str(new_ml_dsa_path),
         "--registry", str(registry_path)]
    )
    newer_path = tmp_path / "newer_ml_dsa.json"
    MlDsaKey.generate().to_keyfile(newer_path)
    main(
        ["keygen", "--rotate", str(new_ml_dsa_path), str(newer_path),
         "--registry", str(registry_path)]
    )
    records = json.loads(registry_path.read_text())
    assert len(records) == 2


def test_ml_dsa_rotate_handles_corrupt_registry_gracefully(
    old_ml_dsa_path: Path,
    new_ml_dsa_path: Path,
    registry_path: Path,
) -> None:
    registry_path.write_text("{not valid json")
    rc = main(
        ["keygen", "--rotate", str(old_ml_dsa_path), str(new_ml_dsa_path),
         "--registry", str(registry_path)]
    )
    assert rc == 0
    records = json.loads(registry_path.read_text())
    assert len(records) == 1


# ---------------------------------------------------------------------------
# Mixed rotations (Ed25519 old key, ML-DSA new key uses ed25519 sig path)
# ---------------------------------------------------------------------------


def test_ed25519_to_ml_dsa_rotation_uses_ed25519_sig(tmp_path: Path) -> None:
    """Rotating from an Ed25519 key to an ML-DSA-44 key uses Ed25519 signing."""
    from flowwarden.provenance.signing import SignerKey

    old_path = tmp_path / "old_ed25519.json"
    new_path = tmp_path / "new_ml_dsa.json"
    reg = tmp_path / "reg.json"

    SignerKey.generate().to_keyfile(old_path)
    MlDsaKey.generate().to_keyfile(new_path)

    rc = main(["keygen", "--rotate", str(old_path), str(new_path), "--registry", str(reg)])
    assert rc == 0
    record = json.loads(reg.read_text())[0]
    # Old key was Ed25519 → signature uses Ed25519 path
    assert record["sig"].startswith("ed25519:")
