"""Tests for `flowwarden keygen --rotate` key-rotation subcommand (Step 129)."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from flowwarden.cli import main
from flowwarden.provenance.signing import SignerKey
from flowwarden.provenance import ed25519 as _ed25519


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture()
def old_key_path(tmp_path: Path) -> Path:
    path = tmp_path / "old.key"
    SignerKey.generate().to_keyfile(path)
    return path


@pytest.fixture()
def new_key_path(tmp_path: Path) -> Path:
    path = tmp_path / "new.key"
    SignerKey.generate().to_keyfile(path)
    return path


@pytest.fixture()
def registry_path(tmp_path: Path) -> Path:
    return tmp_path / "key-registry.json"


# ---------------------------------------------------------------------------
# CLI integration tests
# ---------------------------------------------------------------------------


def test_rotate_exits_zero(
    tmp_path: Path,
    old_key_path: Path,
    new_key_path: Path,
    registry_path: Path,
) -> None:
    rc = main(
        [
            "keygen",
            "--rotate",
            str(old_key_path),
            str(new_key_path),
            "--registry",
            str(registry_path),
        ]
    )
    assert rc == 0


def test_rotate_creates_registry(
    tmp_path: Path,
    old_key_path: Path,
    new_key_path: Path,
    registry_path: Path,
) -> None:
    main(
        [
            "keygen",
            "--rotate",
            str(old_key_path),
            str(new_key_path),
            "--registry",
            str(registry_path),
        ]
    )
    assert registry_path.exists()


def test_rotate_registry_is_valid_json(
    tmp_path: Path,
    old_key_path: Path,
    new_key_path: Path,
    registry_path: Path,
) -> None:
    main(
        [
            "keygen",
            "--rotate",
            str(old_key_path),
            str(new_key_path),
            "--registry",
            str(registry_path),
        ]
    )
    records = json.loads(registry_path.read_text())
    assert isinstance(records, list)


def test_rotate_appends_record(
    tmp_path: Path,
    old_key_path: Path,
    new_key_path: Path,
    registry_path: Path,
) -> None:
    main(
        [
            "keygen",
            "--rotate",
            str(old_key_path),
            str(new_key_path),
            "--registry",
            str(registry_path),
        ]
    )
    records = json.loads(registry_path.read_text())
    assert len(records) == 1


def test_rotate_record_has_correct_fields(
    tmp_path: Path,
    old_key_path: Path,
    new_key_path: Path,
    registry_path: Path,
) -> None:
    main(
        [
            "keygen",
            "--rotate",
            str(old_key_path),
            str(new_key_path),
            "--registry",
            str(registry_path),
        ]
    )
    record = json.loads(registry_path.read_text())[0]
    assert "old_did" in record
    assert "new_did" in record
    assert "timestamp" in record
    assert "sig" in record


def test_rotate_old_did_matches_key(
    tmp_path: Path,
    old_key_path: Path,
    new_key_path: Path,
    registry_path: Path,
) -> None:
    old_key = SignerKey.from_keyfile(old_key_path)
    main(
        [
            "keygen",
            "--rotate",
            str(old_key_path),
            str(new_key_path),
            "--registry",
            str(registry_path),
        ]
    )
    record = json.loads(registry_path.read_text())[0]
    assert record["old_did"] == old_key.did


def test_rotate_new_did_matches_key(
    tmp_path: Path,
    old_key_path: Path,
    new_key_path: Path,
    registry_path: Path,
) -> None:
    new_key = SignerKey.from_keyfile(new_key_path)
    main(
        [
            "keygen",
            "--rotate",
            str(old_key_path),
            str(new_key_path),
            "--registry",
            str(registry_path),
        ]
    )
    record = json.loads(registry_path.read_text())[0]
    assert record["new_did"] == new_key.did


def test_rotate_sig_uses_ed25519_prefix(
    tmp_path: Path,
    old_key_path: Path,
    new_key_path: Path,
    registry_path: Path,
) -> None:
    main(
        [
            "keygen",
            "--rotate",
            str(old_key_path),
            str(new_key_path),
            "--registry",
            str(registry_path),
        ]
    )
    record = json.loads(registry_path.read_text())[0]
    assert record["sig"].startswith("ed25519:")


def test_rotate_sig_is_verifiable(
    tmp_path: Path,
    old_key_path: Path,
    new_key_path: Path,
    registry_path: Path,
) -> None:
    """The signature in the record must verify against the old public key."""
    old_key = SignerKey.from_keyfile(old_key_path)
    main(
        [
            "keygen",
            "--rotate",
            str(old_key_path),
            str(new_key_path),
            "--registry",
            str(registry_path),
        ]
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
    assert _ed25519.verify(payload, sig_bytes, old_key.public)


def test_rotate_accumulates_records(
    tmp_path: Path,
    old_key_path: Path,
    new_key_path: Path,
    registry_path: Path,
) -> None:
    """Two successive rotations should produce two records in the registry."""
    main(
        [
            "keygen",
            "--rotate",
            str(old_key_path),
            str(new_key_path),
            "--registry",
            str(registry_path),
        ]
    )
    # Second rotation: new → newer.
    newer_key_path = tmp_path / "newer.key"
    SignerKey.generate().to_keyfile(newer_key_path)
    main(
        [
            "keygen",
            "--rotate",
            str(new_key_path),
            str(newer_key_path),
            "--registry",
            str(registry_path),
        ]
    )
    records = json.loads(registry_path.read_text())
    assert len(records) == 2


def test_rotate_handles_corrupt_registry_gracefully(
    tmp_path: Path,
    old_key_path: Path,
    new_key_path: Path,
    registry_path: Path,
) -> None:
    registry_path.write_text("{not valid json")
    rc = main(
        [
            "keygen",
            "--rotate",
            str(old_key_path),
            str(new_key_path),
            "--registry",
            str(registry_path),
        ]
    )
    assert rc == 0
    records = json.loads(registry_path.read_text())
    assert len(records) == 1
