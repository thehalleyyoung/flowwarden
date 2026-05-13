"""Tests for the long-term custody bundle format (step 97).

Covers:
  * Basic create / verify round-trip
  * Key rotation manifest serialisation and active-key logic
  * Transparency-log inclusion proof embedding
  * 5-year forward-compatibility: a golden bundle created with fixed inputs
    in 2026 must still parse and verify against the golden hash indefinitely.
  * Schema and format-version field presence
  * Open-bundle tolerates unknown top-level fields
  * Verify detects manifest tampering
  * Verify detects payload tampering (file content modified)
  * Verify detects missing file
  * Inactive / missing signing key rejected
"""
from __future__ import annotations

import hashlib
import io
import json
import tarfile
import tempfile
from datetime import timezone
from pathlib import Path

import pytest

from flowwarden.custody import (
    CUSTODY_FORMAT_VERSION,
    CUSTODY_MANIFEST_FILENAME,
    CUSTODY_SCHEMA,
    BoundReceipt,
    CustodyBundleResult,
    KeyEntry,
    KeyRotationManifest,
    UnsupportedFormatVersionError,
    create_custody_bundle,
    open_custody_bundle,
    verify_custody_bundle,
)
from flowwarden.provenance.signing import SignerKey

# ---------------------------------------------------------------------------
# Constants for the 5-year forward-compatibility golden test
# ---------------------------------------------------------------------------

FIXED_SEED = bytes.fromhex("cafebeef" * 8)
FIXED_BUNDLE_ID = "00000000-0000-0000-0000-000000000001"
FIXED_CREATED_AT = "2026-05-12T04:36:38Z"
FIXED_FW_VERSION = "test-1.0"

# SHA-256 of the canonical JSON of the manifest body, generated once with the
# inputs above.  If this changes, the wire format has drifted — that is a
# breaking change and must be handled by bumping format_version.
GOLDEN_MANIFEST_BODY_SHA256 = (
    "1180e691dc73c768c74a9b0657d7d381252c82f0fb4466a0d12398837808d04a"
)

# Absolute path to the committed golden fixture
_FIXTURES = Path(__file__).parent / "fixtures" / "custody"
GOLDEN_FIXTURE_PATH = _FIXTURES / "v1_golden.custody.tar.gz"

# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------


def _make_log_dir(tmp_path: Path, n_runs: int = 1) -> Path:
    """Create a minimal log directory with *n_runs* run logs + attestations."""
    log_dir = tmp_path / "logs"
    log_dir.mkdir()
    for i in range(n_runs):
        run_id = f"run-{i:03d}"
        (log_dir / f"{run_id}.runlog.jsonl").write_text(
            json.dumps({"event": "run_start", "run_id": run_id}) + "\n",
            encoding="utf-8",
        )
        att = {
            "run_id": run_id,
            "response_hash": "sha256:" + "a" * 64,
            "provenance_graph_hash": "sha256:" + "b" * 64,
        }
        (log_dir / f"{run_id}.attestation.json").write_text(
            json.dumps(att), encoding="utf-8"
        )
    return log_dir


def _fixed_key() -> SignerKey:
    return SignerKey.generate(seed=FIXED_SEED)


def _fixed_krm(key: SignerKey) -> KeyRotationManifest:
    return KeyRotationManifest(keys=[
        KeyEntry(
            alg="ed25519",
            did=key.did,
            activated_at="2026-01-01T00:00:00Z",
            retired_at=None,
        ),
    ])


# ---------------------------------------------------------------------------
# 1. Basic round-trip
# ---------------------------------------------------------------------------


def test_create_returns_result(tmp_path: Path) -> None:
    log_dir = _make_log_dir(tmp_path)
    key = SignerKey.generate()
    out = tmp_path / "bundle.custody.tar.gz"
    result = create_custody_bundle(log_dir, out, key=key)
    assert isinstance(result, CustodyBundleResult)
    assert result.bundle_path == out
    assert result.signed is True
    assert result.file_count == 2  # 1 runlog + 1 attestation
    assert out.exists()


def test_verify_signed_bundle(tmp_path: Path) -> None:
    log_dir = _make_log_dir(tmp_path)
    key = SignerKey.generate()
    krm = _fixed_krm(key)
    # key activated_at must be <= created_at
    krm = KeyRotationManifest(keys=[
        KeyEntry(alg="ed25519", did=key.did, activated_at="2020-01-01T00:00:00Z")
    ])
    out = tmp_path / "bundle.custody.tar.gz"
    create_custody_bundle(log_dir, out, key=key, key_rotation_manifest=krm)
    assert verify_custody_bundle(out) is True


def test_verify_unsigned_bundle_require_signed_false(tmp_path: Path) -> None:
    log_dir = _make_log_dir(tmp_path)
    out = tmp_path / "bundle.custody.tar.gz"
    create_custody_bundle(log_dir, out, key=None)
    assert verify_custody_bundle(out, require_signed=False) is True


def test_verify_unsigned_bundle_require_signed_true(tmp_path: Path) -> None:
    log_dir = _make_log_dir(tmp_path)
    out = tmp_path / "bundle.custody.tar.gz"
    create_custody_bundle(log_dir, out, key=None)
    assert verify_custody_bundle(out, require_signed=True) is False


def test_open_custody_bundle_returns_dict(tmp_path: Path) -> None:
    log_dir = _make_log_dir(tmp_path)
    key = SignerKey.generate()
    out = tmp_path / "bundle.custody.tar.gz"
    create_custody_bundle(log_dir, out, key=key)
    doc = open_custody_bundle(out)
    assert "body" in doc
    assert "signature_chain" in doc


def test_manifest_schema_and_version(tmp_path: Path) -> None:
    log_dir = _make_log_dir(tmp_path)
    key = SignerKey.generate()
    out = tmp_path / "bundle.custody.tar.gz"
    create_custody_bundle(log_dir, out, key=key)
    doc = open_custody_bundle(out)
    body = doc["body"]
    assert body["schema"] == CUSTODY_SCHEMA
    assert body["format_version"] == CUSTODY_FORMAT_VERSION
    assert "bundle_id" in body
    assert "created_at" in body
    assert "contents" in body


# ---------------------------------------------------------------------------
# 2. Key rotation manifest
# ---------------------------------------------------------------------------


def test_key_rotation_manifest_serialisation() -> None:
    krm = KeyRotationManifest(keys=[
        KeyEntry(alg="ed25519", did="did:key:z1", activated_at="2025-01-01T00:00:00Z"),
        KeyEntry(
            alg="ed25519",
            did="did:key:z2",
            activated_at="2026-01-01T00:00:00Z",
            retired_at="2027-01-01T00:00:00Z",
        ),
    ])
    d = krm.to_dict()
    restored = KeyRotationManifest.from_dict(d)
    assert restored.keys[0].did == "did:key:z1"
    assert restored.keys[0].retired_at is None
    assert restored.keys[1].did == "did:key:z2"
    assert restored.keys[1].retired_at == "2027-01-01T00:00:00Z"


def test_key_rotation_is_active_at() -> None:
    did = "did:key:z6Mk_test"
    krm = KeyRotationManifest(keys=[
        KeyEntry(
            alg="ed25519",
            did=did,
            activated_at="2026-01-01T00:00:00Z",
            retired_at="2027-01-01T00:00:00Z",
        ),
    ])
    assert krm.is_active_at(did, "2026-06-01T00:00:00Z") is True
    assert krm.is_active_at(did, "2025-12-31T23:59:59Z") is False  # before activation
    assert krm.is_active_at(did, "2027-01-01T00:00:00Z") is False  # at retirement
    assert krm.is_active_at(did, "2027-06-01T00:00:00Z") is False  # after retirement
    assert krm.is_active_at("did:key:other", "2026-06-01T00:00:00Z") is False  # unknown


def test_key_rotation_no_retirement() -> None:
    did = "did:key:z6Mk_open"
    krm = KeyRotationManifest(keys=[
        KeyEntry(alg="ed25519", did=did, activated_at="2024-01-01T00:00:00Z"),
    ])
    assert krm.is_active_at(did, "2099-01-01T00:00:00Z") is True


def test_bundle_stores_key_rotation_manifest(tmp_path: Path) -> None:
    key = SignerKey.generate()
    retired_did = "did:key:z6MkRetired"
    krm = KeyRotationManifest(keys=[
        KeyEntry(
            alg="ed25519",
            did=retired_did,
            activated_at="2025-01-01T00:00:00Z",
            retired_at="2026-01-01T00:00:00Z",
        ),
        KeyEntry(alg="ed25519", did=key.did, activated_at="2026-01-01T00:00:00Z"),
    ])
    log_dir = _make_log_dir(tmp_path)
    out = tmp_path / "bundle.custody.tar.gz"
    create_custody_bundle(log_dir, out, key=key, key_rotation_manifest=krm)
    doc = open_custody_bundle(out)
    keys_in_manifest = doc["body"]["key_rotation_manifest"]["keys"]
    assert len(keys_in_manifest) == 2
    assert keys_in_manifest[0]["did"] == retired_did


# ---------------------------------------------------------------------------
# 3. Transparency receipts
# ---------------------------------------------------------------------------


def test_bound_receipt_serialisation() -> None:
    receipt_json: dict = {
        "log_id": "test-log",
        "leaf_index": 0,
        "leaf_hash_hex": "aa" * 32,
        "tree_size": 1,
        "inclusion_proof_hex": [],
        "sth": {
            "log_id": "test-log",
            "tree_size": 1,
            "timestamp_ms": 0,
            "root_hash_hex": "bb" * 32,
            "sig": None,
            "signer_did": None,
        },
        "attestation_digest_hex": "cc" * 32,
    }
    br = BoundReceipt(
        attestation_archive_path="attestations/run-001.attestation.json",
        receipt_json=receipt_json,
    )
    d = br.to_dict()
    restored = BoundReceipt.from_dict(d)
    assert restored.attestation_archive_path == br.attestation_archive_path
    assert restored.receipt_json["log_id"] == "test-log"


def test_bundle_stores_transparency_receipt(tmp_path: Path) -> None:
    key = SignerKey.generate()
    # Build a real transparency receipt via the transparency module
    from flowwarden.provenance.attestation import ProvenanceAttestation
    from flowwarden.transparency import TransparencyLog, anchor_attestation

    log_dir = _make_log_dir(tmp_path)
    out = tmp_path / "bundle.custody.tar.gz"

    att = ProvenanceAttestation(
        run_id="run-000",
        response_hash="sha256:" + "a" * 64,
        provenance_graph_hash="sha256:" + "b" * 64,
    )
    log = TransparencyLog(log_id="test-log")
    receipt = anchor_attestation(att, log, key=key, timestamp_ms=0)

    br = BoundReceipt(
        attestation_archive_path="attestations/run-000.attestation.json",
        receipt_json=receipt.to_json(),
    )
    create_custody_bundle(
        log_dir,
        out,
        key=key,
        key_rotation_manifest=KeyRotationManifest(keys=[
            KeyEntry(alg="ed25519", did=key.did, activated_at="2020-01-01T00:00:00Z")
        ]),
        transparency_receipts=[br],
    )
    doc = open_custody_bundle(out)
    receipts = doc["body"]["transparency_receipts"]
    assert len(receipts) == 1
    assert receipts[0]["attestation_archive_path"] == br.attestation_archive_path


def test_verify_with_valid_receipt(tmp_path: Path) -> None:
    key = SignerKey.generate()
    from flowwarden.provenance.attestation import ProvenanceAttestation
    from flowwarden.transparency import TransparencyLog, anchor_attestation

    log_dir = _make_log_dir(tmp_path)
    out = tmp_path / "bundle.custody.tar.gz"

    att = ProvenanceAttestation(
        run_id="run-000",
        response_hash="sha256:" + "a" * 64,
        provenance_graph_hash="sha256:" + "b" * 64,
    )
    log = TransparencyLog(log_id="test-log")
    receipt = anchor_attestation(att, log, key=key, timestamp_ms=0)
    br = BoundReceipt(
        attestation_archive_path="attestations/run-000.attestation.json",
        receipt_json=receipt.to_json(),
    )
    create_custody_bundle(
        log_dir,
        out,
        key=key,
        key_rotation_manifest=KeyRotationManifest(keys=[
            KeyEntry(alg="ed25519", did=key.did, activated_at="2020-01-01T00:00:00Z")
        ]),
        transparency_receipts=[br],
    )
    assert verify_custody_bundle(out) is True


def test_verify_with_corrupted_receipt(tmp_path: Path) -> None:
    """Tampered receipt Merkle proof fails verification."""
    key = SignerKey.generate()
    from flowwarden.provenance.attestation import ProvenanceAttestation
    from flowwarden.transparency import TransparencyLog, anchor_attestation

    log_dir = _make_log_dir(tmp_path)
    out = tmp_path / "bundle.custody.tar.gz"

    att = ProvenanceAttestation(
        run_id="run-000",
        response_hash="sha256:" + "a" * 64,
        provenance_graph_hash="sha256:" + "b" * 64,
    )
    log = TransparencyLog(log_id="test-log")
    receipt = anchor_attestation(att, log, key=key, timestamp_ms=0)
    receipt_json = receipt.to_json()

    # Corrupt the root hash in the STH
    receipt_json["sth"]["root_hash_hex"] = "ff" * 32

    br = BoundReceipt(
        attestation_archive_path="attestations/run-000.attestation.json",
        receipt_json=receipt_json,
    )
    # Create bundle with corrupted receipt (must override signature to keep chain valid)
    # We build with no signing key so the bundle is unsigned — we test
    # receipt math independently
    create_custody_bundle(
        log_dir,
        out,
        key=None,
        transparency_receipts=[br],
    )
    assert verify_custody_bundle(out, require_signed=False) is False


# ---------------------------------------------------------------------------
# 4. Five-year forward-compatibility golden test
# ---------------------------------------------------------------------------


def test_five_year_forward_compatibility_golden_hash() -> None:
    """The canonical manifest body hash of the committed golden fixture must be stable.

    This test proves that the v1 custody bundle format is backward-compatible:
    a bundle written in 2026 must still open and verify with the current reader,
    and its signed manifest body must hash to the known constant — proving the
    wire format has not drifted.

    If this test fails, the wire format has changed in a breaking way.  Bump
    ``CUSTODY_FORMAT_VERSION`` and update the golden constant accordingly.
    """
    assert GOLDEN_FIXTURE_PATH.exists(), (
        f"Golden fixture not found at {GOLDEN_FIXTURE_PATH}.  "
        "Re-run scripts/regen_custody_golden.py to regenerate."
    )
    doc = open_custody_bundle(GOLDEN_FIXTURE_PATH)
    body = doc["body"]

    # The body must be schema v1
    assert body["schema"] == CUSTODY_SCHEMA
    assert body["format_version"] == "1"

    # Pin the canonical JSON hash — format drift will change this constant
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    actual_hash = hashlib.sha256(canonical).hexdigest()
    assert actual_hash == GOLDEN_MANIFEST_BODY_SHA256, (
        f"Custody bundle manifest body hash changed!\n"
        f"  expected: {GOLDEN_MANIFEST_BODY_SHA256}\n"
        f"  actual:   {actual_hash}\n"
        "If this is intentional, update GOLDEN_MANIFEST_BODY_SHA256 in this "
        "test and bump format_version in flowwarden/custody.py."
    )


def test_five_year_forward_compatibility_verify() -> None:
    """The golden fixture must still pass full verification — including the Ed25519 chain."""
    assert GOLDEN_FIXTURE_PATH.exists(), (
        f"Golden fixture not found at {GOLDEN_FIXTURE_PATH}."
    )
    assert verify_custody_bundle(GOLDEN_FIXTURE_PATH) is True


def test_five_year_forward_compatibility_no_time_expiry() -> None:
    """Verify the golden fixture does not use any expiry/deadline field that would
    cause it to fail verification after a certain date.  The bundle is self-contained:
    no field in the manifest is compared against ``datetime.now()`` by the verifier.
    """
    assert GOLDEN_FIXTURE_PATH.exists()
    doc = open_custody_bundle(GOLDEN_FIXTURE_PATH)
    body = doc["body"]
    # None of the documented fields encode a "not_after" / expiry concept
    for field_name in ("not_after", "expires_at", "valid_until"):
        assert field_name not in body, (
            f"Unexpected expiry field {field_name!r} found in custody manifest body.  "
            "Custody bundles must not expire."
        )


# ---------------------------------------------------------------------------
# 5. Open-bundle tolerates extra (unknown) top-level fields
# ---------------------------------------------------------------------------


def test_open_tolerates_extra_toplevel_fields(tmp_path: Path) -> None:
    """A reader must silently accept unknown top-level fields — additive compat."""
    log_dir = _make_log_dir(tmp_path)
    out = tmp_path / "bundle.custody.tar.gz"
    key = SignerKey.generate()
    create_custody_bundle(
        log_dir,
        out,
        key=key,
        key_rotation_manifest=KeyRotationManifest(keys=[
            KeyEntry(alg="ed25519", did=key.did, activated_at="2020-01-01T00:00:00Z")
        ]),
    )
    # Inject an unknown field into the manifest
    with tarfile.open(out, "r:gz") as tf_in:
        members = {m.name: m for m in tf_in.getmembers()}
        file_data: dict[str, bytes] = {}
        for name, member in members.items():
            fh = tf_in.extractfile(member)
            file_data[name] = fh.read() if fh else b""

    manifest_doc = json.loads(file_data[CUSTODY_MANIFEST_FILENAME])
    manifest_doc["future_field_v2"] = "some_value"
    file_data[CUSTODY_MANIFEST_FILENAME] = json.dumps(manifest_doc, indent=2).encode()

    out2 = tmp_path / "bundle_extra.custody.tar.gz"
    with tarfile.open(out2, "w:gz") as tf_out:
        for name, data in sorted(file_data.items()):
            ti = tarfile.TarInfo(name=name)
            ti.size = len(data)
            tf_out.addfile(ti, io.BytesIO(data))

    # Should open without error
    doc2 = open_custody_bundle(out2)
    assert "future_field_v2" in doc2


# ---------------------------------------------------------------------------
# 6. Tampering / integrity tests
# ---------------------------------------------------------------------------


def _make_verified_bundle(tmp_path: Path) -> tuple[Path, SignerKey]:
    """Helper: create a fully verified bundle."""
    key = SignerKey.generate()
    log_dir = _make_log_dir(tmp_path)
    out = tmp_path / "bundle.custody.tar.gz"
    create_custody_bundle(
        log_dir,
        out,
        key=key,
        key_rotation_manifest=KeyRotationManifest(keys=[
            KeyEntry(alg="ed25519", did=key.did, activated_at="2020-01-01T00:00:00Z")
        ]),
    )
    return out, key


def test_verify_detects_manifest_tampering(tmp_path: Path) -> None:
    out, _ = _make_verified_bundle(tmp_path)
    # Read and tamper with the manifest body
    with tarfile.open(out, "r:gz") as tf:
        members = {m.name: m for m in tf.getmembers()}
        file_data: dict[str, bytes] = {}
        for name, member in members.items():
            fh = tf.extractfile(member)
            file_data[name] = fh.read() if fh else b""

    doc = json.loads(file_data[CUSTODY_MANIFEST_FILENAME])
    doc["body"]["bundle_id"] = "tampered-id"
    file_data[CUSTODY_MANIFEST_FILENAME] = json.dumps(doc, indent=2).encode()

    out2 = tmp_path / "tampered.custody.tar.gz"
    with tarfile.open(out2, "w:gz") as tf:
        for name, data in sorted(file_data.items()):
            ti = tarfile.TarInfo(name=name)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))

    assert verify_custody_bundle(out2) is False


def test_verify_detects_payload_tampering(tmp_path: Path) -> None:
    """Modified content file with intact manifest → content hash mismatch → False."""
    out, _ = _make_verified_bundle(tmp_path)
    with tarfile.open(out, "r:gz") as tf:
        members = {m.name: m for m in tf.getmembers()}
        file_data: dict[str, bytes] = {}
        for name, member in members.items():
            fh = tf.extractfile(member)
            file_data[name] = fh.read() if fh else b""

    # Tamper with one data file (not the manifest)
    data_file = [k for k in file_data if k != CUSTODY_MANIFEST_FILENAME][0]
    file_data[data_file] = b"TAMPERED"

    out2 = tmp_path / "payload_tampered.custody.tar.gz"
    with tarfile.open(out2, "w:gz") as tf:
        for name, data in sorted(file_data.items()):
            ti = tarfile.TarInfo(name=name)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))

    assert verify_custody_bundle(out2) is False


def test_verify_detects_missing_file(tmp_path: Path) -> None:
    """File listed in contents but removed from tarball → False."""
    out, _ = _make_verified_bundle(tmp_path)
    with tarfile.open(out, "r:gz") as tf:
        members = {m.name: m for m in tf.getmembers()}
        file_data: dict[str, bytes] = {}
        for name, member in members.items():
            fh = tf.extractfile(member)
            file_data[name] = fh.read() if fh else b""

    # Remove one data file
    data_file = [k for k in file_data if k != CUSTODY_MANIFEST_FILENAME][0]
    del file_data[data_file]

    out2 = tmp_path / "missing_file.custody.tar.gz"
    with tarfile.open(out2, "w:gz") as tf:
        for name, data in sorted(file_data.items()):
            ti = tarfile.TarInfo(name=name)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))

    assert verify_custody_bundle(out2) is False


# ---------------------------------------------------------------------------
# 7. Key-active verification
# ---------------------------------------------------------------------------


def test_verify_rejects_retired_signing_key(tmp_path: Path) -> None:
    """A bundle signed by a key that is retired before created_at must fail."""
    key = SignerKey.generate()
    log_dir = _make_log_dir(tmp_path)
    out = tmp_path / "bundle.custody.tar.gz"

    create_custody_bundle(
        log_dir,
        out,
        key=key,
        key_rotation_manifest=KeyRotationManifest(keys=[
            KeyEntry(
                alg="ed25519",
                did=key.did,
                activated_at="2020-01-01T00:00:00Z",
                retired_at="2025-01-01T00:00:00Z",  # retired before FIXED_CREATED_AT
            )
        ]),
        created_at="2026-05-12T04:36:38Z",
    )
    assert verify_custody_bundle(out) is False


def test_verify_rejects_key_not_in_manifest(tmp_path: Path) -> None:
    """A bundle signed by a key not in the rotation manifest must fail."""
    key = SignerKey.generate()
    log_dir = _make_log_dir(tmp_path)
    out = tmp_path / "bundle.custody.tar.gz"

    create_custody_bundle(
        log_dir,
        out,
        key=key,
        key_rotation_manifest=KeyRotationManifest(keys=[
            # Different key in manifest, not the one that signed
            KeyEntry(alg="ed25519", did="did:key:z6MkNotTheSameKey",
                     activated_at="2020-01-01T00:00:00Z")
        ]),
    )
    assert verify_custody_bundle(out) is False


def test_verify_key_active_false_skips_check(tmp_path: Path) -> None:
    """With verify_key_active=False the key-rotation check is skipped."""
    key = SignerKey.generate()
    log_dir = _make_log_dir(tmp_path)
    out = tmp_path / "bundle.custody.tar.gz"

    create_custody_bundle(
        log_dir,
        out,
        key=key,
        key_rotation_manifest=KeyRotationManifest(keys=[]),  # empty — would fail active check
    )
    # signature is valid; just no key in manifest — ok when check is off
    assert verify_custody_bundle(out, verify_key_active=False) is True


# ---------------------------------------------------------------------------
# 8. Unsupported format version
# ---------------------------------------------------------------------------


def test_open_rejects_unsupported_version(tmp_path: Path) -> None:
    """open_custody_bundle raises UnsupportedFormatVersionError for unknown version."""
    log_dir = _make_log_dir(tmp_path)
    out = tmp_path / "bundle.custody.tar.gz"
    key = SignerKey.generate()
    create_custody_bundle(log_dir, out, key=key)

    with tarfile.open(out, "r:gz") as tf:
        members = {m.name: m for m in tf.getmembers()}
        file_data: dict[str, bytes] = {}
        for name, member in members.items():
            fh = tf.extractfile(member)
            file_data[name] = fh.read() if fh else b""

    doc = json.loads(file_data[CUSTODY_MANIFEST_FILENAME])
    doc["body"]["format_version"] = "99"
    file_data[CUSTODY_MANIFEST_FILENAME] = json.dumps(doc, indent=2).encode()

    out2 = tmp_path / "v99.custody.tar.gz"
    with tarfile.open(out2, "w:gz") as tf:
        for name, data in sorted(file_data.items()):
            ti = tarfile.TarInfo(name=name)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))

    with pytest.raises(UnsupportedFormatVersionError):
        open_custody_bundle(out2)


def test_verify_rejects_unsupported_version(tmp_path: Path) -> None:
    log_dir = _make_log_dir(tmp_path)
    out = tmp_path / "bundle.custody.tar.gz"
    key = SignerKey.generate()
    create_custody_bundle(log_dir, out, key=key)

    with tarfile.open(out, "r:gz") as tf:
        members = {m.name: m for m in tf.getmembers()}
        file_data: dict[str, bytes] = {}
        for name, member in members.items():
            fh = tf.extractfile(member)
            file_data[name] = fh.read() if fh else b""

    doc = json.loads(file_data[CUSTODY_MANIFEST_FILENAME])
    doc["body"]["format_version"] = "99"
    file_data[CUSTODY_MANIFEST_FILENAME] = json.dumps(doc, indent=2).encode()

    out2 = tmp_path / "v99.custody.tar.gz"
    with tarfile.open(out2, "w:gz") as tf:
        for name, data in sorted(file_data.items()):
            ti = tarfile.TarInfo(name=name)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))

    assert verify_custody_bundle(out2) is False


# ---------------------------------------------------------------------------
# 9. Deterministic output (injectable params)
# ---------------------------------------------------------------------------


def test_deterministic_bundle_id_and_timestamp(tmp_path: Path) -> None:
    log_dir = _make_log_dir(tmp_path)
    out = tmp_path / "bundle.custody.tar.gz"
    key = SignerKey.generate()
    create_custody_bundle(
        log_dir,
        out,
        key=key,
        bundle_id="fixed-id",
        created_at="2026-01-01T00:00:00Z",
        flowwarden_version="0.0.0-test",
        key_rotation_manifest=KeyRotationManifest(keys=[
            KeyEntry(alg="ed25519", did=key.did, activated_at="2020-01-01T00:00:00Z")
        ]),
    )
    doc = open_custody_bundle(out)
    assert doc["body"]["bundle_id"] == "fixed-id"
    assert doc["body"]["created_at"] == "2026-01-01T00:00:00Z"
    assert doc["body"]["flowwarden_version"] == "0.0.0-test"
