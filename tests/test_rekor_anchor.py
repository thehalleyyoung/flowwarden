"""Offline tests for Sigstore Rekor transparency-log anchoring.

All tests run without network access.  Tests that exercise the live
Rekor API are marked ``@pytest.mark.online`` and are skipped unless
``--run-online`` is passed or ``FLOWWARDEN_RUN_ONLINE=1`` is set.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os

import pytest

from flowwarden import (
    ProvenanceAttestation,
    RekorInclusionProof,
    RekorLogEntry,
    format_hashedrekord_entry,
    verify_rekor_inclusion_math,
    verify_rekor_anchor,
    sign_attestation,
)
from flowwarden.rekor import (
    _ed25519_pub_to_pem_b64,
    _pem_b64_to_ed25519_pub,
    _canonical,
)
from flowwarden.provenance.signing import SignerKey


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


def _make_att(run_id: str = "test-run-01") -> ProvenanceAttestation:
    att = ProvenanceAttestation(
        run_id=run_id,
        response_hash="sha256:" + "a" * 64,
        provenance_graph_hash="sha256:" + "b" * 64,
        policy_version="starter.fw@test",
    )
    sign_attestation(att, b"secret")
    return att


@pytest.fixture
def signer() -> SignerKey:
    return SignerKey.generate(seed=bytes(range(32)))


# ---------------------------------------------------------------------------
# Ed25519 PEM helper
# ---------------------------------------------------------------------------


def test_ed25519_pem_round_trip():
    """Raw Ed25519 pub key -> PEM b64 -> raw bytes round-trip."""
    key = SignerKey.generate(seed=b"\x01" * 32)
    pem_b64 = _ed25519_pub_to_pem_b64(key.public)
    recovered = _pem_b64_to_ed25519_pub(pem_b64)
    assert recovered == key.public


def test_ed25519_pem_bad_length():
    with pytest.raises(ValueError):
        _ed25519_pub_to_pem_b64(b"\x00" * 31)  # 31 bytes, not 32


def test_ed25519_pem_not_spki():
    with pytest.raises(ValueError):
        _pem_b64_to_ed25519_pub(base64.b64encode(b"\xff" * 44).decode())


# ---------------------------------------------------------------------------
# format_hashedrekord_entry
# ---------------------------------------------------------------------------


def test_format_hashedrekord_entry_structure(signer):
    """format_hashedrekord_entry returns the expected hashedrekord v0.0.1 shape."""
    att = _make_att()
    att.add_ed25519_signature(signer)

    body_bytes = _canonical(att.body())
    body_hash = hashlib.sha256(body_bytes).hexdigest()

    sig_bytes = b"\xab" * 64
    pub_pem_b64 = _ed25519_pub_to_pem_b64(signer.public)

    entry = format_hashedrekord_entry(att, sig_bytes, pub_pem_b64)

    assert entry["kind"] == "hashedrekord"
    assert entry["apiVersion"] == "0.0.1"
    spec = entry["spec"]
    assert spec["data"]["hash"]["algorithm"] == "sha256"
    assert spec["data"]["hash"]["value"] == body_hash
    assert spec["signature"]["content"] == base64.b64encode(sig_bytes).decode("ascii")
    assert spec["signature"]["publicKey"]["content"] == pub_pem_b64


def test_format_hashedrekord_entry_deterministic(signer):
    """Same inputs produce the same hashedrekord entry."""
    att = _make_att()
    sig_bytes = b"\xcd" * 64
    pub_pem_b64 = _ed25519_pub_to_pem_b64(signer.public)
    e1 = format_hashedrekord_entry(att, sig_bytes, pub_pem_b64)
    e2 = format_hashedrekord_entry(att, sig_bytes, pub_pem_b64)
    assert e1 == e2


# ---------------------------------------------------------------------------
# RekorInclusionProof / RekorLogEntry round-trips
# ---------------------------------------------------------------------------


def test_rekor_inclusion_proof_round_trip():
    proof = RekorInclusionProof(
        checkpoint="checkpoint-text",
        hashes=["aa" * 32, "bb" * 32],
        log_index=7,
        root_hash="cc" * 32,
        tree_size=16,
    )
    restored = RekorInclusionProof.from_json(proof.to_json())
    assert restored.checkpoint == proof.checkpoint
    assert restored.hashes == proof.hashes
    assert restored.log_index == proof.log_index
    assert restored.root_hash == proof.root_hash
    assert restored.tree_size == proof.tree_size


def test_rekor_log_entry_round_trip():
    raw_body = json.dumps({"kind": "hashedrekord", "apiVersion": "0.0.1"}).encode()
    proof = RekorInclusionProof(
        checkpoint="cp",
        hashes=[],
        log_index=0,
        root_hash="00" * 32,
        tree_size=1,
    )
    entry = RekorLogEntry(
        uuid="abc123",
        body=base64.b64encode(raw_body).decode(),
        integrated_time=1000,
        log_id="logid",
        log_index=0,
        inclusion_proof=proof,
    )
    restored = RekorLogEntry.from_json(entry.to_json())
    assert restored.uuid == entry.uuid
    assert restored.log_index == entry.log_index
    assert restored.inclusion_proof is not None
    assert restored.inclusion_proof.tree_size == 1


def test_rekor_log_entry_decoded_body():
    body_dict = {"kind": "hashedrekord", "foo": "bar"}
    b64_body = base64.b64encode(json.dumps(body_dict).encode()).decode()
    entry = RekorLogEntry(
        uuid="x",
        body=b64_body,
        integrated_time=0,
        log_id="",
        log_index=0,
    )
    assert entry.decoded_body() == body_dict


def test_rekor_log_entry_no_proof():
    entry = RekorLogEntry(
        uuid="y",
        body=base64.b64encode(b"{}").decode(),
        integrated_time=0,
        log_id="",
        log_index=0,
        inclusion_proof=None,
    )
    j = entry.to_json()
    assert "verification" not in j
    restored = RekorLogEntry.from_json(j)
    assert restored.inclusion_proof is None


# ---------------------------------------------------------------------------
# verify_rekor_inclusion_math (offline Merkle check)
# ---------------------------------------------------------------------------


def _make_entry_with_proof(leaf_data: bytes, index: int, all_leaves: list[bytes]) -> RekorLogEntry:
    """Build a RekorLogEntry with a valid RFC-6962 inclusion proof."""
    from flowwarden.transparency import (
        leaf_hash as lh,
        inclusion_proof as ip,
        merkle_root as mr,
    )
    leaves = [lh(d) for d in all_leaves]
    root = mr(leaves)
    proof_hashes = ip(leaves, index)
    proof = RekorInclusionProof(
        checkpoint="",
        hashes=[h.hex() for h in proof_hashes],
        log_index=index,
        root_hash=root.hex(),
        tree_size=len(leaves),
    )
    return RekorLogEntry(
        uuid="test",
        body=base64.b64encode(leaf_data).decode(),
        integrated_time=0,
        log_id="test-log",
        log_index=index,
        inclusion_proof=proof,
    )


def test_verify_rekor_inclusion_math_valid():
    """A valid inclusion proof verifies correctly."""
    all_data = [b"a", b"b", b"c", b"d"]
    for i, d in enumerate(all_data):
        entry = _make_entry_with_proof(d, i, all_data)
        assert verify_rekor_inclusion_math(entry), f"leaf {i} should verify"


def test_verify_rekor_inclusion_math_single_leaf():
    """A single-leaf tree has an empty proof."""
    entry = _make_entry_with_proof(b"only", 0, [b"only"])
    assert verify_rekor_inclusion_math(entry)


def test_verify_rekor_inclusion_math_tampered_body():
    """Changing the body invalidates the proof."""
    all_data = [b"x", b"y", b"z"]
    entry = _make_entry_with_proof(b"x", 0, all_data)
    # Swap body to a different leaf's data
    entry.body = base64.b64encode(b"y").decode()
    assert not verify_rekor_inclusion_math(entry)


def test_verify_rekor_inclusion_math_tampered_root():
    """Changing the root invalidates the proof."""
    all_data = [b"p", b"q"]
    entry = _make_entry_with_proof(b"p", 0, all_data)
    entry.inclusion_proof.root_hash = "00" * 32  # type: ignore[union-attr]
    assert not verify_rekor_inclusion_math(entry)


def test_verify_rekor_inclusion_math_no_proof():
    """Missing inclusion proof returns False."""
    entry = RekorLogEntry(
        uuid="t",
        body=base64.b64encode(b"data").decode(),
        integrated_time=0,
        log_id="",
        log_index=0,
        inclusion_proof=None,
    )
    assert not verify_rekor_inclusion_math(entry)


def test_verify_rekor_inclusion_math_8_leaves():
    """Proof works for all positions in an 8-leaf tree."""
    all_data = [f"leaf-{i}".encode() for i in range(8)]
    for i in range(8):
        entry = _make_entry_with_proof(all_data[i], i, all_data)
        assert verify_rekor_inclusion_math(entry), f"leaf {i} should verify"


# ---------------------------------------------------------------------------
# verify_rekor_anchor (high-level offline check)
# ---------------------------------------------------------------------------


def test_verify_rekor_anchor_no_anchors():
    """An attestation with no Rekor anchors returns False."""
    att = _make_att()
    assert not verify_rekor_anchor(att)


def test_verify_rekor_anchor_stored_hash_mismatch():
    """If the stored data_hash doesn't match the attestation body, return False."""
    att = _make_att()
    att.transparency_anchors.append({
        "kind": "sigstore_rekor",
        "rekor_url": "https://rekor.sigstore.dev",
        "data_hash": "sha256:" + "00" * 32,  # wrong
        "log_entry": RekorLogEntry(
            uuid="u",
            body=base64.b64encode(b"{}").decode(),
            integrated_time=0,
            log_id="",
            log_index=0,
        ).to_json(),
    })
    assert not verify_rekor_anchor(att)


def test_verify_rekor_anchor_correct_hash_but_bad_proof():
    """Correct data hash but broken Merkle proof returns False."""
    att = _make_att()
    body_bytes = _canonical(att.body())
    actual_hash = hashlib.sha256(body_bytes).hexdigest()
    # Build an entry with a bad inclusion proof (wrong root).
    proof = RekorInclusionProof(
        checkpoint="",
        hashes=[],
        log_index=0,
        root_hash="ff" * 32,  # wrong root
        tree_size=2,  # size != 1 so empty hashes mean bad proof
    )
    log_entry = RekorLogEntry(
        uuid="u",
        body=base64.b64encode(body_bytes).decode(),
        integrated_time=0,
        log_id="",
        log_index=0,
        inclusion_proof=proof,
    )
    att.transparency_anchors.append({
        "kind": "sigstore_rekor",
        "rekor_url": "https://rekor.sigstore.dev",
        "data_hash": actual_hash,
        "log_entry": log_entry.to_json(),
    })
    assert not verify_rekor_anchor(att)


def test_verify_rekor_anchor_correct():
    """Full correct anchor verifies OK."""
    from flowwarden.transparency import leaf_hash as lh, merkle_root as mr

    att = _make_att()
    body_bytes = _canonical(att.body())
    actual_hash = hashlib.sha256(body_bytes).hexdigest()

    # Build a real single-leaf inclusion proof.
    leaf = lh(body_bytes)
    root = mr([leaf])
    proof = RekorInclusionProof(
        checkpoint="",
        hashes=[],  # single leaf → empty proof
        log_index=0,
        root_hash=root.hex(),
        tree_size=1,
    )
    log_entry = RekorLogEntry(
        uuid="u",
        body=base64.b64encode(body_bytes).decode(),
        integrated_time=0,
        log_id="",
        log_index=0,
        inclusion_proof=proof,
    )
    att.transparency_anchors.append({
        "kind": "sigstore_rekor",
        "rekor_url": "https://rekor.sigstore.dev",
        "data_hash": actual_hash,
        "log_entry": log_entry.to_json(),
    })
    assert verify_rekor_anchor(att)


# ---------------------------------------------------------------------------
# ProvenanceAttestation persistence fields
# ---------------------------------------------------------------------------


def test_attestation_transparency_anchors_round_trip():
    """transparency_anchors persists through to_json / attestation_from_json."""
    from flowwarden.provenance.attestation import attestation_from_json
    att = _make_att()
    att.transparency_anchors.append({"kind": "sigstore_rekor", "data": "example"})
    restored = attestation_from_json(att.to_json())
    assert restored.transparency_anchors == [{"kind": "sigstore_rekor", "data": "example"}]


def test_attestation_hybrid_signatures_round_trip():
    """hybrid_signatures persists through to_json / attestation_from_json."""
    from flowwarden.provenance.attestation import attestation_from_json
    att = _make_att()
    att.hybrid_signatures.append({"alg": "hybrid:ed25519+ml-dsa-44", "mldsa_sig": "ff" * 2420})
    restored = attestation_from_json(att.to_json())
    assert len(restored.hybrid_signatures) == 1
    assert restored.hybrid_signatures[0]["alg"] == "hybrid:ed25519+ml-dsa-44"


def test_attestation_new_fields_empty_by_default():
    """New fields default to empty lists."""
    att = _make_att()
    assert att.transparency_anchors == []
    assert att.hybrid_signatures == []


# ---------------------------------------------------------------------------
# Online smoke test (skipped unless --run-online or FLOWWARDEN_RUN_ONLINE=1)
# ---------------------------------------------------------------------------


_ONLINE = os.environ.get("FLOWWARDEN_RUN_ONLINE", "").strip() in ("1", "true", "yes")


@pytest.mark.online
@pytest.mark.skipif(not _ONLINE, reason="requires --run-online or FLOWWARDEN_RUN_ONLINE=1")
def test_anchor_to_rekor_live(signer):
    """End-to-end: sign an attestation and submit it to the public Rekor log.

    Requires network access and is skipped in the default offline suite.
    """
    from flowwarden import anchor_to_rekor

    att = _make_att(run_id="live-rekor-test-" + hashlib.sha256(b"test").hexdigest()[:8])
    att.add_ed25519_signature(signer)
    log_entry = anchor_to_rekor(att, signer)
    assert log_entry.uuid, "Rekor should return a UUID"
    assert log_entry.log_index >= 0
    assert len(att.transparency_anchors) == 1
    # Offline verification of the returned proof should also pass.
    assert verify_rekor_anchor(att)
