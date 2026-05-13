"""Offline tests for the hybrid Ed25519 + ML-DSA-44 post-quantum signing path.

The test-stub backend (SHAKE-256 MAC) is used throughout.  Real ML-DSA-44
is not available in the test environment, and that is explicitly asserted.

All tests are 100 % offline.
"""
from __future__ import annotations

import hashlib
import json
import os

import pytest

from flowwarden import (
    MlDsaKeyPair,
    HybridSignatureBundle,
    hybrid_sign,
    hybrid_verify,
    is_pq_enabled,
    is_test_stub_enabled,
    is_real_mldsa_available,
    PQSigningNotEnabled,
    PQBackendUnavailable,
    ProvenanceAttestation,
    sign_attestation,
)
from flowwarden.provenance.attestation import attestation_from_json
from flowwarden.provenance.signing import SignerKey


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_PQ_ENV = {"FLOWWARDEN_REGULATOR_PQ": "1", "FLOWWARDEN_PQ_TEST_STUB": "1"}


def _enable_stub(monkeypatch):
    monkeypatch.setenv("FLOWWARDEN_REGULATOR_PQ", "1")
    monkeypatch.setenv("FLOWWARDEN_PQ_TEST_STUB", "1")


def _make_att() -> ProvenanceAttestation:
    att = ProvenanceAttestation(
        run_id="pq-test-run",
        response_hash="sha256:" + "a" * 64,
        provenance_graph_hash="sha256:" + "b" * 64,
        policy_version="test.fw",
    )
    sign_attestation(att, b"secret")
    return att


# ---------------------------------------------------------------------------
# Feature flags
# ---------------------------------------------------------------------------


def test_pq_not_enabled_by_default():
    """PQ flag is off unless the env var is explicitly set."""
    # Unset both env vars (they might be set in the outer process).
    # We rely on monkeypatch not being used here — just check the
    # default state when neither var is in the environment.
    if os.environ.get("FLOWWARDEN_REGULATOR_PQ"):
        pytest.skip("FLOWWARDEN_REGULATOR_PQ is set in this environment")
    assert not is_pq_enabled()
    assert not is_test_stub_enabled()


def test_pq_enabled_by_env(monkeypatch):
    monkeypatch.setenv("FLOWWARDEN_REGULATOR_PQ", "1")
    assert is_pq_enabled()


def test_stub_requires_both_flags(monkeypatch):
    monkeypatch.setenv("FLOWWARDEN_REGULATOR_PQ", "1")
    monkeypatch.delenv("FLOWWARDEN_PQ_TEST_STUB", raising=False)
    assert not is_test_stub_enabled()
    monkeypatch.setenv("FLOWWARDEN_PQ_TEST_STUB", "1")
    assert is_test_stub_enabled()


def test_real_mldsa_not_available():
    """In this test environment ML-DSA-44 is not yet available."""
    assert not is_real_mldsa_available()


# ---------------------------------------------------------------------------
# MlDsaKeyPair.generate
# ---------------------------------------------------------------------------


def test_keygen_stub_deterministic(monkeypatch):
    """The same seed produces the same stub key pair."""
    _enable_stub(monkeypatch)
    seed = b"\x42" * 32
    kp1 = MlDsaKeyPair.generate(seed=seed)
    kp2 = MlDsaKeyPair.generate(seed=seed)
    assert kp1.public_bytes == kp2.public_bytes
    assert kp1.private_bytes == kp2.private_bytes
    assert kp1.backend == "test-stub"


def test_keygen_stub_different_seeds(monkeypatch):
    """Different seeds produce different key pairs."""
    _enable_stub(monkeypatch)
    kp1 = MlDsaKeyPair.generate(seed=b"\x00" * 32)
    kp2 = MlDsaKeyPair.generate(seed=b"\xff" * 32)
    assert kp1.public_bytes != kp2.public_bytes


def test_keygen_stub_key_sizes(monkeypatch):
    """Stub key sizes match ML-DSA-44 spec values."""
    _enable_stub(monkeypatch)
    kp = MlDsaKeyPair.generate(seed=b"\x01" * 32)
    assert len(kp.public_bytes) == 1312, "ML-DSA-44 public key is 1312 bytes"
    assert len(kp.private_bytes) == 2560, "ML-DSA-44 private key is 2560 bytes"


def test_keygen_unavailable_without_flags(monkeypatch):
    """MlDsaKeyPair.generate raises when no backend is available."""
    monkeypatch.setenv("FLOWWARDEN_REGULATOR_PQ", "1")
    monkeypatch.delenv("FLOWWARDEN_PQ_TEST_STUB", raising=False)
    with pytest.raises(PQBackendUnavailable):
        MlDsaKeyPair.generate()


# ---------------------------------------------------------------------------
# hybrid_sign / hybrid_verify
# ---------------------------------------------------------------------------


def test_hybrid_sign_verify_round_trip(monkeypatch):
    """A freshly signed payload verifies correctly."""
    _enable_stub(monkeypatch)
    ed_key = SignerKey.generate(seed=bytes(range(32)))
    mldsa_kp = MlDsaKeyPair.generate(seed=b"\x11" * 32)
    payload = b"important attestation payload"

    bundle = hybrid_sign(payload, ed_key.seed, mldsa_kp)
    assert hybrid_verify(payload, bundle, ed_key.public)


def test_hybrid_sign_requires_pq_flag(monkeypatch):
    """hybrid_sign raises PQSigningNotEnabled if the flag is off."""
    monkeypatch.delenv("FLOWWARDEN_REGULATOR_PQ", raising=False)
    ed_key = SignerKey.generate(seed=bytes(range(32)))
    # We can't call MlDsaKeyPair.generate without the stub flag either,
    # so construct one from_bytes directly.
    dummy_kp = MlDsaKeyPair.from_bytes(
        public_bytes=b"\x00" * 1312,
        private_bytes=b"\x00" * 2560,
        backend="test-stub",
    )
    with pytest.raises(PQSigningNotEnabled):
        hybrid_sign(b"payload", ed_key.seed, dummy_kp)


def test_hybrid_verify_tampered_payload(monkeypatch):
    """hybrid_verify returns False when payload is tampered."""
    _enable_stub(monkeypatch)
    ed_key = SignerKey.generate(seed=b"\x02" * 32)
    mldsa_kp = MlDsaKeyPair.generate(seed=b"\x22" * 32)
    payload = b"original payload"
    bundle = hybrid_sign(payload, ed_key.seed, mldsa_kp)
    assert not hybrid_verify(b"tampered payload", bundle, ed_key.public)


def test_hybrid_verify_wrong_ed25519_pub(monkeypatch):
    """hybrid_verify returns False when Ed25519 public key is wrong."""
    _enable_stub(monkeypatch)
    ed_key = SignerKey.generate(seed=b"\x03" * 32)
    wrong_key = SignerKey.generate(seed=b"\x04" * 32)
    mldsa_kp = MlDsaKeyPair.generate(seed=b"\x33" * 32)
    payload = b"payload"
    bundle = hybrid_sign(payload, ed_key.seed, mldsa_kp)
    assert not hybrid_verify(payload, bundle, wrong_key.public)


def test_hybrid_verify_tampered_mldsa_sig(monkeypatch):
    """hybrid_verify returns False when the ML-DSA signature is tampered."""
    _enable_stub(monkeypatch)
    ed_key = SignerKey.generate(seed=b"\x05" * 32)
    mldsa_kp = MlDsaKeyPair.generate(seed=b"\x55" * 32)
    payload = b"payload"
    bundle = hybrid_sign(payload, ed_key.seed, mldsa_kp)
    # Flip the first byte of the ML-DSA sig.
    original_sig = bytes.fromhex(bundle.mldsa_sig)
    bad_sig = bytes([original_sig[0] ^ 0xFF]) + original_sig[1:]
    bundle.mldsa_sig = bad_sig.hex()
    assert not hybrid_verify(payload, bundle, ed_key.public)


def test_hybrid_verify_payload_hash_mismatch(monkeypatch):
    """hybrid_verify returns False when payload_hash is wrong."""
    _enable_stub(monkeypatch)
    ed_key = SignerKey.generate(seed=b"\x06" * 32)
    mldsa_kp = MlDsaKeyPair.generate(seed=b"\x66" * 32)
    payload = b"payload"
    bundle = hybrid_sign(payload, ed_key.seed, mldsa_kp)
    bundle.payload_hash = "sha256:" + "00" * 32  # corrupt
    assert not hybrid_verify(payload, bundle, ed_key.public)


def test_hybrid_signature_sizes(monkeypatch):
    """The stub signature is the right size (ML-DSA-44 compatible)."""
    _enable_stub(monkeypatch)
    ed_key = SignerKey.generate(seed=b"\x07" * 32)
    mldsa_kp = MlDsaKeyPair.generate(seed=b"\x77" * 32)
    payload = b"size test"
    bundle = hybrid_sign(payload, ed_key.seed, mldsa_kp)
    assert len(bytes.fromhex(bundle.mldsa_sig)) == 2420, "ML-DSA-44 sig is 2420 bytes"
    assert len(bytes.fromhex(bundle.mldsa_pub)) == 1312, "ML-DSA-44 pub is 1312 bytes"


# ---------------------------------------------------------------------------
# HybridSignatureBundle serialisation
# ---------------------------------------------------------------------------


def test_hybrid_bundle_json_round_trip(monkeypatch):
    """HybridSignatureBundle.to_dict() / from_dict() are inverses."""
    _enable_stub(monkeypatch)
    ed_key = SignerKey.generate(seed=b"\x08" * 32)
    mldsa_kp = MlDsaKeyPair.generate(seed=b"\x88" * 32)
    payload = b"bundle serialisation test"
    bundle = hybrid_sign(payload, ed_key.seed, mldsa_kp)

    d = bundle.to_dict()
    restored = HybridSignatureBundle.from_dict(d)

    assert restored.alg == bundle.alg
    assert restored.backend == bundle.backend
    assert restored.ed25519_sig == bundle.ed25519_sig
    assert restored.mldsa_sig == bundle.mldsa_sig
    assert restored.mldsa_pub == bundle.mldsa_pub
    assert restored.payload_hash == bundle.payload_hash


def test_hybrid_bundle_json_is_serialisable(monkeypatch):
    """to_dict() can be round-tripped through json.dumps / json.loads."""
    _enable_stub(monkeypatch)
    ed_key = SignerKey.generate(seed=b"\x09" * 32)
    mldsa_kp = MlDsaKeyPair.generate(seed=b"\x99" * 32)
    bundle = hybrid_sign(b"json test", ed_key.seed, mldsa_kp)
    text = json.dumps(bundle.to_dict())
    restored = HybridSignatureBundle.from_dict(json.loads(text))
    assert restored.alg == "hybrid:ed25519+ml-dsa-44"


def test_hybrid_bundle_alg_field(monkeypatch):
    """Bundle alg field is the canonical hybrid algorithm identifier."""
    _enable_stub(monkeypatch)
    ed_key = SignerKey.generate(seed=b"\x0a" * 32)
    mldsa_kp = MlDsaKeyPair.generate(seed=b"\xaa" * 32)
    bundle = hybrid_sign(b"alg test", ed_key.seed, mldsa_kp)
    assert bundle.alg == "hybrid:ed25519+ml-dsa-44"
    assert bundle.backend == "test-stub"


# ---------------------------------------------------------------------------
# ProvenanceAttestation integration
# ---------------------------------------------------------------------------


def test_attestation_hybrid_signature_end_to_end(monkeypatch):
    """Full pipeline: sign attestation body -> store bundle -> verify."""
    _enable_stub(monkeypatch)
    att = _make_att()
    ed_key = SignerKey.generate(seed=bytes(range(32)))
    att.add_ed25519_signature(ed_key)

    mldsa_kp = MlDsaKeyPair.generate(seed=b"\xbb" * 32)
    payload = json.dumps(att.body(), sort_keys=True, separators=(",", ":")).encode()
    bundle = hybrid_sign(payload, ed_key.seed, mldsa_kp)
    att.hybrid_signatures.append(bundle.to_dict())

    # Verify after round-trip through JSON
    restored_att = attestation_from_json(att.to_json())
    assert len(restored_att.hybrid_signatures) == 1

    restored_bundle = HybridSignatureBundle.from_dict(restored_att.hybrid_signatures[0])
    assert hybrid_verify(payload, restored_bundle, ed_key.public)


def test_attestation_hybrid_body_payload_must_match(monkeypatch):
    """Verify fails if the attestation body changes after hybrid signing."""
    _enable_stub(monkeypatch)
    att = _make_att()
    ed_key = SignerKey.generate(seed=b"\x11" * 32)
    att.add_ed25519_signature(ed_key)

    mldsa_kp = MlDsaKeyPair.generate(seed=b"\xcc" * 32)
    payload = json.dumps(att.body(), sort_keys=True, separators=(",", ":")).encode()
    bundle = hybrid_sign(payload, ed_key.seed, mldsa_kp)

    # Mutate the attestation body after signing.
    att.policy_version = "mutated.fw"
    new_payload = json.dumps(att.body(), sort_keys=True, separators=(",", ":")).encode()

    assert not hybrid_verify(new_payload, bundle, ed_key.public)
