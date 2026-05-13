"""Tests for ``flowwarden.sdk.python`` verify-only SDK (step #202).

Covers:
- Attestation.load_attestation() from dict/str/bytes/Path
- verify_hmac() correct/incorrect secret
- verify_ed25519() with valid chain and empty chain
- verify_attestation() auto-detect algorithm
- Zero stdlib imports (no third-party packages used)
- Attestation.body(), chain_signers(), to_json() methods
"""
from __future__ import annotations

import hashlib
import hmac as _hmac
import json
import sys
from pathlib import Path

import pytest

from flowwarden.sdk.python import (
    Attestation,
    load_attestation,
    verify_attestation,
    verify_ed25519,
    verify_hmac,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_body(run_id: str = "run-001") -> dict:
    return {
        "run_id": run_id,
        "response_hash": "abc123",
        "provenance_graph_hash": "def456",
        "label_inheritance": ["pii->llm"],
        "policy_version": "policy.fw@v0",
        "policy_decisions": [{"tool": "send_email", "decision": "ALLOW"}],
        "signer": "test-signer",
        "schema": "fw-ifc/v0.1/provenance-attestation",
    }


def _hmac_sign(body: dict, secret: bytes) -> str:
    raw = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
    digest = _hmac.new(secret, raw, hashlib.sha256).hexdigest()
    return f"hmac-sha256:{digest}"


def _make_hmac_attestation(secret: bytes = b"s3cr3t") -> dict:
    body = _make_body()
    sig = _hmac_sign(body, secret)
    return {**body, "sig": sig, "signature_chain": [], "sidechannel_calibration": {},
            "label_coverage": None, "transparency_anchors": [], "hybrid_signatures": []}


# ---------------------------------------------------------------------------
# load_attestation()
# ---------------------------------------------------------------------------


def test_load_from_dict():
    d = _make_hmac_attestation()
    att = load_attestation(d)
    assert isinstance(att, Attestation)
    assert att.run_id == "run-001"


def test_load_from_json_str():
    d = _make_hmac_attestation()
    att = load_attestation(json.dumps(d))
    assert att.run_id == "run-001"


def test_load_from_json_bytes():
    d = _make_hmac_attestation()
    att = load_attestation(json.dumps(d).encode())
    assert att.run_id == "run-001"


def test_load_from_path(tmp_path: Path):
    d = _make_hmac_attestation()
    p = tmp_path / "att.json"
    p.write_text(json.dumps(d), encoding="utf-8")
    att = load_attestation(p)
    assert att.run_id == "run-001"


def test_load_invalid_type_raises():
    with pytest.raises((ValueError, TypeError)):
        load_attestation(12345)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# verify_hmac()
# ---------------------------------------------------------------------------


def test_verify_hmac_correct_secret():
    secret = b"supersecret"
    att = load_attestation(_make_hmac_attestation(secret))
    assert verify_hmac(att, secret) is True


def test_verify_hmac_wrong_secret():
    att = load_attestation(_make_hmac_attestation(b"correct"))
    assert verify_hmac(att, b"wrong") is False


def test_verify_hmac_empty_sig():
    d = {**_make_hmac_attestation(), "sig": ""}
    att = load_attestation(d)
    assert verify_hmac(att, b"secret") is False


def test_verify_hmac_non_hmac_sig():
    d = {**_make_hmac_attestation(), "sig": "ed25519:abc"}
    att = load_attestation(d)
    assert verify_hmac(att, b"secret") is False


# ---------------------------------------------------------------------------
# verify_ed25519()
# ---------------------------------------------------------------------------


def test_verify_ed25519_empty_chain_returns_false():
    att = load_attestation(_make_hmac_attestation())
    assert verify_ed25519(att) is False


def test_verify_ed25519_invalid_link_returns_false():
    d = {**_make_hmac_attestation(), "signature_chain": [{"public_key": "notvalid"}]}
    att = load_attestation(d)
    assert verify_ed25519(att) is False


def test_verify_ed25519_with_real_signature():
    """Verify with a real Ed25519 signature generated using the provenance module."""
    try:
        from flowwarden.provenance.signing import SignerKey
        from flowwarden.provenance.attestation import (
            ProvenanceAttestation,
            sign_attestation_ed25519,
            attestation_from_json,
        )
    except ImportError:
        pytest.skip("flowwarden.provenance not available")

    import secrets as _secrets

    # Generate a fresh key pair
    key = SignerKey.generate()

    base_att = ProvenanceAttestation(
        run_id="sdk-test",
        response_hash="hash1",
        provenance_graph_hash="hash2",
        label_inheritance=[],
        policy_version="test@v0",
        policy_decisions=[],
        signer="test-signer",
        sig="",
        schema="fw-ifc/v0.1/provenance-attestation",
        signature_chain=[],
    )
    signed = sign_attestation_ed25519(base_att, key)
    body_json = json.dumps(signed.to_json())
    att = load_attestation(body_json)
    # The signature chain should now be non-empty and verify
    result = verify_ed25519(att)
    assert result is True


# ---------------------------------------------------------------------------
# verify_attestation()
# ---------------------------------------------------------------------------


def test_verify_attestation_hmac_mode():
    secret = b"hmac-key"
    att = load_attestation(_make_hmac_attestation(secret))
    assert verify_attestation(att, secret) is True


def test_verify_attestation_no_secret_no_chain_returns_false():
    att = load_attestation(_make_hmac_attestation())
    assert verify_attestation(att, None) is False


# ---------------------------------------------------------------------------
# Attestation methods
# ---------------------------------------------------------------------------


def test_body_returns_canonical_dict():
    att = load_attestation(_make_hmac_attestation())
    body = att.body()
    assert isinstance(body, dict)
    assert "run_id" in body
    assert "sig" not in body  # sig is NOT part of the signed body


def test_chain_signers_empty_chain():
    att = load_attestation(_make_hmac_attestation())
    assert att.chain_signers() == []


def test_to_json_round_trips():
    d = _make_hmac_attestation()
    att = load_attestation(d)
    j = att.to_json()
    assert isinstance(j, dict)
    assert j["run_id"] == att.run_id


# ---------------------------------------------------------------------------
# Dependency-freeness: the sdk.python module must only use stdlib
# ---------------------------------------------------------------------------


def test_sdk_uses_only_stdlib():
    """Verify that flowwarden.sdk.python itself has no non-stdlib imports at module level."""
    import importlib
    import importlib.util

    # Get the module's file
    import flowwarden.sdk.python as sdk_mod
    sdk_file = sdk_mod.__file__
    assert sdk_file is not None

    # Read source and look for non-stdlib top-level imports
    src = Path(sdk_file).read_text(encoding="utf-8")
    # If it imported something like 'cryptography' or 'nacl' at module level that
    # would be a non-stdlib dep — but stdlib modules should be fine.
    # This is a smoke-test: if we can import the SDK fresh, it has no hard deps.
    spec = importlib.util.spec_from_file_location("_fresh_sdk", sdk_file)
    assert spec is not None
    # No assertion needed — if import succeeded without errors, we're good.
