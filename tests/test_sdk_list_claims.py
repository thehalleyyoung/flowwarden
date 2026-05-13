"""Tests for `list_verifiable_claims(attestation)` SDK function — step 250."""
from __future__ import annotations

import pytest

from flowwarden.sdk.python import load_attestation, list_verifiable_claims


_ATT_BODY = {
    "run_id": "test-run-001",
    "response_hash": "abc123",
    "provenance_graph_hash": "def456",
    "label_inheritance": [],
    "policy_version": "1.0",
    "policy_decisions": [],
    "signer": "hmac",
    "schema": "fw-ifc/v0.1/provenance-attestation",
    "sig": "hmac-sha256:deadbeef",
    "signature_chain": [],
}


def test_list_verifiable_claims_returns_list():
    att = load_attestation(_ATT_BODY)
    claims = list_verifiable_claims(att)
    assert isinstance(claims, list)


def test_list_verifiable_claims_sorted():
    att = load_attestation(_ATT_BODY)
    claims = list_verifiable_claims(att)
    assert claims == sorted(claims)


def test_list_verifiable_claims_includes_core_fields():
    att = load_attestation(_ATT_BODY)
    claims = list_verifiable_claims(att)
    for field in ["run_id", "response_hash", "provenance_graph_hash",
                  "label_inheritance", "policy_version", "policy_decisions"]:
        assert field in claims


def test_list_verifiable_claims_excludes_sig():
    """sig is NOT in body() — it's the signature of the body, not a claim."""
    att = load_attestation(_ATT_BODY)
    claims = list_verifiable_claims(att)
    assert "sig" not in claims
    assert "signature_chain" not in claims


def test_list_verifiable_claims_all_strings():
    att = load_attestation(_ATT_BODY)
    claims = list_verifiable_claims(att)
    assert all(isinstance(c, str) for c in claims)


def test_list_verifiable_claims_non_empty():
    att = load_attestation(_ATT_BODY)
    claims = list_verifiable_claims(att)
    assert len(claims) >= 6
