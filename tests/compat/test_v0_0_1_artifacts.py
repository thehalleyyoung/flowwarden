"""Backward-compatibility tests for ``v0.0.1`` on-disk artifacts.

100_STEPS.md §32 mandates a ``compat/`` test suite that loads
artifacts produced by older versions and verifies the *current* code
still parses, verifies, and round-trips them. The first frozen
generation is ``v0.0.1`` and lives under
``tests/compat/artifacts/v0.0.1/``.

These tests are intentionally pessimistic: every change to the
attestation/policy on-the-wire shape that breaks one of these
assertions is, by definition, a SemVer-relevant breaking change of
the FW-IFC wire format and must be paired with:

* a new ``v0.x.y/`` artifact directory and matching test module, and
* a ``CHANGELOG.md`` entry under ``specs/fw-ifc/changelog/`` (see
  step §31).

Do **not** "fix" a failure here by regenerating the v0.0.1 artifacts.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from flowwarden import (
    parse_policy,
    sign_attestation,
    verify_attestation,
)
from flowwarden.canonical import attestation_to_canonical_json
from flowwarden.provenance import (
    ProvenanceAttestation,
    attestation_from_json,
    pubkey_from_did_key,
    verify_attestation_ed25519,
)
from flowwarden.provenance.signing import SignerKey


ARTIFACTS = Path(__file__).resolve().parent / "artifacts" / "v0.0.1"
ATT_DIR = ARTIFACTS / "attestations"
POL_DIR = ARTIFACTS / "policies"


@pytest.fixture(scope="module")
def manifest() -> dict:
    return json.loads((ARTIFACTS / "manifest.json").read_text(encoding="utf-8"))


def _load(rel: str) -> dict:
    return json.loads((ATT_DIR / rel).read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# Manifest sanity
# ---------------------------------------------------------------------------


def test_v0_0_1_artifacts_present(manifest: dict) -> None:
    assert manifest["spec_version"] == "v0.0.1"
    for rel in ("attestation_hmac.json", "attestation_ed25519.json"):
        assert (ATT_DIR / rel).is_file(), f"missing v0.0.1 artifact: {rel}"
    assert (POL_DIR / "starter_min.fw").is_file()


# ---------------------------------------------------------------------------
# HMAC-signed attestation
# ---------------------------------------------------------------------------


def test_v0_0_1_hmac_attestation_loads(manifest: dict) -> None:
    body = _load("attestation_hmac.json")
    att = attestation_from_json(body)

    assert isinstance(att, ProvenanceAttestation)
    assert att.run_id == manifest["run_id"]
    assert att.policy_version == manifest["policy_version"]
    assert att.schema == "cyclonedx-ai/1.0-flowwarden"
    assert att.sig.startswith("hmac-sha256:")
    assert att.signature_chain == []
    # label_inheritance and policy_decisions survived the roundtrip.
    assert att.label_inheritance and att.policy_decisions


def test_v0_0_1_hmac_signature_verifies(manifest: dict) -> None:
    body = _load("attestation_hmac.json")
    att = attestation_from_json(body)
    secret = manifest["hmac_secret_utf8"].encode("utf-8")
    assert verify_attestation(att, secret) is True


def test_v0_0_1_hmac_tamper_is_rejected(manifest: dict) -> None:
    body = _load("attestation_hmac.json")
    att = attestation_from_json(body)
    secret = manifest["hmac_secret_utf8"].encode("utf-8")
    # Mutate any signed field — verification must fail.
    att.run_id = att.run_id + "-tampered"
    assert verify_attestation(att, secret) is False
    # Wrong secret must also fail.
    assert verify_attestation(attestation_from_json(body), b"wrong") is False


def test_v0_0_1_hmac_resign_matches_stored_signature(manifest: dict) -> None:
    """Re-signing the loaded body must reproduce the byte-for-byte sig."""
    body = _load("attestation_hmac.json")
    original_sig = body["sig"]
    att = attestation_from_json(body)
    att.sig = ""
    sign_attestation(att, manifest["hmac_secret_utf8"].encode("utf-8"))
    assert att.sig == original_sig, (
        "HMAC signature drift: the canonical body shape for "
        "ProvenanceAttestation has changed in a way that breaks v0.0.1 "
        "compatibility. See tests/compat/_generate_v0_0_1.py."
    )


# ---------------------------------------------------------------------------
# Ed25519 chain attestation
# ---------------------------------------------------------------------------


def test_v0_0_1_ed25519_attestation_loads(manifest: dict) -> None:
    body = _load("attestation_ed25519.json")
    att = attestation_from_json(body)

    assert att.run_id == manifest["run_id"]
    assert att.signature_chain, "ed25519 attestation lost its signature_chain"
    entry = att.signature_chain[0]
    assert entry["signer"] == manifest["ed25519_did"]
    # did:key must round-trip to the seed-derived public key.
    pk = pubkey_from_did_key(entry["signer"])
    expected_key = SignerKey.from_seed_hex(manifest["ed25519_seed_hex"])
    assert pk == expected_key.public


def test_v0_0_1_ed25519_chain_verifies() -> None:
    body = _load("attestation_ed25519.json")
    att = attestation_from_json(body)
    assert verify_attestation_ed25519(att) is True


def test_v0_0_1_ed25519_tamper_is_rejected() -> None:
    body = _load("attestation_ed25519.json")
    att = attestation_from_json(body)
    att.response_hash = "sha256:" + "0" * 64
    assert verify_attestation_ed25519(att) is False


# ---------------------------------------------------------------------------
# Canonical JSON stability
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "rel", ["attestation_hmac.json", "attestation_ed25519.json"]
)
def test_v0_0_1_canonical_roundtrip_is_stable(rel: str) -> None:
    """Loading + canonicalising a v0.0.1 attestation must be idempotent.

    The canonical encoder is part of the FW-IFC wire format (step §23);
    if its output drifts, downstream verifiers, transparency-log
    inclusions, and signed bundles all break.
    """
    body = _load(rel)
    att = attestation_from_json(body)
    once = attestation_to_canonical_json(att)
    twice = attestation_to_canonical_json(attestation_from_json(json.loads(once)))
    assert once == twice


# ---------------------------------------------------------------------------
# Policy file
# ---------------------------------------------------------------------------


def test_v0_0_1_policy_parses_and_evaluates() -> None:
    text = (POL_DIR / "starter_min.fw").read_text(encoding="utf-8")
    pol = parse_policy(text)
    assert pol is not None
    # Two non-comment rules in the frozen file.
    assert len(pol.rules) == 2


def test_v0_0_1_policy_version_string_stable(manifest: dict) -> None:
    """The policy_version recorded in the v0.0.1 attestation must still
    be reproducible from the frozen ``.fw`` file under current code.
    """
    from flowwarden import policy_version_string

    text = (POL_DIR / "starter_min.fw").read_text(encoding="utf-8")
    assert policy_version_string("policy.fw", text) == manifest["policy_version"]
