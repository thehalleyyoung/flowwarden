"""Ed25519 signature chain (m6 milestone) — pure-Python implementation.

Covers:
  * RFC 8032 §7.1 known-answer vectors (TEST 1, TEST 2, TEST 3)
  * did:key encode/decode round-trip
  * Single Ed25519 signature on an attestation (chain of length 1)
  * Multi-signer chain (countersign) — verifies; tampering breaks it
  * Reordering / dropping a chain link breaks verification
  * CLI: keygen + attest --algo ed25519 + verify + countersign
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from flowwarden.provenance import (
    ProvenanceAttestation,
    SignerKey,
    attestation_from_json,
    did_key_from_pubkey,
    pubkey_from_did_key,
    sign_attestation_ed25519,
    verify_attestation_ed25519,
)
from flowwarden.provenance import ed25519
from flowwarden.provenance.graph import ProvenanceGraph


# ---------------------------------------------------------------------------
# RFC 8032 §7.1 vectors
# ---------------------------------------------------------------------------

RFC_VECTORS = [
    # (sk, pk, msg, sig)
    (
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    ),
    (
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "72",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    ),
    (
        "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        "af82",
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
    ),
]


@pytest.mark.parametrize("sk_hex,pk_hex,msg_hex,sig_hex", RFC_VECTORS)
def test_ed25519_rfc8032_vectors(sk_hex, pk_hex, msg_hex, sig_hex):
    sk = bytes.fromhex(sk_hex)
    pk = bytes.fromhex(pk_hex)
    msg = bytes.fromhex(msg_hex)
    sig = bytes.fromhex(sig_hex)
    assert ed25519.secret_to_public(sk) == pk
    assert ed25519.sign(msg, sk) == sig
    assert ed25519.verify(msg, sig, pk) is True
    assert ed25519.verify(msg + b"\x00", sig, pk) is False
    assert ed25519.verify(msg, sig, bytes(32)) is False


def test_ed25519_rejects_malformed_inputs():
    sk = bytes.fromhex(RFC_VECTORS[0][0])
    pk = bytes.fromhex(RFC_VECTORS[0][1])
    sig = ed25519.sign(b"hi", sk)
    assert ed25519.verify(b"hi", sig[:63], pk) is False
    assert ed25519.verify(b"hi", sig, pk[:31]) is False


# ---------------------------------------------------------------------------
# did:key
# ---------------------------------------------------------------------------


def test_did_key_round_trip():
    pk = bytes.fromhex(
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    )
    did = did_key_from_pubkey(pk)
    # The Ed25519 did:key format always begins with 'did:key:z6Mk' for
    # standard pubkeys (multicodec 0xed01 + base58btc).
    assert did.startswith("did:key:z6Mk"), did
    assert pubkey_from_did_key(did) == pk


def test_did_key_rejects_wrong_prefix_and_codec():
    with pytest.raises(ValueError):
        pubkey_from_did_key("not-a-did")
    # An x25519 multicodec (0xec01) must be rejected.
    from flowwarden.provenance.signing import _b58encode  # type: ignore[attr-defined]
    bogus = "did:key:z" + _b58encode(b"\xec\x01" + bytes(32))
    with pytest.raises(ValueError):
        pubkey_from_did_key(bogus)


# ---------------------------------------------------------------------------
# Attestation chain
# ---------------------------------------------------------------------------


def _make_attestation(run_id: str = "run-x") -> ProvenanceAttestation:
    g = ProvenanceGraph(run_id=run_id)
    return ProvenanceAttestation.from_run(
        g,
        response_text="hello world",
        policy_version="policy.fw@v1.0",
        policy_decisions=[{"rule": "demo", "fired": False}],
    )


def test_single_ed25519_signature_chain_round_trip():
    att = _make_attestation()
    key = SignerKey.generate(seed=b"\x01" * 32)
    sign_attestation_ed25519(att, key)
    assert len(att.signature_chain) == 1
    entry = att.signature_chain[0]
    assert entry["alg"] == "ed25519"
    assert entry["signer"] == key.did
    assert entry["prev"] is None
    assert entry["sig"].startswith("ed25519:")
    assert verify_attestation_ed25519(att) is True
    # Round-trip through JSON.
    rehydrated = attestation_from_json(att.to_json())
    assert rehydrated.verify_ed25519_chain() is True
    assert rehydrated.chain_signers() == [key.did]


def test_multi_signer_chain_and_tamper_detection():
    att = _make_attestation("run-multi")
    k1 = SignerKey.generate(seed=b"\x02" * 32)
    k2 = SignerKey.generate(seed=b"\x03" * 32)
    k3 = SignerKey.generate(seed=b"\x04" * 32)
    sign_attestation_ed25519(att, k1)
    sign_attestation_ed25519(att, k2)
    sign_attestation_ed25519(att, k3)
    assert att.chain_signers() == [k1.did, k2.did, k3.did]
    assert verify_attestation_ed25519(att) is True

    # Tamper with a body field — verification fails.
    tampered = attestation_from_json(att.to_json())
    tampered.policy_version = "policy.fw@evil"
    assert tampered.verify_ed25519_chain() is False

    # Drop a middle link — verification fails.
    dropped = attestation_from_json(att.to_json())
    del dropped.signature_chain[1]
    assert dropped.verify_ed25519_chain() is False

    # Reorder the chain — verification fails.
    reordered = attestation_from_json(att.to_json())
    reordered.signature_chain[0], reordered.signature_chain[1] = (
        reordered.signature_chain[1],
        reordered.signature_chain[0],
    )
    assert reordered.verify_ed25519_chain() is False


def test_signature_chain_rejects_wrong_pubkey_swap():
    att = _make_attestation("run-swap")
    k1 = SignerKey.generate(seed=b"\x05" * 32)
    k2 = SignerKey.generate(seed=b"\x06" * 32)
    sign_attestation_ed25519(att, k1)
    # Replace the signer DID but keep the signature -> mismatch.
    att.signature_chain[0]["signer"] = k2.did
    assert att.verify_ed25519_chain() is False


# ---------------------------------------------------------------------------
# CLI integration: keygen → attest --algo ed25519 → verify → countersign
# ---------------------------------------------------------------------------


def _runlog_path(tmp_path: Path) -> Path:
    """Synthesize a minimal valid runlog JSONL file for CLI tests."""
    p = tmp_path / "run.jsonl"
    events = [
        {"event": "run_start", "run_id": "ed25519-cli-test", "ts": 0.0},
        {"event": "response", "step": 1, "text": "hello world", "ts": 0.1},
        {"event": "run_end", "run_id": "ed25519-cli-test", "ts": 0.2},
    ]
    p.write_text("\n".join(json.dumps(e) for e in events), encoding="utf-8")
    return p


def _cli(*args, env=None):
    cmd = [sys.executable, "-m", "flowwarden", *args]
    return subprocess.run(cmd, capture_output=True, text=True, env=env)


def test_cli_ed25519_full_flow(tmp_path):
    keyfile = tmp_path / "signer.key.json"
    seed_hex = ("11" * 32)
    res = _cli("keygen", "--output", str(keyfile), "--seed-hex", seed_hex)
    assert res.returncode == 0, res.stderr
    body = json.loads(keyfile.read_text())
    assert body["alg"] == "ed25519"
    assert body["seed_hex"] == seed_hex
    assert body["did"].startswith("did:key:z6Mk")

    runlog = _runlog_path(tmp_path)
    att_path = tmp_path / "att.json"
    res = _cli(
        "attest", str(runlog), "--algo", "ed25519",
        "--key", str(keyfile), "--output", str(att_path),
    )
    assert res.returncode == 0, res.stderr + res.stdout
    payload = json.loads(att_path.read_text())
    assert "signature_chain" in payload
    assert len(payload["signature_chain"]) == 1
    assert payload["signature_chain"][0]["signer"] == body["did"]

    # Verify (auto-detects ed25519 because chain is present).
    res = _cli("verify", str(att_path))
    assert res.returncode == 0, res.stderr
    assert "verified" in res.stdout

    # Countersign with a second key, then verify chain length == 2.
    keyfile2 = tmp_path / "signer2.key.json"
    _cli("keygen", "--output", str(keyfile2), "--seed-hex", "22" * 32)
    res = _cli("countersign", str(att_path), "--key", str(keyfile2))
    assert res.returncode == 0, res.stderr
    payload2 = json.loads(att_path.read_text())
    assert len(payload2["signature_chain"]) == 2
    res = _cli("verify", str(att_path))
    assert res.returncode == 0
    assert "chain=2" in res.stdout

    # Tamper with the body → verify must fail.
    payload2["policy_version"] = "policy.fw@evil"
    att_path.write_text(json.dumps(payload2, indent=2))
    res = _cli("verify", str(att_path))
    assert res.returncode == 1
    assert "FAIL" in res.stderr


def test_cli_keygen_random_when_no_seed(tmp_path):
    a = tmp_path / "a.key.json"
    b = tmp_path / "b.key.json"
    assert _cli("keygen", "--output", str(a)).returncode == 0
    assert _cli("keygen", "--output", str(b)).returncode == 0
    sa = json.loads(a.read_text())["seed_hex"]
    sb = json.loads(b.read_text())["seed_hex"]
    assert sa != sb
    assert len(bytes.fromhex(sa)) == 32


def test_long_chain_signatures_verify_and_each_link_is_unique():
    """Numeric-stress chain: sign with 8 distinct signers; verify holds,
    every signer DID is unique, every signature blob is unique, and every
    `prev` link points exactly at the previous signature."""
    att = _make_attestation("run-stress")
    keys = [SignerKey.generate(seed=bytes([i + 1]) * 32) for i in range(8)]
    for k in keys:
        sign_attestation_ed25519(att, k)
    chain = att.signature_chain
    assert len(chain) == 8
    dids = [e["signer"] for e in chain]
    sigs = [e["sig"] for e in chain]
    assert len(set(dids)) == 8
    assert len(set(sigs)) == 8
    # First link has no prev; each later link's prev equals previous sig.
    assert chain[0]["prev"] is None
    for i in range(1, 8):
        assert chain[i]["prev"] == chain[i - 1]["sig"], i
    assert verify_attestation_ed25519(att) is True
    # Each ed25519 sig blob is exactly 64 bytes -> 128 hex chars after prefix.
    for s in sigs:
        assert s.startswith("ed25519:")
        assert len(s) - len("ed25519:") == 128, s


def test_ed25519_signing_is_deterministic_per_seed():
    """RFC 8032 Ed25519 signatures are deterministic — signing the same
    message under the same seed twice must produce byte-identical sigs."""
    sk = bytes.fromhex(RFC_VECTORS[1][0])
    msg = b"deterministic-payload-\x00\x01\x02"
    sig_a = ed25519.sign(msg, sk)
    sig_b = ed25519.sign(msg, sk)
    assert sig_a == sig_b
    # Sig is exactly 64 bytes per RFC 8032.
    assert len(sig_a) == 64
    # A 1-byte mutation in the message must yield a DIFFERENT 64-byte sig.
    sig_c = ed25519.sign(msg + b"!", sk)
    assert len(sig_c) == 64
    assert sig_c != sig_a
    # Hamming distance between two distinct sigs must be substantial
    # (>= 32 bits flipped) — Ed25519 has strong avalanche.
    diff_bits = sum(bin(x ^ y).count("1") for x, y in zip(sig_a, sig_c))
    assert diff_bits >= 32, diff_bits


def test_did_key_encoding_length_bounds():
    """A did:key for an Ed25519 pubkey must fall within tight length
    bounds derived from base58btc(2-byte multicodec + 32-byte pubkey)."""
    pks = [bytes([i]) * 32 for i in range(1, 9)]
    dids = [did_key_from_pubkey(pk) for pk in pks]
    for did, pk in zip(dids, pks):
        assert did.startswith("did:key:z6Mk")
        # base58 of 34 bytes is between 44 and 47 chars; with 'did:key:z'
        # prefix (9 chars) total length lies in [53, 56].
        assert 53 <= len(did) <= 56, (did, len(did))
        assert pubkey_from_did_key(did) == pk
    # All 8 distinct pubkeys must yield 8 distinct DIDs.
    assert len(set(dids)) == 8


def test_chain_growth_is_strictly_linear():
    """Signing N times must produce a chain of length exactly N, with
    each new entry linking back to the prior sig (prev pointer chain)."""
    att = _make_attestation("run-linear")
    sigs_seen: list[str] = []
    for i in range(1, 6):
        k = SignerKey.generate(seed=bytes([0x10 + i]) * 32)
        sign_attestation_ed25519(att, k)
        assert len(att.signature_chain) == i
        new_entry = att.signature_chain[-1]
        if i == 1:
            assert new_entry["prev"] is None
        else:
            assert new_entry["prev"] == sigs_seen[-1]
        sigs_seen.append(new_entry["sig"])
    assert verify_attestation_ed25519(att) is True
    # All 5 sigs unique; each is the standard 64-byte Ed25519 sig.
    assert len(set(sigs_seen)) == 5
    for s in sigs_seen:
        assert len(s) - len("ed25519:") == 128
