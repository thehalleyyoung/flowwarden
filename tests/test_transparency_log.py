"""Tests for the RFC-6962 transparency log + attestation anchoring.

Covers the new ``flowwarden.transparency`` module: Merkle primitives,
the append-only :class:`TransparencyLog`, signed tree heads, the
attestation receipt round-trip, multi-tenant separation, persistence,
and the CLI ``flowwarden log`` subcommands.
"""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

from flowwarden import (
    ProvenanceAttestation,
    TransparencyLog,
    AttestationReceipt,
    SignedTreeHead,
    MerkleTree,
    MultiTenantTransparencyRegistry,
    anchor_attestation,
    verify_attestation_receipt,
    attestation_digest,
    merkle_leaf_hash,
    merkle_root,
    merkle_inclusion_proof,
    merkle_consistency_proof,
    merkle_verify_inclusion,
    merkle_verify_consistency,
    sign_attestation,
)
from flowwarden.provenance.signing import SignerKey
from flowwarden.transparency import attestation_digest as _digest


# ---------------------------------------------------------------------------
# fixtures
# ---------------------------------------------------------------------------


def _make_attestation(run_id: str = "01J-test", body: str = "hello world") -> ProvenanceAttestation:
    att = ProvenanceAttestation(
        run_id=run_id,
        response_hash="sha256:" + hashlib.sha256(body.encode()).hexdigest(),
        provenance_graph_hash="sha256:" + "0" * 64,
        label_inheritance=[{"output_bytes": [0, len(body)], "labels": ["pii"]}],
        policy_version="policy.fw@test",
        policy_decisions=[{"rule": "forbid pii to email", "fired": False}],
    )
    sign_attestation(att, b"shared-secret")
    return att


@pytest.fixture
def signer_key() -> SignerKey:
    return SignerKey.generate(seed=bytes(range(32)))


@pytest.fixture
def signer_key_2() -> SignerKey:
    return SignerKey.generate(seed=bytes(range(1, 33)))


# ---------------------------------------------------------------------------
# Merkle primitives
# ---------------------------------------------------------------------------


def test_leaf_and_node_hash_use_rfc6962_prefixes():
    leaf = merkle_leaf_hash(b"abc")
    assert leaf == hashlib.sha256(b"\x00abc").digest()
    inner = MerkleTree.node_hash(leaf, leaf)
    assert inner == hashlib.sha256(b"\x01" + leaf + leaf).digest()


def test_merkle_root_single_and_pair():
    a = merkle_leaf_hash(b"a")
    b = merkle_leaf_hash(b"b")
    assert merkle_root([a]) == a
    assert merkle_root([a, b]) == MerkleTree.node_hash(a, b)


def test_merkle_root_unbalanced_three_and_five():
    leaves = [merkle_leaf_hash(bytes([i])) for i in range(3)]
    expected = MerkleTree.node_hash(
        MerkleTree.node_hash(leaves[0], leaves[1]),
        leaves[2],
    )
    assert merkle_root(leaves) == expected

    leaves5 = [merkle_leaf_hash(bytes([i])) for i in range(5)]
    expected5 = MerkleTree.node_hash(
        MerkleTree.node_hash(
            MerkleTree.node_hash(leaves5[0], leaves5[1]),
            MerkleTree.node_hash(leaves5[2], leaves5[3]),
        ),
        leaves5[4],
    )
    assert merkle_root(leaves5) == expected5


@pytest.mark.parametrize("n", [1, 2, 3, 4, 5, 7, 8, 9, 16, 31, 32, 33, 100])
def test_inclusion_proof_round_trip_every_index(n):
    leaves = [merkle_leaf_hash(f"leaf-{i}".encode()) for i in range(n)]
    root = merkle_root(leaves)
    for i in range(n):
        proof = merkle_inclusion_proof(leaves, i)
        assert merkle_verify_inclusion(leaves[i], i, n, proof, root)
        # Tampering with the leaf must invalidate the proof.
        bad = bytes([leaves[i][0] ^ 0xFF]) + leaves[i][1:]
        assert not merkle_verify_inclusion(bad, i, n, proof, root)


def test_inclusion_proof_rejects_wrong_index():
    leaves = [merkle_leaf_hash(f"x{i}".encode()) for i in range(8)]
    root = merkle_root(leaves)
    proof = merkle_inclusion_proof(leaves, 3)
    # Same proof, claimed at a different index -> must reject.
    assert not merkle_verify_inclusion(leaves[3], 4, 8, proof, root)


@pytest.mark.parametrize("m,n", [(1, 2), (1, 8), (2, 5), (3, 7), (4, 8),
                                 (5, 11), (7, 16), (16, 17), (16, 33)])
def test_consistency_proof_round_trip(m, n):
    leaves = [merkle_leaf_hash(f"e-{i}".encode()) for i in range(n)]
    old_root = merkle_root(leaves[:m])
    new_root = merkle_root(leaves)
    proof = merkle_consistency_proof(leaves, m, n)
    assert merkle_verify_consistency(m, n, old_root, new_root, proof)
    # A swapped root must not verify.
    other = bytes(reversed(old_root))
    assert not merkle_verify_consistency(m, n, other, new_root, proof)


def test_consistency_proof_equal_sizes_is_empty():
    leaves = [merkle_leaf_hash(bytes([i])) for i in range(4)]
    assert merkle_consistency_proof(leaves, 4, 4) == []
    assert merkle_verify_consistency(4, 4, merkle_root(leaves), merkle_root(leaves), [])


# ---------------------------------------------------------------------------
# TransparencyLog
# ---------------------------------------------------------------------------


def test_transparency_log_append_and_root():
    log = TransparencyLog(log_id="unit")
    e0 = log.append(b"first")
    e1 = log.append(b"second")
    assert e0.index == 0 and e1.index == 1
    assert log.tree_size == 2
    expected = MerkleTree.node_hash(merkle_leaf_hash(b"first"),
                                    merkle_leaf_hash(b"second"))
    assert log.root_hash() == expected


def test_transparency_log_inclusion_for_every_entry():
    log = TransparencyLog(log_id="unit")
    for i in range(11):
        log.append(f"entry-{i}".encode())
    root = log.root_hash()
    # Inclusion proofs for an 11-entry tree must be O(log n), bounded by
    # ceil(log2(11)) == 4 hashes. Any larger means the proof is denormal.
    import math
    max_depth = math.ceil(math.log2(log.tree_size))
    for i in range(11):
        proof = log.inclusion_proof(i)
        leaf = log.get(i).leaf_hash()
        assert merkle_verify_inclusion(leaf, i, log.tree_size, proof, root)
        assert len(proof) <= max_depth, (i, len(proof), max_depth)
        # Each proof step is a 32-byte SHA-256 digest.
        assert all(len(h) == 32 for h in proof)


def test_transparency_log_consistency_after_growth():
    log = TransparencyLog(log_id="unit")
    for i in range(5):
        log.append(f"old-{i}".encode())
    old_root = log.root_hash()
    old_size = log.tree_size
    for i in range(5, 13):
        log.append(f"new-{i}".encode())
    new_root = log.root_hash()
    proof = log.consistency_proof(old_size)
    assert merkle_verify_consistency(old_size, log.tree_size, old_root, new_root, proof)


def test_transparency_log_persistence_round_trip(tmp_path):
    log = TransparencyLog(log_id="persisted")
    for i in range(7):
        log.append(f"row-{i}".encode(), metadata={"i": i})
    p = tmp_path / "log.jsonl"
    log.save(p)

    reloaded = TransparencyLog.load(p)
    assert reloaded.log_id == "persisted"
    assert reloaded.tree_size == 7
    assert reloaded.root_hash() == log.root_hash()
    assert reloaded.get(3).metadata == {"i": 3}
    # Numeric thresholds: persisted file has a 1-line header + 7 leaf lines,
    # totaling 8 JSONL records; the root digest must be 32 bytes.
    lines = [ln for ln in p.read_text().splitlines() if ln.strip()]
    assert len(lines) == 8
    assert len(reloaded.root_hash()) == 32
    # Every reloaded leaf hashes the same payload as the original.
    for i in range(7):
        assert reloaded.get(i).leaf_hash() == log.get(i).leaf_hash()


def test_transparency_log_rejects_non_bytes():
    log = TransparencyLog()
    with pytest.raises(TypeError):
        log.append("not bytes")  # type: ignore[arg-type]


def test_transparency_log_inclusion_proof_depth_is_logarithmic():
    import math
    log = TransparencyLog(log_id="depth")
    n = 257
    for i in range(n):
        log.append(f"d-{i}".encode())
    max_depth = math.ceil(math.log2(n))  # == 9
    assert max_depth == 9
    deepest = max(len(log.inclusion_proof(i)) for i in range(n))
    assert deepest <= max_depth
    # And every proof step is a 32-byte SHA-256 digest, totaling at most
    # n * max_depth * 32 bytes of proof material across the whole tree.
    total_proof_bytes = sum(len(h) for i in range(n) for h in log.inclusion_proof(i))
    assert total_proof_bytes <= n * max_depth * 32
    assert total_proof_bytes >= n  # non-trivial


# ---------------------------------------------------------------------------
# Signed tree heads
# ---------------------------------------------------------------------------


def test_sth_sign_and_verify(signer_key):
    log = TransparencyLog(log_id="sth-test")
    log.append(b"x")
    log.append(b"y")
    sth = log.signed_tree_head(key=signer_key, timestamp_ms=1700000000000)
    assert sth.signer == signer_key.did
    assert sth.sig.startswith("ed25519:")
    assert sth.verify()
    # Numeric thresholds: ed25519 sig is 64 bytes -> 88 base64 chars after
    # the "ed25519:" prefix; tree size and timestamp pinned exactly.
    assert sth.tree_size == 2
    assert sth.timestamp_ms == 1700000000000
    assert len(sth.sig) >= len("ed25519:") + 80
    assert len(bytes.fromhex(sth.root_hash_hex)) == 32
    # mutate root -> verification fails
    bad = SignedTreeHead.from_json(sth.to_json())
    bad.root_hash_hex = "00" * 32
    assert not bad.verify()


def test_sth_unsigned_does_not_verify():
    log = TransparencyLog()
    log.append(b"q")
    sth = log.signed_tree_head()
    assert sth.sig == ""
    assert not sth.verify()


# ---------------------------------------------------------------------------
# Attestation anchoring + receipts
# ---------------------------------------------------------------------------


def test_attestation_digest_is_stable_and_response_sensitive():
    a = _make_attestation(body="hello")
    b = _make_attestation(body="hello")
    c = _make_attestation(body="goodbye")
    assert _digest(a) == _digest(b)
    assert _digest(a) != _digest(c)


def test_anchor_attestation_round_trip(signer_key):
    log = TransparencyLog(log_id="anchor")
    att = _make_attestation(run_id="run-1", body="hello world")
    receipt = anchor_attestation(att, log, key=signer_key)
    assert receipt.leaf_index == 0
    assert receipt.tree_size == 1
    assert receipt.log_id == "anchor"
    assert receipt.sth.verify()
    assert verify_attestation_receipt(att, receipt)
    # Single-leaf tree: inclusion proof is empty, root == leaf hash.
    assert receipt.inclusion_proof_hex == []
    leaf_hash = merkle_leaf_hash(_digest(att))
    assert log.root_hash() == leaf_hash
    # The signed tree head must encode that exact 32-byte root.
    assert bytes.fromhex(receipt.sth.root_hash_hex) == leaf_hash
    # Signature is non-empty and uses the ed25519 prefix.
    assert receipt.sth.sig.startswith("ed25519:")
    assert len(receipt.sth.sig) > len("ed25519:") + 32


def test_receipt_round_trip_with_many_anchored_attestations(signer_key):
    log = TransparencyLog(log_id="bulk")
    receipts: list[tuple[ProvenanceAttestation, AttestationReceipt]] = []
    for i in range(13):
        att = _make_attestation(run_id=f"run-{i}", body=f"body-{i}")
        receipt = anchor_attestation(att, log, key=signer_key)
        receipts.append((att, receipt))
    # Verify each receipt against the log's *current* (latest) STH-style root
    # by re-anchoring under a fresh signed STH proves nothing — instead we
    # check the historical receipt verifies as-stored:
    verified = 0
    import math
    for att, r in receipts:
        # NOTE: r.sth pins the tree size at the moment of anchoring, so the
        # inclusion proof in r is valid against r.sth.root_hash, not the
        # log's final root. That's the whole point — receipts are stable.
        assert verify_attestation_receipt(att, r)
        verified += 1
        # Inclusion proof in each receipt must be no deeper than
        # ceil(log2(tree_size_at_anchor)) — i.e. logarithmic.
        ts = r.tree_size
        bound = max(1, math.ceil(math.log2(ts))) if ts > 1 else 0
        assert len(r.inclusion_proof_hex) <= bound, (ts, len(r.inclusion_proof_hex))
    assert verified == 13
    # All 13 receipts have unique leaf indices 0..12 in append order.
    assert sorted(r.leaf_index for _, r in receipts) == list(range(13))


def test_receipt_detects_tampered_attestation(signer_key):
    log = TransparencyLog(log_id="tamper")
    att = _make_attestation(run_id="run-1", body="original")
    receipt = anchor_attestation(att, log, key=signer_key)
    # Tamper with the attestation body — receipt must reject.
    att.policy_version = "policy.fw@evil"
    assert not verify_attestation_receipt(att, receipt)


def test_receipt_detects_tampered_proof(signer_key):
    log = TransparencyLog(log_id="proof-tamper")
    a1 = _make_attestation(run_id="r1", body="one")
    a2 = _make_attestation(run_id="r2", body="two")
    a3 = _make_attestation(run_id="r3", body="three")
    anchor_attestation(a1, log, key=signer_key)
    receipt = anchor_attestation(a2, log, key=signer_key)
    anchor_attestation(a3, log, key=signer_key)

    # Mutate one proof step — must fail.
    bad_receipt = AttestationReceipt.from_json(receipt.to_json())
    if bad_receipt.inclusion_proof_hex:
        bad = list(bad_receipt.inclusion_proof_hex)
        bad[0] = ("ff" * 32)
        bad_receipt.inclusion_proof_hex = bad
    assert not verify_attestation_receipt(a2, bad_receipt)


def test_receipt_requires_signed_sth_by_default():
    log = TransparencyLog(log_id="unsigned")
    att = _make_attestation()
    receipt = anchor_attestation(att, log)  # no key -> unsigned STH
    assert receipt.sth.sig == ""
    assert not verify_attestation_receipt(att, receipt)
    # but the verifier can opt out:
    assert verify_attestation_receipt(att, receipt, require_signed_sth=False)


def test_receipt_json_round_trip(signer_key):
    log = TransparencyLog(log_id="json")
    att = _make_attestation()
    r = anchor_attestation(att, log, key=signer_key)
    body = r.to_json()
    r2 = AttestationReceipt.from_json(json.loads(json.dumps(body)))
    assert verify_attestation_receipt(att, r2)


# ---------------------------------------------------------------------------
# Multi-tenant registry
# ---------------------------------------------------------------------------


def test_multi_tenant_registry_separates_logs(tmp_path, signer_key, signer_key_2):
    reg = MultiTenantTransparencyRegistry(root=tmp_path)
    a_acme = _make_attestation(run_id="acme-1", body="acme one")
    a_globex = _make_attestation(run_id="globex-1", body="globex one")
    r_acme = reg.anchor("acme", a_acme, key=signer_key)
    r_globex = reg.anchor("globex", a_globex, key=signer_key_2)

    assert r_acme.log_id == "acme"
    assert r_globex.log_id == "globex"
    assert reg.log("acme").tree_size == 1
    assert reg.log("globex").tree_size == 1
    # Roots must differ (different content + different leaves).
    assert reg.log("acme").root_hash() != reg.log("globex").root_hash()
    # A receipt for acme must not validate against globex namespace.
    assert reg.verify("acme", a_acme, r_acme)
    assert not reg.verify("globex", a_acme, r_acme)


def test_multi_tenant_registry_persistence(tmp_path, signer_key):
    reg = MultiTenantTransparencyRegistry(root=tmp_path)
    a = _make_attestation(run_id="acme-2", body="payload")
    receipt = reg.anchor("acme", a, key=signer_key)
    # New registry pointed at the same dir loads the prior log.
    reg2 = MultiTenantTransparencyRegistry(root=tmp_path)
    assert reg2.tenants() == ["acme"]
    assert reg2.log("acme").tree_size == 1
    assert reg2.verify("acme", a, receipt)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def _run_cli(*args: str) -> tuple[int, str, str]:
    proc = subprocess.run(
        [sys.executable, "-m", "flowwarden", *args],
        capture_output=True,
        text=True,
        cwd=str(Path(__file__).resolve().parent.parent),
    )
    return proc.returncode, proc.stdout, proc.stderr


def test_cli_anchor_and_verify_round_trip(tmp_path, signer_key):
    att = _make_attestation(run_id="cli-1", body="cli payload")
    att_path = tmp_path / "att.json"
    att_path.write_text(json.dumps(att.to_json()), encoding="utf-8")

    key_path = tmp_path / "signer.key"
    signer_key.to_keyfile(key_path)

    log_path = tmp_path / "log.jsonl"
    receipt_path = tmp_path / "receipt.json"

    rc, out, err = _run_cli(
        "log", "anchor", str(att_path),
        "--log", str(log_path),
        "--key", str(key_path),
        "--receipt", str(receipt_path),
    )
    assert rc == 0, f"stdout={out}\nstderr={err}"
    assert "anchored attestation" in out
    assert receipt_path.exists()
    assert log_path.exists()

    rc, out, err = _run_cli(
        "log", "verify-receipt",
        "--attestation", str(att_path),
        "--receipt", str(receipt_path),
    )
    assert rc == 0, f"stdout={out}\nstderr={err}"
    assert "OK" in out

    # Print root: must agree with the log's recomputed root.
    rc, out, err = _run_cli("log", "root", "--log", str(log_path))
    assert rc == 0
    body = json.loads(out)
    assert body["tree_size"] == 1
    assert body["root_hash_hex"] == TransparencyLog.load(log_path).root_hash_hex()


def test_cli_consistency_emits_proof(tmp_path, signer_key):
    log = TransparencyLog(log_id="cli-cons")
    for i in range(6):
        log.append(f"payload-{i}".encode())
    p = tmp_path / "log.jsonl"
    log.save(p)
    rc, out, err = _run_cli(
        "log", "consistency",
        "--log", str(p),
        "--from-size", "3",
    )
    assert rc == 0, err
    body = json.loads(out)
    assert body["from_size"] == 3
    assert body["to_size"] == 6
    assert isinstance(body["proof_hex"], list)
    # Recompute & verify.
    proof = [bytes.fromhex(h) for h in body["proof_hex"]]
    snap_old = TransparencyLog(log_id="cli-cons")
    for i in range(3):
        snap_old.append(f"payload-{i}".encode())
    assert merkle_verify_consistency(
        3, 6,
        snap_old.root_hash(),
        log.root_hash(),
        proof,
    )
