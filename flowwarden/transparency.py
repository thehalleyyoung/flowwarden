"""Append-only transparency log for ProvenanceAttestations.

This module implements the *transparency-log anchoring* deliverable
called out in the README license/regulator-tier section and
implicitly in the m8 milestone ("multi-tenant attestation registry").
It models a Certificate-Transparency-style RFC-6962 binary Merkle
tree over a stream of attestation digests so a third-party auditor
can prove, with only a tiny inclusion proof and a signed tree head
(STH), that a specific :class:`ProvenanceAttestation` was committed
to a tamper-evident ledger at a particular point in time — without
having to download the rest of the log.

Key primitives:

* :class:`MerkleTree` — pure-function RFC-6962 hashing helpers
  (``leaf_hash``, ``inclusion_proof``, ``consistency_proof``,
  ``verify_inclusion``, ``verify_consistency``).
* :class:`TransparencyLog` — append-only log, JSONL persisted, with
  ``append`` / ``inclusion_proof`` / ``consistency_proof`` /
  ``signed_tree_head`` / ``load`` / ``save``.
* :class:`SignedTreeHead` — Ed25519-signed (tree_size, root_hash,
  timestamp_ms) tuple; reuses
  :class:`flowwarden.provenance.signing.SignerKey`.
* :class:`AttestationReceipt` — what an attestation producer hands to
  a downstream verifier alongside the attestation: leaf index, leaf
  hash, the inclusion proof, and the STH it was anchored under.
* :func:`anchor_attestation` / :func:`verify_attestation_receipt` —
  the producer-side and verifier-side helpers tying everything to
  :class:`ProvenanceAttestation`.
* :class:`MultiTenantTransparencyRegistry` — namespace -> log map for
  the multi-tenant attestation registry hinted at by m8.

Hash construction is RFC-6962 compatible::

    leaf_hash(data)  = SHA-256(0x00 || data)
    node_hash(L, R)  = SHA-256(0x01 || L || R)

This means we can interop with CT verifier implementations (Trillian,
sigsum, etc.) if a deployment ever wants to re-anchor onto an
external transparency service.
"""
from __future__ import annotations

import hashlib
import json
import os
import time
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any, Iterable

from .provenance.attestation import ProvenanceAttestation, attestation_from_json
from .provenance import ed25519
from .provenance.signing import (
    SignerKey,
    did_key_from_pubkey,
    pubkey_from_did_key,
)


# ---------------------------------------------------------------------------
# RFC-6962 Merkle tree primitives
# ---------------------------------------------------------------------------


_LEAF_PREFIX = b"\x00"
_NODE_PREFIX = b"\x01"


def _sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def leaf_hash(data: bytes) -> bytes:
    """RFC-6962 leaf hash: ``SHA-256(0x00 || data)``."""
    return _sha256(_LEAF_PREFIX + data)


def node_hash(left: bytes, right: bytes) -> bytes:
    """RFC-6962 inner node hash: ``SHA-256(0x01 || left || right)``."""
    return _sha256(_NODE_PREFIX + left + right)


def _largest_power_of_two_lt(n: int) -> int:
    """Largest k = 2^j with k < n (n >= 2)."""
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def merkle_root(leaves: list[bytes]) -> bytes:
    """RFC-6962 root over the precomputed leaf hashes (``leaves``)."""
    if not leaves:
        return _sha256(b"")
    if len(leaves) == 1:
        return leaves[0]
    k = _largest_power_of_two_lt(len(leaves))
    return node_hash(merkle_root(leaves[:k]), merkle_root(leaves[k:]))


def inclusion_proof(leaves: list[bytes], index: int) -> list[bytes]:
    """RFC-6962 inclusion proof for ``leaves[index]`` in ``leaves``.

    Returns the audit path (sibling hashes from the bottom up).
    """
    n = len(leaves)
    if not (0 <= index < n):
        raise IndexError(f"index {index} out of range for log size {n}")

    def _path(start: int, end: int, m: int) -> list[bytes]:
        # Inclusive subtree [start, end), proof for absolute leaf m
        if end - start == 1:
            return []
        k = _largest_power_of_two_lt(end - start)
        if m - start < k:
            return _path(start, start + k, m) + [merkle_root(leaves[start + k:end])]
        return _path(start + k, end, m) + [merkle_root(leaves[start:start + k])]

    return _path(0, n, index)


def verify_inclusion(
    leaf: bytes,
    index: int,
    tree_size: int,
    proof: list[bytes],
    root: bytes,
) -> bool:
    """Verify an RFC-6962 inclusion proof.

    ``leaf`` is the leaf-hashed bytes (the output of :func:`leaf_hash`).
    """
    if not (0 <= index < tree_size):
        return False
    fn = index
    sn = tree_size - 1
    r = leaf
    for sibling in proof:
        if sn == 0:
            return False
        if fn % 2 == 1 or fn == sn:
            r = node_hash(sibling, r)
            while fn % 2 == 0:
                fn >>= 1
                sn >>= 1
        else:
            r = node_hash(r, sibling)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == root


def consistency_proof(leaves: list[bytes], m: int, n: int) -> list[bytes]:
    """RFC-6962 consistency proof between tree sizes ``m`` and ``n``."""
    if not (0 < m <= n <= len(leaves)):
        raise ValueError(f"bad sizes m={m} n={n} log_size={len(leaves)}")
    if m == n:
        return []

    def _proof(m_: int, start: int, end: int, original: bool) -> list[bytes]:
        size = end - start
        if m_ == size:
            if original:
                return []
            return [merkle_root(leaves[start:end])]
        k = _largest_power_of_two_lt(size)
        if m_ <= k:
            return _proof(m_, start, start + k, original) + [merkle_root(leaves[start + k:end])]
        return _proof(m_ - k, start + k, end, False) + [merkle_root(leaves[start:start + k])]

    return _proof(m, 0, n, True)


def verify_consistency(
    old_size: int,
    new_size: int,
    old_root: bytes,
    new_root: bytes,
    proof: list[bytes],
) -> bool:
    """Verify an RFC-6962 consistency proof."""
    if old_size == 0:
        return len(proof) == 0
    if old_size == new_size:
        return len(proof) == 0 and old_root == new_root
    if old_size > new_size or old_size < 0:
        return False
    p = list(proof)
    if old_size & (old_size - 1) == 0:
        # old tree was a complete subtree — old_root is the implicit first hash
        p.insert(0, old_root)
    fn = old_size - 1
    sn = new_size - 1
    while fn % 2 == 1:
        fn >>= 1
        sn >>= 1
    if not p:
        return False
    fr = p[0]
    sr = p[0]
    for c in p[1:]:
        if sn == 0:
            return False
        if fn % 2 == 1 or fn == sn:
            fr = node_hash(c, fr)
            sr = node_hash(c, sr)
            while fn != 0 and fn % 2 == 0:
                fn >>= 1
                sn >>= 1
        else:
            sr = node_hash(sr, c)
        fn >>= 1
        sn >>= 1
    return sn == 0 and fr == old_root and sr == new_root


# Convenience wrappers operating on raw data (not pre-hashed leaves) ------


class MerkleTree:
    """Static-method facade so callers don't have to remember module funcs."""

    leaf_hash = staticmethod(leaf_hash)
    node_hash = staticmethod(node_hash)
    root = staticmethod(merkle_root)
    inclusion_proof = staticmethod(inclusion_proof)
    consistency_proof = staticmethod(consistency_proof)
    verify_inclusion = staticmethod(verify_inclusion)
    verify_consistency = staticmethod(verify_consistency)


# ---------------------------------------------------------------------------
# Signed tree head (STH) — Ed25519 over (size, root, timestamp)
# ---------------------------------------------------------------------------


def _canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


@dataclass
class SignedTreeHead:
    """A signed (tree_size, root_hash_hex, timestamp_ms) tuple.

    Reuses the :class:`SignerKey` Ed25519 pipeline so verifiers can
    reuse the same did:key trust roots they already wired for
    attestation chains.
    """

    log_id: str
    tree_size: int
    root_hash_hex: str
    timestamp_ms: int
    signer: str = ""
    sig: str = ""

    def body(self) -> dict[str, Any]:
        return {
            "log_id": self.log_id,
            "tree_size": self.tree_size,
            "root_hash_hex": self.root_hash_hex,
            "timestamp_ms": self.timestamp_ms,
        }

    def to_json(self) -> dict[str, Any]:
        out = dict(self.body())
        out["signer"] = self.signer
        out["sig"] = self.sig
        return out

    @classmethod
    def from_json(cls, body: dict[str, Any]) -> "SignedTreeHead":
        return cls(
            log_id=body.get("log_id", ""),
            tree_size=int(body.get("tree_size", 0)),
            root_hash_hex=body.get("root_hash_hex", ""),
            timestamp_ms=int(body.get("timestamp_ms", 0)),
            signer=body.get("signer", ""),
            sig=body.get("sig", ""),
        )

    def sign(self, key: SignerKey) -> "SignedTreeHead":
        self.signer = key.did
        sig_bytes = ed25519.sign(_canonical(self.body()), key.seed)
        self.sig = "ed25519:" + sig_bytes.hex()
        return self

    def verify(self) -> bool:
        if not self.sig.startswith("ed25519:"):
            return False
        try:
            sig_bytes = bytes.fromhex(self.sig.split(":", 1)[1])
            pub = pubkey_from_did_key(self.signer)
        except (ValueError, KeyError):
            return False
        return ed25519.verify(_canonical(self.body()), sig_bytes, pub)


# ---------------------------------------------------------------------------
# TransparencyLog — append-only ledger
# ---------------------------------------------------------------------------


@dataclass
class LogEntry:
    """A single log entry. ``data`` is the raw bytes hashed by the log."""

    index: int
    data: bytes
    timestamp_ms: int = 0
    metadata: dict[str, Any] = field(default_factory=dict)

    def leaf_hash(self) -> bytes:
        return leaf_hash(self.data)

    def to_json(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "data_hex": self.data.hex(),
            "timestamp_ms": self.timestamp_ms,
            "metadata": self.metadata,
        }

    @classmethod
    def from_json(cls, body: dict[str, Any]) -> "LogEntry":
        return cls(
            index=int(body["index"]),
            data=bytes.fromhex(body["data_hex"]),
            timestamp_ms=int(body.get("timestamp_ms", 0)),
            metadata=dict(body.get("metadata", {})),
        )


class TransparencyLog:
    """Append-only Merkle-tree backed log of attestation digests."""

    def __init__(self, log_id: str = "default") -> None:
        self.log_id = log_id
        self._entries: list[LogEntry] = []
        self._leaf_hashes: list[bytes] = []

    # ------------------------------------------------------------------
    # mutation
    # ------------------------------------------------------------------

    def append(self, data: bytes, *, metadata: dict[str, Any] | None = None,
               timestamp_ms: int | None = None) -> LogEntry:
        if not isinstance(data, (bytes, bytearray)):
            raise TypeError("TransparencyLog.append requires bytes")
        ts = int(time.time() * 1000) if timestamp_ms is None else int(timestamp_ms)
        entry = LogEntry(
            index=len(self._entries),
            data=bytes(data),
            timestamp_ms=ts,
            metadata=dict(metadata or {}),
        )
        self._entries.append(entry)
        self._leaf_hashes.append(entry.leaf_hash())
        return entry

    # ------------------------------------------------------------------
    # introspection
    # ------------------------------------------------------------------

    @property
    def tree_size(self) -> int:
        return len(self._entries)

    def __len__(self) -> int:
        return len(self._entries)

    def entries(self) -> list[LogEntry]:
        return list(self._entries)

    def get(self, index: int) -> LogEntry:
        return self._entries[index]

    def root_hash(self) -> bytes:
        if not self._leaf_hashes:
            return _sha256(b"")
        return merkle_root(self._leaf_hashes)

    def root_hash_hex(self) -> str:
        return self.root_hash().hex()

    # ------------------------------------------------------------------
    # proofs
    # ------------------------------------------------------------------

    def inclusion_proof(self, index: int) -> list[bytes]:
        return inclusion_proof(self._leaf_hashes, index)

    def consistency_proof(self, old_size: int, new_size: int | None = None) -> list[bytes]:
        if new_size is None:
            new_size = self.tree_size
        return consistency_proof(self._leaf_hashes, old_size, new_size)

    # ------------------------------------------------------------------
    # signed tree head
    # ------------------------------------------------------------------

    def signed_tree_head(self, key: SignerKey | None = None,
                         timestamp_ms: int | None = None) -> SignedTreeHead:
        ts = int(time.time() * 1000) if timestamp_ms is None else int(timestamp_ms)
        sth = SignedTreeHead(
            log_id=self.log_id,
            tree_size=self.tree_size,
            root_hash_hex=self.root_hash_hex(),
            timestamp_ms=ts,
        )
        if key is not None:
            sth.sign(key)
        return sth

    # ------------------------------------------------------------------
    # persistence (JSONL — one entry per line, header line is metadata)
    # ------------------------------------------------------------------

    def save(self, path: str | os.PathLike) -> None:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        with p.open("w", encoding="utf-8") as fh:
            fh.write(json.dumps({"log_id": self.log_id,
                                 "version": 1,
                                 "tree_size": self.tree_size}) + "\n")
            for e in self._entries:
                fh.write(json.dumps(e.to_json(), separators=(",", ":")) + "\n")

    @classmethod
    def load(cls, path: str | os.PathLike) -> "TransparencyLog":
        p = Path(path)
        log: TransparencyLog | None = None
        with p.open("r", encoding="utf-8") as fh:
            for i, line in enumerate(fh):
                line = line.strip()
                if not line:
                    continue
                body = json.loads(line)
                if i == 0 and "log_id" in body and "data_hex" not in body:
                    log = cls(log_id=body.get("log_id", "default"))
                    continue
                if log is None:
                    log = cls(log_id="default")
                entry = LogEntry.from_json(body)
                # Trust the file's index ordering, recompute leaf hash.
                log._entries.append(entry)
                log._leaf_hashes.append(entry.leaf_hash())
        return log if log is not None else cls()


# ---------------------------------------------------------------------------
# AttestationReceipt — the producer→verifier hand-off
# ---------------------------------------------------------------------------


def attestation_digest(att: ProvenanceAttestation) -> bytes:
    """Stable bytes-identifier of an attestation for the log.

    We hash the canonical JSON of the *body+sig+chain* triple so two
    attestations with the same body but different signers produce two
    distinct log leaves (a legitimate cosignature is a separate
    auditable event).
    """
    payload = {
        "body": att.body(),
        "sig": att.sig,
        "chain": att.signature_chain,
    }
    return _canonical(payload)


@dataclass
class AttestationReceipt:
    """Hand-off receipt — small, verifier-friendly, JSON-serialisable."""

    log_id: str
    leaf_index: int
    leaf_hash_hex: str
    tree_size: int
    inclusion_proof_hex: list[str]
    sth: SignedTreeHead
    attestation_digest_hex: str

    def to_json(self) -> dict[str, Any]:
        return {
            "log_id": self.log_id,
            "leaf_index": self.leaf_index,
            "leaf_hash_hex": self.leaf_hash_hex,
            "tree_size": self.tree_size,
            "inclusion_proof_hex": list(self.inclusion_proof_hex),
            "sth": self.sth.to_json(),
            "attestation_digest_hex": self.attestation_digest_hex,
        }

    @classmethod
    def from_json(cls, body: dict[str, Any]) -> "AttestationReceipt":
        return cls(
            log_id=body["log_id"],
            leaf_index=int(body["leaf_index"]),
            leaf_hash_hex=body["leaf_hash_hex"],
            tree_size=int(body["tree_size"]),
            inclusion_proof_hex=list(body.get("inclusion_proof_hex", [])),
            sth=SignedTreeHead.from_json(body["sth"]),
            attestation_digest_hex=body["attestation_digest_hex"],
        )


def anchor_attestation(
    att: ProvenanceAttestation,
    log: TransparencyLog,
    *,
    key: SignerKey | None = None,
    metadata: dict[str, Any] | None = None,
    timestamp_ms: int | None = None,
) -> AttestationReceipt:
    """Append ``att`` to ``log`` and return a verifier-ready receipt.

    If ``key`` is supplied, the returned receipt's STH is signed with
    it. If not, the STH is included unsigned (the verifier must then
    obtain the trusted root some other way — typical when the log
    operator publishes the STH separately).
    """
    md = {"run_id": att.run_id, "response_hash": att.response_hash}
    if metadata:
        md.update(metadata)
    digest = attestation_digest(att)
    entry = log.append(digest, metadata=md, timestamp_ms=timestamp_ms)
    proof = log.inclusion_proof(entry.index)
    sth = log.signed_tree_head(key=key, timestamp_ms=timestamp_ms)
    return AttestationReceipt(
        log_id=log.log_id,
        leaf_index=entry.index,
        leaf_hash_hex=entry.leaf_hash().hex(),
        tree_size=log.tree_size,
        inclusion_proof_hex=[h.hex() for h in proof],
        sth=sth,
        attestation_digest_hex=hashlib.sha256(digest).hexdigest(),
    )


def verify_attestation_receipt(
    att: ProvenanceAttestation,
    receipt: AttestationReceipt,
    *,
    require_signed_sth: bool = True,
) -> bool:
    """Verify that ``att`` is committed at ``receipt.leaf_index`` in the log.

    Checks (all must pass):
      1. ``leaf_hash(attestation_digest(att)) == receipt.leaf_hash``
      2. RFC-6962 inclusion proof verifies against ``receipt.sth.root_hash``
      3. STH signature verifies (unless ``require_signed_sth=False``)
    """
    digest = attestation_digest(att)
    leaf = leaf_hash(digest)
    if leaf.hex() != receipt.leaf_hash_hex:
        return False
    if hashlib.sha256(digest).hexdigest() != receipt.attestation_digest_hex:
        return False
    try:
        proof = [bytes.fromhex(h) for h in receipt.inclusion_proof_hex]
        root = bytes.fromhex(receipt.sth.root_hash_hex)
    except ValueError:
        return False
    if not verify_inclusion(leaf, receipt.leaf_index, receipt.sth.tree_size, proof, root):
        return False
    if require_signed_sth:
        if not receipt.sth.sig:
            return False
        if not receipt.sth.verify():
            return False
    return True


# ---------------------------------------------------------------------------
# Multi-tenant attestation registry (m8 deliverable)
# ---------------------------------------------------------------------------


class MultiTenantTransparencyRegistry:
    """A namespace -> :class:`TransparencyLog` map with shared persistence.

    Each tenant gets its own RFC-6962 log so a tenant's auditor cannot
    learn anything about another tenant's traffic from inclusion
    proofs (cross-tenant unlinkability is a load-bearing requirement
    of the README's §"cross-tenant isolation" use case).
    """

    def __init__(self, root: str | os.PathLike | None = None) -> None:
        self._logs: dict[str, TransparencyLog] = {}
        self._root: Path | None = Path(root) if root is not None else None
        if self._root is not None:
            self._root.mkdir(parents=True, exist_ok=True)
            for f in sorted(self._root.glob("*.jsonl")):
                tenant = f.stem
                self._logs[tenant] = TransparencyLog.load(f)

    def tenants(self) -> list[str]:
        return sorted(self._logs)

    def log(self, tenant: str) -> TransparencyLog:
        if tenant not in self._logs:
            self._logs[tenant] = TransparencyLog(log_id=tenant)
        return self._logs[tenant]

    def anchor(
        self,
        tenant: str,
        att: ProvenanceAttestation,
        *,
        key: SignerKey | None = None,
        metadata: dict[str, Any] | None = None,
        timestamp_ms: int | None = None,
    ) -> AttestationReceipt:
        log = self.log(tenant)
        receipt = anchor_attestation(att, log, key=key, metadata=metadata,
                                     timestamp_ms=timestamp_ms)
        if self._root is not None:
            log.save(self._root / f"{tenant}.jsonl")
        return receipt

    def verify(self, tenant: str, att: ProvenanceAttestation,
               receipt: AttestationReceipt, **kwargs) -> bool:
        if receipt.log_id != tenant:
            return False
        return verify_attestation_receipt(att, receipt, **kwargs)

    def save(self) -> None:
        if self._root is None:
            raise RuntimeError("registry has no persistence root")
        for tenant, log in self._logs.items():
            log.save(self._root / f"{tenant}.jsonl")


# ---------------------------------------------------------------------------
# Convenience: derive a per-deployment STH for an in-memory log without keys
# (useful for benchmarks / tests where signing is overkill).
# ---------------------------------------------------------------------------


def unsigned_sth(log: TransparencyLog, timestamp_ms: int | None = None) -> SignedTreeHead:
    return log.signed_tree_head(key=None, timestamp_ms=timestamp_ms)


__all__ = [
    "MerkleTree",
    "leaf_hash",
    "node_hash",
    "merkle_root",
    "inclusion_proof",
    "consistency_proof",
    "verify_inclusion",
    "verify_consistency",
    "SignedTreeHead",
    "LogEntry",
    "TransparencyLog",
    "AttestationReceipt",
    "attestation_digest",
    "anchor_attestation",
    "verify_attestation_receipt",
    "MultiTenantTransparencyRegistry",
    "unsigned_sth",
]
