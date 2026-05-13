"""Sigstore Rekor transparency-log anchoring for :class:`ProvenanceAttestation`.

Anchors an attestation to the Sigstore Rekor append-only transparency
log (https://rekor.sigstore.dev).  The integration is gated behind
``--anchor sigstore`` on the CLI so that offline deployments are never
affected.

Entry format
------------
Attestations are submitted as ``hashedrekord`` v0.0.1 entries.  The
data hash is the SHA-256 of the attestation body canonical JSON.  The
signature is the first Ed25519 chain entry's raw bytes.  The public
key is the corresponding 32-byte Ed25519 key encoded as PEM
SubjectPublicKeyInfo (the standard format Rekor requires for Ed25519).

Offline / pure verification
---------------------------
:func:`verify_rekor_inclusion_math` checks a Rekor inclusion proof
using the RFC-6962 Merkle primitives in :mod:`flowwarden.transparency`.
This verifies only the *structural* correctness of the proof —
tree-root authenticity requires trusting the signed checkpoint or
contacting the Rekor log's own signed-tree-head endpoint.

Network
-------
:func:`anchor_to_rekor` and :class:`RekorClient` make HTTPS calls.
All callers are expected to guard with the ``online`` pytest marker
(or equivalent) in tests.  All HTTP calls carry a 10-second timeout.
"""
from __future__ import annotations

import base64
import hashlib
import json
import struct
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any

from .provenance.attestation import ProvenanceAttestation


REKOR_PUBLIC_URL = "https://rekor.sigstore.dev"
_API_VERSION = "0.0.1"
_KIND = "hashedrekord"
_DEFAULT_TIMEOUT = 10  # seconds


# ---------------------------------------------------------------------------
# Ed25519 SubjectPublicKeyInfo PEM helpers (pure, stdlib only)
# ---------------------------------------------------------------------------

# DER prefix for an Ed25519 SubjectPublicKeyInfo (RFC 8410)
# SEQUENCE { SEQUENCE { OID 1.3.101.112 (id-EdDSA / Ed25519) } BIT STRING }
# 30 2a 30 05 06 03 2b 65 70 03 21 00 <32-byte-key>
_ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b657003210000")[:12]
_ED25519_SPKI_FIXED = bytes.fromhex("302a300506032b6570032100")


def _ed25519_pub_to_pem_b64(pub: bytes) -> str:
    """Encode a 32-byte Ed25519 public key as base64(SubjectPublicKeyInfo DER).

    The PEM content is base64-encoded DER — this is what Rekor expects in the
    ``publicKey.content`` field (not the PEM file with header/footer).
    """
    if len(pub) != 32:
        raise ValueError("Ed25519 public key must be 32 bytes")
    der = _ED25519_SPKI_FIXED + pub
    return base64.b64encode(der).decode("ascii")


def _pem_b64_to_ed25519_pub(pem_b64: str) -> bytes:
    """Reverse of :func:`_ed25519_pub_to_pem_b64`."""
    der = base64.b64decode(pem_b64)
    if not der.startswith(_ED25519_SPKI_FIXED):
        raise ValueError("DER is not an Ed25519 SubjectPublicKeyInfo")
    pub = der[len(_ED25519_SPKI_FIXED):]
    if len(pub) != 32:
        raise ValueError("Ed25519 public key must be 32 bytes")
    return pub


# ---------------------------------------------------------------------------
# Wire-format dataclasses
# ---------------------------------------------------------------------------


@dataclass
class RekorInclusionProof:
    """Rekor inclusion proof for a single log entry.

    See https://docs.sigstore.dev/logging/overview/ for field semantics.
    """

    checkpoint: str
    hashes: list[str]   # hex-encoded SHA-256 sibling hashes
    log_index: int
    root_hash: str      # hex-encoded root
    tree_size: int

    def to_json(self) -> dict[str, Any]:
        return {
            "checkpoint": self.checkpoint,
            "hashes": list(self.hashes),
            "logIndex": self.log_index,
            "rootHash": self.root_hash,
            "treeSize": self.tree_size,
        }

    @classmethod
    def from_json(cls, body: dict[str, Any]) -> "RekorInclusionProof":
        return cls(
            checkpoint=body.get("checkpoint", ""),
            hashes=list(body.get("hashes", [])),
            log_index=int(body.get("logIndex", 0)),
            root_hash=body.get("rootHash", ""),
            tree_size=int(body.get("treeSize", 0)),
        )


@dataclass
class RekorLogEntry:
    """A Rekor log entry as returned by the entries API.

    Fields mirror the Rekor API response schema (apiVersion 0.0.1).
    """

    uuid: str
    body: str           # base64-encoded JSON body (the hashedrekord spec)
    integrated_time: int
    log_id: str
    log_index: int
    inclusion_proof: RekorInclusionProof | None = None

    def decoded_body(self) -> dict[str, Any]:
        """Decode the base64 ``body`` to the hashedrekord spec dict."""
        return json.loads(base64.b64decode(self.body))

    def to_json(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "uuid": self.uuid,
            "body": self.body,
            "integratedTime": self.integrated_time,
            "logID": self.log_id,
            "logIndex": self.log_index,
        }
        if self.inclusion_proof is not None:
            out["verification"] = {
                "inclusionProof": self.inclusion_proof.to_json()
            }
        return out

    @classmethod
    def from_json(cls, body: dict[str, Any]) -> "RekorLogEntry":
        entry = cls(
            uuid=body.get("uuid", ""),
            body=body.get("body", ""),
            integrated_time=int(body.get("integratedTime", 0)),
            log_id=body.get("logID", ""),
            log_index=int(body.get("logIndex", 0)),
        )
        v = body.get("verification", {})
        if v and "inclusionProof" in v:
            entry.inclusion_proof = RekorInclusionProof.from_json(
                v["inclusionProof"]
            )
        return entry


# ---------------------------------------------------------------------------
# Pure formatting helper (no network)
# ---------------------------------------------------------------------------


def _canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def format_hashedrekord_entry(
    att: ProvenanceAttestation,
    sig_bytes: bytes,
    pub_key_pem_b64: str,
) -> dict[str, Any]:
    """Build a Rekor hashedrekord v0.0.1 entry spec dict (no network).

    Parameters
    ----------
    att:
        The attestation whose canonical body will be hashed.
    sig_bytes:
        The raw Ed25519 signature bytes (64 bytes).
    pub_key_pem_b64:
        The signer's public key as ``base64(SubjectPublicKeyInfo DER)``.
        Use :func:`_ed25519_pub_to_pem_b64` to produce this from a raw
        32-byte Ed25519 public key.

    Returns
    -------
    dict
        The entry spec ready to POST to
        ``POST /api/v1/log/entries`` (as ``{"body": base64(json(spec))}``)
        or to inspect offline.
    """
    body_hash = hashlib.sha256(_canonical(att.body())).hexdigest()
    spec: dict[str, Any] = {
        "kind": _KIND,
        "apiVersion": _API_VERSION,
        "spec": {
            "signature": {
                "content": base64.b64encode(sig_bytes).decode("ascii"),
                "publicKey": {
                    "content": pub_key_pem_b64,
                },
            },
            "data": {
                "hash": {
                    "algorithm": "sha256",
                    "value": body_hash,
                },
            },
        },
    }
    return spec


def verify_rekor_inclusion_math(entry: RekorLogEntry) -> bool:
    """Structurally verify a Rekor inclusion proof (pure, no network).

    This checks only that the sibling-hash path in the inclusion proof
    leads to the claimed ``rootHash`` for the given leaf.  It does NOT
    verify that the root is authentic Rekor output — for that you need
    to either:

    * Trust the signed STH returned by the log server, or
    * Contact the Rekor log's ``/api/v1/log`` endpoint to fetch the
      current signed tree head.

    Returns ``True`` if the Merkle math is consistent, ``False``
    otherwise.  Returns ``False`` if the entry has no inclusion proof.
    """
    if entry.inclusion_proof is None:
        return False
    proof = entry.inclusion_proof
    if not proof.hashes and proof.tree_size != 1:
        # An empty proof is valid only for a single-element tree.
        return proof.log_index == 0 and proof.tree_size == 1

    # Compute the leaf hash of the raw body bytes.
    leaf_data = base64.b64decode(entry.body)
    from .transparency import leaf_hash as _leaf_hash

    leaf = _leaf_hash(leaf_data)

    # Walk the path.
    from .transparency import node_hash as _node_hash

    idx = proof.log_index
    size = proof.tree_size
    current = leaf
    for sibling_hex in proof.hashes:
        sibling = bytes.fromhex(sibling_hex)
        if size == 0:
            return False
        if idx % 2 == 1 or idx == size - 1:
            current = _node_hash(sibling, current)
        else:
            current = _node_hash(current, sibling)
        idx >>= 1
        size = (size + 1) >> 1

    return current.hex() == proof.root_hash


# ---------------------------------------------------------------------------
# Rekor HTTP client (network — tests must be @pytest.mark.online)
# ---------------------------------------------------------------------------


class RekorClient:
    """Minimal Sigstore Rekor HTTP client.

    All methods make HTTPS requests to a Rekor instance.  Do **not**
    call from tests that are not marked ``@pytest.mark.online``.
    """

    def __init__(
        self,
        rekor_url: str = REKOR_PUBLIC_URL,
        timeout: int = _DEFAULT_TIMEOUT,
    ) -> None:
        self.rekor_url = rekor_url.rstrip("/")
        self.timeout = timeout

    def submit(self, entry_spec: dict[str, Any]) -> RekorLogEntry:
        """POST an entry to Rekor.

        Parameters
        ----------
        entry_spec:
            Dict produced by :func:`format_hashedrekord_entry`.

        Returns
        -------
        RekorLogEntry
            The created log entry (includes inclusion proof and UUID).

        Raises
        ------
        urllib.error.HTTPError
            On non-2xx response.
        """
        payload = json.dumps({
            "proposedEntry": base64.b64encode(
                json.dumps(entry_spec).encode("utf-8")
            ).decode("ascii"),
        }).encode("utf-8")
        req = urllib.request.Request(
            url=f"{self.rekor_url}/api/v1/log/entries",
            data=payload,
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            body = json.loads(resp.read())

        # Rekor returns a dict keyed by UUID.
        if not body:
            raise ValueError("Rekor returned an empty response")
        uuid, entry_data = next(iter(body.items()))
        entry_data["uuid"] = uuid
        return RekorLogEntry.from_json(entry_data)

    def get_entry(self, uuid: str) -> RekorLogEntry:
        """Fetch a log entry by UUID."""
        url = f"{self.rekor_url}/api/v1/log/entries/{uuid}"
        req = urllib.request.Request(
            url=url,
            headers={"Accept": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            body = json.loads(resp.read())
        if not body:
            raise ValueError("Rekor returned an empty response")
        _, entry_data = next(iter(body.items()))
        entry_data["uuid"] = uuid
        return RekorLogEntry.from_json(entry_data)


# ---------------------------------------------------------------------------
# High-level helper
# ---------------------------------------------------------------------------


def anchor_to_rekor(
    att: ProvenanceAttestation,
    signing_key: "flowwarden.provenance.signing.SignerKey",  # type: ignore[name-defined]
    rekor_url: str = REKOR_PUBLIC_URL,
    timeout: int = _DEFAULT_TIMEOUT,
) -> RekorLogEntry:
    """Sign ``att`` and anchor it to Rekor (network).

    The attestation must already carry at least one Ed25519 chain entry;
    if not, one is added using ``signing_key`` before anchoring.

    The ``RekorLogEntry`` is also appended to
    ``att.transparency_anchors`` so it persists with the attestation JSON.

    Parameters
    ----------
    att:
        The :class:`ProvenanceAttestation` to anchor.
    signing_key:
        The :class:`~flowwarden.provenance.signing.SignerKey` that signs
        the entry.
    rekor_url:
        Rekor API base URL (default: Sigstore public log).
    timeout:
        HTTP request timeout in seconds.

    Returns
    -------
    RekorLogEntry
        The Rekor entry, including the inclusion proof.
    """
    from .provenance import ed25519 as _ed25519

    # Ensure the attestation has at least one Ed25519 chain entry.
    if not att.signature_chain:
        att.add_ed25519_signature(signing_key)

    # Sign the canonical attestation body with the Ed25519 key.
    body_bytes = _canonical(att.body())
    sig_bytes = _ed25519.sign(body_bytes, signing_key.seed)
    pub_pem_b64 = _ed25519_pub_to_pem_b64(signing_key.public)

    entry_spec = format_hashedrekord_entry(att, sig_bytes, pub_pem_b64)
    client = RekorClient(rekor_url=rekor_url, timeout=timeout)
    log_entry = client.submit(entry_spec)

    # Persist the anchor in the attestation.
    att.transparency_anchors.append({
        "kind": "sigstore_rekor",
        "rekor_url": rekor_url,
        "log_entry": log_entry.to_json(),
        "data_hash": hashlib.sha256(body_bytes).hexdigest(),
    })
    return log_entry


def verify_rekor_anchor(att: ProvenanceAttestation) -> bool:
    """Offline verification of any Sigstore Rekor anchors in ``att``.

    Checks that:
    1. The stored ``data_hash`` matches the canonical attestation body.
    2. The inclusion proof Merkle math is consistent.

    Does NOT verify the Rekor log's signed tree head (that requires a
    network call to the log or trusting a pre-fetched STH).

    Returns ``True`` only if every anchor passes both checks.
    Returns ``False`` if there are no Rekor anchors.
    """
    anchors = [
        a for a in att.transparency_anchors
        if a.get("kind") == "sigstore_rekor"
    ]
    if not anchors:
        return False
    body_bytes = _canonical(att.body())
    actual_hash = hashlib.sha256(body_bytes).hexdigest()
    for anchor in anchors:
        if anchor.get("data_hash") != actual_hash:
            return False
        entry_json = anchor.get("log_entry", {})
        entry = RekorLogEntry.from_json(entry_json)
        if not verify_rekor_inclusion_math(entry):
            return False
    return True


__all__ = [
    "REKOR_PUBLIC_URL",
    "RekorInclusionProof",
    "RekorLogEntry",
    "RekorClient",
    "format_hashedrekord_entry",
    "verify_rekor_inclusion_math",
    "anchor_to_rekor",
    "verify_rekor_anchor",
    "_ed25519_pub_to_pem_b64",
    "_pem_b64_to_ed25519_pub",
]
