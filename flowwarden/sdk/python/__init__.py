"""``flowwarden_verify`` — minimal verify-only SDK.

Zero non-stdlib dependencies.  Suitable for embedding in downstream
services that only need to **verify** flowwarden attestations without
importing the full flowwarden stack.

Public API:

    >>> from flowwarden.sdk.python import verify_hmac, verify_ed25519, load_attestation
    >>> att = load_attestation(json_body)
    >>> ok  = verify_hmac(att, secret_bytes)
    >>> ok  = verify_ed25519(att)

The attestation dict format is the same as the one produced by
``flowwarden attest`` — a JSON object with at minimum::

    {
      "run_id": "...",
      "response_hash": "...",
      "provenance_graph_hash": "...",
      "label_inheritance": [...],
      "policy_version": "...",
      "policy_decisions": [...],
      "signer": "...",
      "sig": "hmac-sha256:<hex>",
      "schema": "fw-ifc/v0.1/provenance-attestation",
      "signature_chain": [...]
    }
"""
from __future__ import annotations

import hashlib
import hmac as _hmac
import json
from pathlib import Path
from typing import Any


__all__ = [
    "Attestation",
    "load_attestation",
    "verify_hmac",
    "verify_ed25519",
    "verify_attestation",
    "list_verifiable_claims",
]


# ---------------------------------------------------------------------------
# Attestation data-class (stdlib-only, no dataclass dependency on Python < 3.7)
# ---------------------------------------------------------------------------


class Attestation:
    """Minimal read-only view of a flowwarden provenance attestation.

    Attributes mirror the JSON keys produced by ``flowwarden attest``
    and the :class:`flowwarden.provenance.attestation.ProvenanceAttestation`
    dataclass.
    """

    __slots__ = (
        "run_id",
        "response_hash",
        "provenance_graph_hash",
        "label_inheritance",
        "policy_version",
        "policy_decisions",
        "signer",
        "sig",
        "schema",
        "signature_chain",
        "sidechannel_calibration",
        "label_coverage",
        "transparency_anchors",
        "hybrid_signatures",
    )

    def __init__(self, body: dict[str, Any]) -> None:
        self.run_id: str = body.get("run_id", "")
        self.response_hash: str = body.get("response_hash", "")
        self.provenance_graph_hash: str = body.get("provenance_graph_hash", "")
        self.label_inheritance: list = list(body.get("label_inheritance", []))
        self.policy_version: str = body.get("policy_version", "")
        self.policy_decisions: list = list(body.get("policy_decisions", []))
        self.signer: str = body.get("signer", "")
        self.sig: str = body.get("sig", "")
        self.schema: str = body.get("schema", "")
        self.signature_chain: list = list(body.get("signature_chain", []))
        self.sidechannel_calibration: dict = dict(body.get("sidechannel_calibration", {}))
        self.label_coverage: Any = body.get("label_coverage")
        self.transparency_anchors: list = list(body.get("transparency_anchors", []))
        self.hybrid_signatures: list = list(body.get("hybrid_signatures", []))

    def body(self) -> dict[str, Any]:
        """Return the canonical attestation body dict (fields signed by HMAC)."""
        return {
            "run_id": self.run_id,
            "response_hash": self.response_hash,
            "provenance_graph_hash": self.provenance_graph_hash,
            "label_inheritance": self.label_inheritance,
            "policy_version": self.policy_version,
            "policy_decisions": self.policy_decisions,
            "signer": self.signer,
            "schema": self.schema,
        }

    def chain_signers(self) -> list[str]:
        """Return the list of Ed25519 signer identifiers in the signature chain."""
        return [link.get("signer", "") for link in self.signature_chain if isinstance(link, dict)]

    def to_json(self) -> dict[str, Any]:
        """Return the full attestation as a JSON-serialisable dict."""
        return {
            "run_id": self.run_id,
            "response_hash": self.response_hash,
            "provenance_graph_hash": self.provenance_graph_hash,
            "label_inheritance": self.label_inheritance,
            "policy_version": self.policy_version,
            "policy_decisions": self.policy_decisions,
            "signer": self.signer,
            "sig": self.sig,
            "schema": self.schema,
            "signature_chain": self.signature_chain,
            "sidechannel_calibration": self.sidechannel_calibration,
            "label_coverage": self.label_coverage,
            "transparency_anchors": self.transparency_anchors,
            "hybrid_signatures": self.hybrid_signatures,
        }


# ---------------------------------------------------------------------------
# Loaders
# ---------------------------------------------------------------------------


def load_attestation(source: str | bytes | dict[str, Any] | Path) -> Attestation:
    """Load an :class:`Attestation` from various source formats.

    Args:
        source: One of:
            - a ``dict`` (already parsed JSON),
            - a ``str`` or ``bytes`` containing JSON text,
            - a :class:`pathlib.Path` pointing to a JSON file.

    Returns:
        An :class:`Attestation` instance.

    Raises:
        ValueError: if *source* is not a recognised type.
        json.JSONDecodeError: if JSON parsing fails.
    """
    if isinstance(source, Path):
        body = json.loads(source.read_text(encoding="utf-8"))
    elif isinstance(source, (str, bytes)):
        body = json.loads(source)
    elif isinstance(source, dict):
        body = source
    else:
        raise ValueError(f"unsupported source type: {type(source)!r}")
    return Attestation(body)


# ---------------------------------------------------------------------------
# Claim enumeration
# ---------------------------------------------------------------------------


def list_verifiable_claims(attestation: "Attestation") -> list[str]:
    """Return the list of body keys covered by the attestation's signature chain.

    A "verifiable claim" is any key present in the canonical body dict
    (the same dict hashed by HMAC or signed by Ed25519).  When a
    ``signature_chain`` is present, these keys are the ones guaranteed to
    have been observed and signed by each link in the chain.

    Args:
        attestation: An :class:`Attestation` instance (or any object with a
                     ``.body()`` method that returns the signed body dict).

    Returns:
        A sorted list of claim key names (strings) covered by the chain.
    """
    return sorted(attestation.body().keys())


# ---------------------------------------------------------------------------
# HMAC verification
# ---------------------------------------------------------------------------


def _canonical_json(body: dict[str, Any]) -> bytes:
    """Produce a deterministic JSON representation for signing."""
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode()


def verify_hmac(att: Attestation, secret: bytes) -> bool:
    """Verify the HMAC-SHA-256 signature of *att* using *secret*.

    Args:
        att:    The attestation to verify.
        secret: The HMAC secret used when the attestation was produced.

    Returns:
        ``True`` if the signature is valid, ``False`` otherwise.
    """
    if not att.sig.startswith("hmac-sha256:"):
        return False
    expected = _hmac.new(secret, _canonical_json(att.body()), hashlib.sha256).hexdigest()
    return _hmac.compare_digest(expected, att.sig.split(":", 1)[1])


# ---------------------------------------------------------------------------
# Ed25519 verification (pure-stdlib port of RFC 8032 §5.1)
# ---------------------------------------------------------------------------

# These module-level constants are computed once.
_p25519 = 2**255 - 19
_l25519 = 2**252 + 27742317777372353535851937790883648493
_d25519 = -121665 * pow(121666, _p25519 - 2, _p25519) % _p25519
_I25519 = pow(2, (_p25519 - 1) // 4, _p25519)
_By25519 = 4 * pow(5, _p25519 - 2, _p25519) % _p25519


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * pow(_d25519 * y * y + 1, _p25519 - 2, _p25519)
    x = pow(xx, (_p25519 + 3) // 8, _p25519)
    if (x * x - xx) % _p25519 != 0:
        x = (x * _I25519) % _p25519
    if x % 2 != 0:
        x = _p25519 - x
    return x


_Bx25519 = _xrecover(_By25519)
_B25519 = (_Bx25519 % _p25519, _By25519 % _p25519, 1, (_Bx25519 * _By25519) % _p25519)
_IDENT25519 = (0, 1, 1, 0)


def _ed_add(P: tuple, Q: tuple) -> tuple:
    x1, y1, z1, t1 = P
    x2, y2, z2, t2 = Q
    a = (y1 - x1) * (y2 - x2) % _p25519
    b = (y1 + x1) * (y2 + x2) % _p25519
    c = t1 * 2 * _d25519 * t2 % _p25519
    dd = z1 * 2 * z2 % _p25519
    e = b - a
    f = dd - c
    g = dd + c
    h = b + a
    return e * f % _p25519, g * h % _p25519, f * g % _p25519, e * h % _p25519


def _scalar_mult(P: tuple, e: int) -> tuple:
    if e == 0:
        return _IDENT25519
    Q = _scalar_mult(P, e // 2)
    Q = _ed_add(Q, Q)
    if e & 1:
        Q = _ed_add(Q, P)
    return Q


def _point_compress(P: tuple) -> bytes:
    x, y, z, _t = P
    zinv = pow(z, _p25519 - 2, _p25519)
    x = x * zinv % _p25519
    y = y * zinv % _p25519
    return int.to_bytes(y | ((x & 1) << 255), 32, "little")


def _point_decompress(s: bytes) -> tuple | None:
    if len(s) != 32:
        return None
    y = int.from_bytes(s, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _xrecover(y)
    if x == 0 and sign:
        return None
    if (x & 1) != sign:
        x = _p25519 - x
    return x, y, 1, x * y % _p25519


def _ed25519_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Ed25519 signature verification.

    Tries to import the flowwarden pure-Python Ed25519 module first (available
    when the full flowwarden package is installed), then falls back to the
    bundled pure-stdlib implementation.
    """
    try:
        from flowwarden.provenance import ed25519 as _fw_ed25519  # type: ignore[import]
        return _fw_ed25519.verify(message, signature, public_key)
    except ImportError:
        return _ed25519_verify_stdlib(public_key, message, signature)


def _ed25519_verify_stdlib(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Pure-Python Ed25519 signature verification (RFC 8032 §5.1)."""
    if len(public_key) != 32 or len(signature) != 64:
        return False
    A = _point_decompress(public_key)
    if A is None:
        return False
    R_bytes = signature[:32]
    R = _point_decompress(R_bytes)
    if R is None:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= _l25519:
        return False
    h_bytes = hashlib.sha512(R_bytes + public_key + message).digest()
    h = int.from_bytes(h_bytes, "little") % _l25519
    check = _point_compress(_ed_add(_scalar_mult(_B25519, s), _scalar_mult(A, _p25519 - h)))
    return check == R_bytes


def _b58decode_sdk(s: str) -> bytes:
    """Minimal base58 decoder (no external dependency)."""
    _ALPHA = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    n = 0
    for ch in s:
        n = n * 58 + _ALPHA.index(ch)
    # Count only LEADING '1' characters (each represents a leading \x00 byte)
    pad = 0
    for ch in s:
        if ch == "1":
            pad += 1
        else:
            break
    body = n.to_bytes((n.bit_length() + 7) // 8, "big") if n > 0 else b""
    return b"\x00" * pad + body


_ED25519_MULTICODEC = b"\xed\x01"


def _pubkey_from_did_key(did: str) -> bytes:
    """Decode a ``did:key:z…`` string to a 32-byte Ed25519 public key."""
    if not did.startswith("did:key:z"):
        raise ValueError(f"not a did:key Ed25519 identifier: {did!r}")
    body = _b58decode_sdk(did[len("did:key:z"):])
    if not body.startswith(_ED25519_MULTICODEC):
        raise ValueError("not an Ed25519 did:key")
    pub = body[len(_ED25519_MULTICODEC):]
    if len(pub) != 32:
        raise ValueError("decoded pubkey is not 32 bytes")
    return pub


def _chain_payload(body: dict[str, Any], prior: list[dict[str, Any]]) -> bytes:
    """Canonical bytes for chain entry ``len(prior)``."""
    return json.dumps({"body": body, "chain": prior}, sort_keys=True, separators=(",", ":")).encode("utf-8")


def verify_ed25519(att: Attestation) -> bool:
    """Verify all Ed25519 links in the signature chain.

    Supports the flowwarden chain format:
    - ``alg``: ``"ed25519"``
    - ``signer``: ``"did:key:z..."`` multibase-encoded Ed25519 public key
    - ``sig``: ``"ed25519:<hex>"`` signature
    - ``prev``: prior chain link's ``sig`` (or ``None`` for the first link)

    Args:
        att: The attestation whose Ed25519 chain to verify.

    Returns:
        ``True`` if the chain is non-empty and every link verifies,
        ``False`` otherwise (including when the chain is empty).
    """
    chain = att.signature_chain
    if not chain:
        return False
    prior: list[dict[str, Any]] = []
    body = att.body()
    for entry in chain:
        if not isinstance(entry, dict):
            return False
        if entry.get("alg") != "ed25519":
            return False
        sig_str = entry.get("sig", "")
        if not sig_str.startswith("ed25519:"):
            return False
        try:
            sig_bytes = bytes.fromhex(sig_str.split(":", 1)[1])
        except ValueError:
            return False
        try:
            pub = _pubkey_from_did_key(entry.get("signer", ""))
        except (ValueError, IndexError):
            return False
        prev_field = entry.get("prev")
        expected_prev = prior[-1]["sig"] if prior else None
        if prev_field != expected_prev:
            return False
        payload = _chain_payload(body, prior)
        if not _ed25519_verify(pub, payload, sig_bytes):
            return False
        prior.append(entry)
    return True


def verify_attestation(att: Attestation, secret: bytes | None = None) -> bool:
    """Verify an attestation using HMAC or Ed25519, auto-detecting the algorithm.

    When *secret* is provided, HMAC-SHA-256 is used.  When the chain is
    non-empty (Ed25519), the chain is verified instead.

    Args:
        att:    The attestation to verify.
        secret: Optional HMAC secret.  Required for HMAC-only attestations.

    Returns:
        ``True`` if the attestation verifies, ``False`` otherwise.
    """
    if att.signature_chain:
        return verify_ed25519(att)
    if secret is not None:
        return verify_hmac(att, secret)
    return False
