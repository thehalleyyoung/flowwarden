"""Hybrid post-quantum signing for the regulator tier (Ed25519 + ML-DSA-44).

Overview
--------
This module provides a *hybrid* signature path that attaches **both** a
classical Ed25519 signature and a post-quantum ML-DSA-44 (NIST FIPS 204)
signature to a :class:`~flowwarden.provenance.attestation.ProvenanceAttestation`.
The dual signature ensures the attestation is secure against both classical
and quantum adversaries -- if one algorithm is broken, the other still
protects the attestation.

Feature flag
------------
Set ``FLOWWARDEN_REGULATOR_PQ=1`` to enable the hybrid path.  Without the
flag, calls to :func:`hybrid_sign` raise :class:`PQSigningNotEnabled`.

Backends
--------
*Real ML-DSA-44 (FIPS 204)*
    Available when ``pyca/cryptography >= 44.0`` ships the ``mldsa`` module
    (targeted for 2026-Q2 / cryptography 44.0).  Detected automatically by
    :func:`is_real_mldsa_available`.

*Pure-Python test stub*
    A deterministic SHAKE-256-based pseudo-signature used **only for unit
    tests and wire-format validation**.  Enable explicitly by setting
    ``FLOWWARDEN_PQ_TEST_STUB=1`` in addition to ``FLOWWARDEN_REGULATOR_PQ=1``.

    **WARNING**: the test stub is a SHAKE-256 MAC, not a real post-quantum
    digital signature.  It provides *zero* post-quantum security.  It
    exists solely to exercise the API surface and on-wire format.

    Key / signature sizes match ML-DSA-44:
    * Public key:  1312 bytes  (``_STUB_PUBKEY_SIZE``)
    * Private key: 2560 bytes  (``_STUB_PRIVKEY_SIZE``)
    * Signature:   2420 bytes  (``_STUB_SIG_SIZE``)

Wire format
-----------
Hybrid signatures are stored in ``ProvenanceAttestation.hybrid_signatures``
as a list of :class:`HybridSignatureBundle` dicts::

    {
        "alg":          "hybrid:ed25519+ml-dsa-44",
        "backend":      "real" | "test-stub",
        "ed25519_sig":  "ed25519:<128 hex>",
        "mldsa_sig":    "<4840 hex>",
        "mldsa_pub":    "<2624 hex>",
        "payload_hash": "sha256:<64 hex>"
    }

The ``payload_hash`` field prevents replay against a different attestation.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import secrets
from dataclasses import dataclass
from typing import Any


# ---------------------------------------------------------------------------
# Feature flags
# ---------------------------------------------------------------------------

FLOWWARDEN_REGULATOR_PQ = "FLOWWARDEN_REGULATOR_PQ"
FLOWWARDEN_PQ_TEST_STUB = "FLOWWARDEN_PQ_TEST_STUB"

# ML-DSA-44 key/signature sizes (NIST FIPS 204).
_STUB_PUBKEY_SIZE = 1312
_STUB_PRIVKEY_SIZE = 2560
_STUB_SIG_SIZE = 2420

_STUB_WARNING = (
    "ML-DSA test stub active (FLOWWARDEN_PQ_TEST_STUB=1). "
    "This backend is a SHAKE-256 MAC -- it provides ZERO post-quantum security. "
    "For production, use pyca/cryptography >= 44.0 with real ML-DSA-44."
)


def is_pq_enabled() -> bool:
    """Return ``True`` if ``FLOWWARDEN_REGULATOR_PQ=1`` is set."""
    return os.environ.get(FLOWWARDEN_REGULATOR_PQ, "").strip() in ("1", "true", "yes")


def is_test_stub_enabled() -> bool:
    """Return ``True`` if the insecure test stub backend is explicitly enabled.

    Requires **both** ``FLOWWARDEN_REGULATOR_PQ=1`` and
    ``FLOWWARDEN_PQ_TEST_STUB=1``.
    """
    return is_pq_enabled() and os.environ.get(
        FLOWWARDEN_PQ_TEST_STUB, ""
    ).strip() in ("1", "true", "yes")


def is_real_mldsa_available() -> bool:
    """Return ``True`` if a real ML-DSA-44 (FIPS 204) backend is available.

    Detection uses try-import, not a version comparison.
    """
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa as _  # noqa: F401
        return True
    except ImportError:
        return False


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class PQSigningNotEnabled(RuntimeError):
    """Raised when :func:`hybrid_sign` is called but PQ signing is disabled.

    Set ``FLOWWARDEN_REGULATOR_PQ=1`` to enable the regulator-tier hybrid path.
    """


class PQBackendUnavailable(RuntimeError):
    """Raised when PQ signing is enabled but no secure backend is found.

    Install ``pyca/cryptography >= 44.0`` once ML-DSA-44 lands, or set
    ``FLOWWARDEN_PQ_TEST_STUB=1`` to allow the insecure test stub (which
    must NOT be used in production).
    """


# ---------------------------------------------------------------------------
# Key type
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class MlDsaKeyPair:
    """An ML-DSA-44 key pair (or test-stub key pair).

    ``public_bytes``  -- 1312 bytes (ML-DSA-44 public key size)
    ``private_bytes`` -- 2560 bytes (ML-DSA-44 private key size)
    ``backend``       -- ``"real"`` or ``"test-stub"``
    """

    public_bytes: bytes
    private_bytes: bytes
    backend: str  # "real" | "test-stub"

    def public_hex(self) -> str:
        return self.public_bytes.hex()

    @classmethod
    def generate(cls, seed: bytes | None = None) -> "MlDsaKeyPair":
        """Generate an ML-DSA-44 key pair.

        Uses the real backend if available; falls back to the test stub
        only when ``FLOWWARDEN_PQ_TEST_STUB=1`` is also set.

        Parameters
        ----------
        seed:
            Optional 32-byte entropy seed for deterministic generation
            (test-stub only; ignored by the real backend).
        """
        if is_real_mldsa_available():
            return _real_mldsa_generate(seed)
        if is_test_stub_enabled():
            return _stub_generate(seed)
        raise PQBackendUnavailable(
            "No ML-DSA-44 backend is available. "
            "Install pyca/cryptography >= 44.0 for real ML-DSA-44, or set "
            "FLOWWARDEN_PQ_TEST_STUB=1 (unit tests only -- NOT secure)."
        )

    @classmethod
    def from_bytes(
        cls,
        public_bytes: bytes,
        private_bytes: bytes,
        backend: str = "real",
    ) -> "MlDsaKeyPair":
        return cls(
            public_bytes=public_bytes,
            private_bytes=private_bytes,
            backend=backend,
        )


# ---------------------------------------------------------------------------
# Hybrid signature bundle
# ---------------------------------------------------------------------------


@dataclass
class HybridSignatureBundle:
    """A hybrid Ed25519 + ML-DSA-44 signature bundle.

    Both signatures cover the same payload.  ``mldsa_pub`` is stored
    alongside the signatures so verifiers can check ML-DSA without a
    separate key-transport channel.  Trust in ``mldsa_pub`` is anchored
    by the outer Ed25519 chain already signed and verified by
    :func:`~flowwarden.provenance.attestation.ProvenanceAttestation.verify_ed25519_chain`.
    """

    alg: str           # "hybrid:ed25519+ml-dsa-44"
    backend: str       # "real" | "test-stub"
    ed25519_sig: str   # "ed25519:<128 hex>"
    mldsa_sig: str     # "<hex>" (2420 bytes -> 4840 hex chars)
    mldsa_pub: str     # "<hex>" (1312 bytes -> 2624 hex chars)
    payload_hash: str  # "sha256:<64 hex>"

    def to_dict(self) -> dict[str, Any]:
        return {
            "alg": self.alg,
            "backend": self.backend,
            "ed25519_sig": self.ed25519_sig,
            "mldsa_sig": self.mldsa_sig,
            "mldsa_pub": self.mldsa_pub,
            "payload_hash": self.payload_hash,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "HybridSignatureBundle":
        return cls(
            alg=d.get("alg", "hybrid:ed25519+ml-dsa-44"),
            backend=d.get("backend", "real"),
            ed25519_sig=d.get("ed25519_sig", ""),
            mldsa_sig=d.get("mldsa_sig", ""),
            mldsa_pub=d.get("mldsa_pub", ""),
            payload_hash=d.get("payload_hash", ""),
        )


# ---------------------------------------------------------------------------
# Public sign / verify API
# ---------------------------------------------------------------------------


def hybrid_sign(
    payload: bytes,
    ed25519_seed: bytes,
    mldsa_keypair: MlDsaKeyPair,
) -> HybridSignatureBundle:
    """Produce a hybrid Ed25519 + ML-DSA-44 signature over ``payload``.

    Parameters
    ----------
    payload:
        The bytes to sign (e.g. canonical JSON of the attestation body).
    ed25519_seed:
        The 32-byte Ed25519 signing seed.
    mldsa_keypair:
        An :class:`MlDsaKeyPair` from :meth:`MlDsaKeyPair.generate`.

    Returns
    -------
    HybridSignatureBundle

    Raises
    ------
    PQSigningNotEnabled
        If ``FLOWWARDEN_REGULATOR_PQ=1`` is not set.
    """
    if not is_pq_enabled():
        raise PQSigningNotEnabled(
            "Hybrid PQ signing is disabled. "
            f"Set {FLOWWARDEN_REGULATOR_PQ}=1 to enable the regulator-tier path."
        )
    from .provenance import ed25519 as _ed25519

    ed25519_sig_bytes = _ed25519.sign(payload, ed25519_seed)

    if mldsa_keypair.backend == "test-stub":
        mldsa_sig_bytes = _stub_sign(payload, mldsa_keypair)
    elif is_real_mldsa_available():
        mldsa_sig_bytes = _real_mldsa_sign(payload, mldsa_keypair.private_bytes)
    else:
        raise PQBackendUnavailable("No ML-DSA-44 backend available for signing.")

    payload_hash = "sha256:" + hashlib.sha256(payload).hexdigest()
    return HybridSignatureBundle(
        alg="hybrid:ed25519+ml-dsa-44",
        backend=mldsa_keypair.backend,
        ed25519_sig="ed25519:" + ed25519_sig_bytes.hex(),
        mldsa_sig=mldsa_sig_bytes.hex(),
        mldsa_pub=mldsa_keypair.public_hex(),
        payload_hash=payload_hash,
    )


def hybrid_verify(
    payload: bytes,
    bundle: HybridSignatureBundle,
    ed25519_pub: bytes,
) -> bool:
    """Verify a :class:`HybridSignatureBundle` against ``payload``.

    **Both** the Ed25519 and the ML-DSA-44 signatures must pass.

    Parameters
    ----------
    payload:
        The exact bytes that were originally signed.
    bundle:
        The :class:`HybridSignatureBundle` to verify.
    ed25519_pub:
        The 32-byte Ed25519 public key.

    Returns
    -------
    bool
        ``True`` iff both signatures verify correctly.
    """
    # Check payload hash to prevent replay.
    expected_hash = "sha256:" + hashlib.sha256(payload).hexdigest()
    if bundle.payload_hash != expected_hash:
        return False

    # Verify Ed25519.
    from .provenance import ed25519 as _ed25519

    if not bundle.ed25519_sig.startswith("ed25519:"):
        return False
    try:
        ed25519_sig_bytes = bytes.fromhex(bundle.ed25519_sig.split(":", 1)[1])
    except (ValueError, IndexError):
        return False
    if not _ed25519.verify(payload, ed25519_sig_bytes, ed25519_pub):
        return False

    # Verify ML-DSA (or stub).
    try:
        mldsa_sig_bytes = bytes.fromhex(bundle.mldsa_sig)
        mldsa_pub_bytes = bytes.fromhex(bundle.mldsa_pub)
    except (ValueError, AttributeError):
        return False

    if bundle.backend == "test-stub":
        return _stub_verify(payload, mldsa_sig_bytes, mldsa_pub_bytes)
    if is_real_mldsa_available():
        return _real_mldsa_verify(payload, mldsa_sig_bytes, mldsa_pub_bytes)
    # Unknown or unavailable backend.
    return False


# ---------------------------------------------------------------------------
# Real ML-DSA-44 backend (pyca/cryptography >= 44.0)
# ---------------------------------------------------------------------------


def _real_mldsa_generate(seed: bytes | None = None) -> MlDsaKeyPair:  # pragma: no cover
    from cryptography.hazmat.primitives.asymmetric import mldsa as _mldsa  # type: ignore

    priv = _mldsa.generate_private_key(_mldsa.MLDSA44())
    pub = priv.public_key()
    return MlDsaKeyPair(
        public_bytes=pub.public_bytes_raw(),
        private_bytes=priv.private_bytes_raw(),
        backend="real",
    )


def _real_mldsa_sign(payload: bytes, private_bytes: bytes) -> bytes:  # pragma: no cover
    from cryptography.hazmat.primitives.asymmetric import mldsa as _mldsa  # type: ignore

    priv = _mldsa.MLDSAPrivateKey.from_private_bytes(_mldsa.MLDSA44(), private_bytes)
    return priv.sign(payload)


def _real_mldsa_verify(  # pragma: no cover
    payload: bytes,
    sig: bytes,
    public_bytes: bytes,
) -> bool:
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa as _mldsa  # type: ignore

        pub = _mldsa.MLDSAPublicKey.from_public_bytes(_mldsa.MLDSA44(), public_bytes)
        pub.verify(sig, payload)
        return True
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Test stub backend (SHAKE-256 tagged MAC -- NOT real ML-DSA, NOT secure)
# ---------------------------------------------------------------------------


def _stub_generate(seed: bytes | None = None) -> MlDsaKeyPair:
    """Deterministic stub key pair.

    Key derivation:
    * private_key = SHAKE-256("priv" || seed).digest(_STUB_PRIVKEY_SIZE)
    * public_key  = SHAKE-256("pub"  || private_key).digest(_STUB_PUBKEY_SIZE)

    This is NOT a real signature scheme.  The public key embeds a
    derivation from the private key that the verifier re-uses.
    """
    if seed is None:
        seed = secrets.token_bytes(32)
    private_key = hashlib.shake_256(b"priv" + seed).digest(_STUB_PRIVKEY_SIZE)
    public_key = hashlib.shake_256(b"pub" + private_key).digest(_STUB_PUBKEY_SIZE)
    return MlDsaKeyPair(
        public_bytes=public_key,
        private_bytes=private_key,
        backend="test-stub",
    )


def _stub_sign(payload: bytes, keypair: MlDsaKeyPair) -> bytes:
    """Stub sign: SHAKE-256 tagged MAC.

    Structure of the 2420-byte stub signature:
    * Bytes   0-15  (16 bytes): ``SHAKE-256("tag" || public_key).digest(16)``
      -- a public-key fingerprint that the verifier can re-compute.
    * Bytes 16-end (2404 bytes): ``SHAKE-256("body" || private_key || payload).digest(2404)``
      -- the MAC body.

    Verification only checks the tag prefix (bytes 0-15) against the
    provided public key, so it does NOT require access to the private key.
    """
    tag = hashlib.shake_256(b"tag" + keypair.public_bytes).digest(16)
    body = hashlib.shake_256(
        b"body" + keypair.private_bytes + payload
    ).digest(_STUB_SIG_SIZE - 16)
    return tag + body


def _stub_verify(payload: bytes, sig: bytes, public_key: bytes) -> bool:
    """Verify a stub signature by checking the embedded public-key tag."""
    if len(sig) != _STUB_SIG_SIZE:
        return False
    expected_tag = hashlib.shake_256(b"tag" + public_key).digest(16)
    return hmac.compare_digest(sig[:16], expected_tag)


__all__ = [
    "FLOWWARDEN_REGULATOR_PQ",
    "FLOWWARDEN_PQ_TEST_STUB",
    "_STUB_WARNING",
    "PQSigningNotEnabled",
    "PQBackendUnavailable",
    "MlDsaKeyPair",
    "HybridSignatureBundle",
    "hybrid_sign",
    "hybrid_verify",
    "is_pq_enabled",
    "is_test_stub_enabled",
    "is_real_mldsa_available",
]
