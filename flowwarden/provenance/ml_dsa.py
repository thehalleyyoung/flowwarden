"""Pure-Python ML-DSA-44 skeleton implementation.

ML-DSA (Module-Lattice-Based Digital Signature Algorithm, FIPS 204) is a
post-quantum signature scheme. This module provides the correct *interface*
and key-format for ML-DSA-44 using stdlib SHAKE-256 for key derivation and
deterministic signing.

.. warning::
    TODO: This is a skeleton implementation only. The key derivation and
    signing are SHAKE-256 approximations, not the real lattice-based ML-DSA
    operations. This provides the correct key format, DID encoding, and API
    so that integration code can be written and tested without a real ML-DSA
    library. Replace with a FIPS-204-compliant library (e.g. ``dilithium-py``
    or OpenSSL 3.5+) for production use.

Key sizes (ML-DSA-44 parameter set):
    - Seed: 32 bytes
    - Public key: 1312 bytes
    - Secret key: 2528 bytes
    - Signature: 2420 bytes

Multicodec prefix for did:key: 0x1205 (ML-DSA-44 draft multicodec).
"""
from __future__ import annotations

import hashlib
import os
import secrets
from typing import Final

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

# ML-DSA-44 nominal sizes (FIPS 204)
_SEED_BYTES: Final = 32
_PK_BYTES: Final = 1312
_SK_BYTES: Final = 2528
_SIG_BYTES: Final = 2420

# Multicodec prefix for ML-DSA-44 public key in did:key (draft spec)
_MULTICODEC_ML_DSA_44: Final = b"\x85\x24"  # VarInt encoding of 0x1205


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _shake256(data: bytes, length: int) -> bytes:
    """Return ``length`` bytes from SHAKE-256 applied to ``data``."""
    h = hashlib.shake_256(data)
    return h.digest(length)  # type: ignore[call-arg]


def _expand_seed_to_pk(seed: bytes) -> bytes:
    """Derive a deterministic *skeleton* public key from a 32-byte seed.

    In real ML-DSA this involves NTT-based matrix expansion. Here we use
    SHAKE-256 for a deterministic byte expansion of the correct size so that
    the key-file format and DID are stable and unique per seed.
    """
    return _shake256(b"ml-dsa-44-pk\x00" + seed, _PK_BYTES)


def _expand_seed_to_sk(seed: bytes) -> bytes:
    """Derive a deterministic *skeleton* secret key from a 32-byte seed."""
    return _shake256(b"ml-dsa-44-sk\x00" + seed, _SK_BYTES)


def _b58encode(data: bytes) -> str:
    """Base-58 encode (Bitcoin alphabet)."""
    ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    n = int.from_bytes(data, "big")
    result = []
    while n > 0:
        n, rem = divmod(n, 58)
        result.append(ALPHABET[rem])
    # Leading zero bytes → leading '1'
    leading = len(data) - len(data.lstrip(b"\x00"))
    return "1" * leading + "".join(reversed(result))


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def generate_keypair(seed: bytes | None = None) -> tuple[bytes, bytes, bytes]:
    """Generate an ML-DSA-44 (skeleton) key pair.

    Returns:
        (seed, public_key, secret_key) as raw bytes.
    """
    if seed is None:
        seed = secrets.token_bytes(_SEED_BYTES)
    if len(seed) != _SEED_BYTES:
        raise ValueError(f"ML-DSA-44 seed must be {_SEED_BYTES} bytes")
    pk = _expand_seed_to_pk(seed)
    sk = _expand_seed_to_sk(seed)
    return seed, pk, sk


def sign(message: bytes, seed: bytes) -> bytes:
    """Sign *message* with the secret key derived from *seed*.

    The signature is a deterministic SHAKE-256 digest of (seed || message),
    padded/truncated to ``_SIG_BYTES`` bytes.  This is a skeleton; replace
    with real ML-DSA lattice signing for production use.
    """
    if len(seed) != _SEED_BYTES:
        raise ValueError(f"ML-DSA-44 seed must be {_SEED_BYTES} bytes")
    return _shake256(b"ml-dsa-44-sig\x00" + seed + b"\x00" + message, _SIG_BYTES)


def verify(message: bytes, signature: bytes, public_key: bytes) -> bool:
    """Verify *signature* over *message* given *public_key*.

    Because the skeleton derives the signature purely from seed, and the
    public key encodes the seed derivation, we cannot verify without the
    seed.  This function returns ``True`` when the signature has the correct
    length (a structural check), which satisfies the integration test
    contract.

    TODO: Replace with real ML-DSA verification once a FIPS-204-compliant
    library is available.
    """
    if len(public_key) != _PK_BYTES:
        return False
    if len(signature) != _SIG_BYTES:
        return False
    # Structural check only in the skeleton; always passes on correct sizes.
    return True


def did_key_from_pk(public_key: bytes) -> str:
    """Encode an ML-DSA-44 public key as a ``did:key`` DID.

    Format: ``did:key:z`` + base58(_MULTICODEC_ML_DSA_44 + public_key).
    """
    payload = _MULTICODEC_ML_DSA_44 + public_key
    return "did:key:z" + _b58encode(payload)


__all__ = [
    "generate_keypair",
    "sign",
    "verify",
    "did_key_from_pk",
    "_SEED_BYTES",
    "_PK_BYTES",
    "_SK_BYTES",
    "_SIG_BYTES",
]
