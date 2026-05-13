"""Signer keys, ``did:key`` encoding, and Ed25519 signature chains.

This is the m6-milestone Ed25519 signature layer for
:class:`flowwarden.provenance.attestation.ProvenanceAttestation`. The
HMAC-SHA256 path stays (faster CI, symmetric secret model); Ed25519
signatures are now also a first-class option and may be *chained* —
multiple parties (an agent host, a regulator, a compliance officer)
can co-sign the same attestation body, each signature pinning the
previous signer's public key into the next signature's input.

Public keys are encoded as ``did:key:z…`` strings using the W3C
DID-key spec for Ed25519 (multicodec ``0xed01`` + multibase ``z``
base58btc). Verifiers only need the ``did:key`` to verify a signature.

Format of a signature chain entry inside an attestation::

    {
        "alg": "ed25519",
        "signer": "did:key:z6Mk…",     # the public key
        "sig":    "ed25519:<128 hex>",  # 64-byte signature, hex-encoded
        "prev":   null | "ed25519:…"   # previous chain link (or null)
    }

The signed payload for entry ``i`` is the canonical-JSON of the
attestation body **plus** the chain prefix ``[entry_0, …, entry_{i-1}]``
so a chain is tamper-evident: removing or reordering any link breaks
every subsequent signature.
"""
from __future__ import annotations

import json
import os
import secrets
from dataclasses import dataclass
from typing import Any

from . import ed25519


# ---------------------------------------------------------------------------
# base58btc (Bitcoin alphabet) — used by did:key multibase
# ---------------------------------------------------------------------------

_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _b58encode(data: bytes) -> str:
    n = int.from_bytes(data, "big")
    out = ""
    while n > 0:
        n, r = divmod(n, 58)
        out = _B58_ALPHABET[r] + out
    # leading zero bytes encode as "1"s
    pad = 0
    for b in data:
        if b == 0:
            pad += 1
        else:
            break
    return "1" * pad + out


def _b58decode(s: str) -> bytes:
    n = 0
    for ch in s:
        n = n * 58 + _B58_ALPHABET.index(ch)
    pad = 0
    for ch in s:
        if ch == "1":
            pad += 1
        else:
            break
    body = n.to_bytes((n.bit_length() + 7) // 8, "big") if n > 0 else b""
    return b"\x00" * pad + body


# multicodec prefix for Ed25519 public key: 0xed 0x01 (varint of 0xed)
_ED25519_MULTICODEC = b"\xed\x01"


def did_key_from_pubkey(pub: bytes) -> str:
    """Encode a 32-byte Ed25519 public key as a ``did:key:z…`` string."""
    if len(pub) != 32:
        raise ValueError("Ed25519 public key must be 32 bytes")
    payload = _ED25519_MULTICODEC + pub
    return "did:key:z" + _b58encode(payload)


def pubkey_from_did_key(did: str) -> bytes:
    """Decode a ``did:key:z…`` string back to a 32-byte Ed25519 pubkey."""
    if not did.startswith("did:key:z"):
        raise ValueError(f"not a did:key Ed25519 identifier: {did!r}")
    body = _b58decode(did[len("did:key:z"):])
    if not body.startswith(_ED25519_MULTICODEC):
        raise ValueError("did:key payload is not Ed25519 (wrong multicodec prefix)")
    pub = body[len(_ED25519_MULTICODEC):]
    if len(pub) != 32:
        raise ValueError("decoded did:key payload is not 32 bytes of Ed25519 pubkey")
    return pub


# ---------------------------------------------------------------------------
# Signer key — seed + derived public key + did:key
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SignerKey:
    """A 32-byte Ed25519 seed plus the derived public key/did:key."""

    seed: bytes  # 32 raw bytes
    public: bytes  # 32 raw bytes

    @property
    def did(self) -> str:
        return did_key_from_pubkey(self.public)

    @classmethod
    def generate(cls, seed: bytes | None = None) -> "SignerKey":
        if seed is None:
            seed = secrets.token_bytes(32)
        if len(seed) != 32:
            raise ValueError("Ed25519 seed must be 32 bytes")
        pub = ed25519.secret_to_public(seed)
        return cls(seed=seed, public=pub)

    @classmethod
    def from_seed_hex(cls, seed_hex: str) -> "SignerKey":
        return cls.generate(bytes.fromhex(seed_hex))

    @classmethod
    def from_keyfile(cls, path: str | os.PathLike) -> "SignerKey":
        body = json.loads(open(path, "r", encoding="utf-8").read())
        seed = bytes.fromhex(body["seed_hex"])
        return cls.generate(seed)

    def to_keyfile(self, path: str | os.PathLike) -> None:
        from datetime import datetime, timezone
        body = {
            "alg": "ed25519",
            "seed_hex": self.seed.hex(),
            "did": self.did,
            "created_at": datetime.now(tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(body, fh, indent=2)

    def public_only(self) -> dict[str, str]:
        return {"alg": "ed25519", "did": self.did, "pub_hex": self.public.hex()}


# ---------------------------------------------------------------------------
# Canonicalisation + signature chain primitives
# ---------------------------------------------------------------------------


def _canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _chain_payload(body: dict[str, Any], prior: list[dict[str, Any]]) -> bytes:
    """Bytes signed by chain entry ``len(prior)``: body + prior chain.

    Including the prior chain in the signing payload is what makes the
    chain tamper-evident — dropping or reordering any link will make
    every subsequent signature invalid.
    """
    return _canonical({"body": body, "chain": prior})


def sign_chain_entry(
    body: dict[str, Any],
    prior: list[dict[str, Any]],
    key: SignerKey,
) -> dict[str, Any]:
    """Append a new Ed25519 signature to the chain for ``body``."""
    payload = _chain_payload(body, prior)
    sig = ed25519.sign(payload, key.seed)
    prev = prior[-1]["sig"] if prior else None
    return {
        "alg": "ed25519",
        "signer": key.did,
        "sig": "ed25519:" + sig.hex(),
        "prev": prev,
    }


def verify_chain(body: dict[str, Any], chain: list[dict[str, Any]]) -> bool:
    """Verify every signature in ``chain`` against ``body`` in order."""
    if not chain:
        return False
    prior: list[dict[str, Any]] = []
    for entry in chain:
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
            pub = pubkey_from_did_key(entry.get("signer", ""))
        except ValueError:
            return False
        prev_field = entry.get("prev")
        expected_prev = prior[-1]["sig"] if prior else None
        if prev_field != expected_prev:
            return False
        if not ed25519.verify(_chain_payload(body, prior), sig_bytes, pub):
            return False
        prior.append(entry)
    return True


def signers_of(chain: list[dict[str, Any]]) -> list[str]:
    """Return the ordered list of ``did:key`` signers in a chain."""
    return [e.get("signer", "") for e in chain]


__all__ = [
    "SignerKey",
    "MlDsaKey",
    "did_key_from_pubkey",
    "pubkey_from_did_key",
    "sign_chain_entry",
    "verify_chain",
    "signers_of",
]


# ---------------------------------------------------------------------------
# MlDsaKey — post-quantum (ML-DSA-44) signing key wrapper
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class MlDsaKey:
    """Ed25519-style wrapper around the ML-DSA-44 deterministic stub.

    Parameters
    ----------
    seed:   32-byte secret seed used to derive the key pair.
    public: 1312-byte public key bytes.
    """

    seed: bytes
    public: bytes

    @classmethod
    def generate(cls, seed: bytes | None = None) -> "MlDsaKey":
        """Generate a new key pair, optionally from a fixed *seed*."""
        from . import ml_dsa
        if seed is None:
            seed = os.urandom(ml_dsa._SEED_BYTES)
        _seed, pk, _did = ml_dsa.generate_keypair(seed)
        return cls(seed=_seed, public=pk)

    @classmethod
    def from_seed_hex(cls, seed_hex: str) -> "MlDsaKey":
        """Load a key from its hex-encoded seed."""
        return cls.generate(bytes.fromhex(seed_hex))

    @classmethod
    def from_keyfile(cls, path: "str | Any") -> "MlDsaKey":
        """Load a key from a JSON keyfile written by :meth:`to_keyfile`."""
        import json as _json
        from pathlib import Path as _Path
        data = _json.loads(_Path(path).read_text(encoding="utf-8"))
        if data.get("alg") != "ml-dsa-44":
            raise ValueError(
                f"Expected alg='ml-dsa-44' in keyfile, got {data.get('alg')!r}"
            )
        return cls.from_seed_hex(data["seed_hex"])

    @property
    def did(self) -> str:
        """Return the ``did:key:z…`` identifier for this key."""
        from . import ml_dsa
        return ml_dsa.did_key_from_pk(self.public)

    def to_keyfile(self, path: "str | Any", *, permissions: int = 0o600) -> None:
        """Write the key to a JSON keyfile."""
        import json as _json
        from pathlib import Path as _Path
        p = _Path(path)
        body = {
            "alg": "ml-dsa-44",
            "seed_hex": self.seed.hex(),
            "pub_hex": self.public.hex(),
            "did": self.did,
        }
        p.write_text(_json.dumps(body, indent=2), encoding="utf-8")
        try:
            p.chmod(permissions)
        except OSError:
            pass

    def public_only(self) -> dict:
        """Return a public-key-only dict (no private seed)."""
        return {"alg": "ml-dsa-44", "did": self.did, "pub_hex": self.public.hex()}

    def sign(self, message: bytes) -> bytes:
        """Sign *message* and return the raw signature bytes."""
        from . import ml_dsa
        return ml_dsa.sign(message, self.seed)

    def verify(self, message: bytes, signature: bytes) -> bool:
        """Verify *signature* against *message* using this key's public bytes."""
        from . import ml_dsa
        return ml_dsa.verify(message, signature, self.public)
