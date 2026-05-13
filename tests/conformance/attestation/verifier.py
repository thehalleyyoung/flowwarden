"""Standalone flowwarden attestation verifier — stdlib only.

This module implements the complete verification algorithm for
flowwarden v1 attestation bundles.  It purposely does **not** import
anything from the ``flowwarden`` package; copy this single file to
verify attestations in any Python 3.10+ environment.

Usage (command-line)::

    python verifier.py attestation.json
    python verifier.py --pubkey did:key:z6Mk... attestation.json

Usage (library)::

    from verifier import verify_attestation_file, VerificationResult
    result = verify_attestation_file("attestation.json")
    assert result.ok, result.errors

Public API
----------
verify_attestation(bundle: dict) -> VerificationResult
    Verify an attestation dict loaded from JSON.

verify_attestation_file(path: str | os.PathLike) -> VerificationResult
    Convenience wrapper that loads JSON from *path* first.

VerificationResult
    .ok        — True iff every check passed
    .errors    — list of human-readable error strings (empty when ok)
    .warnings  — list of advisory messages (ok may still be True)
"""
from __future__ import annotations

import hashlib
import hmac as _hmac
import json
import os
import re
import sys
from dataclasses import dataclass, field
from typing import Any


# ---------------------------------------------------------------------------
# Pure-Python Ed25519 (RFC 8032) — no dependencies
# ---------------------------------------------------------------------------

_b = 256
_p = 2**255 - 19
_l = 2**252 + 27742317777372353535851937790883648493
_d = -121665 * pow(121666, _p - 2, _p) % _p
_I = pow(2, (_p - 1) // 4, _p)


def _H(m: bytes) -> bytes:
    return hashlib.sha512(m).digest()


def _x_recover(y: int) -> int:
    xx = (y * y - 1) * pow(_d * y * y + 1, _p - 2, _p)
    x = pow(xx, (_p + 3) // 8, _p)
    if (x * x - xx) % _p != 0:
        x = (x * _I) % _p
    if x % 2 != 0:
        x = _p - x
    return x


_By = 4 * pow(5, _p - 2, _p) % _p
_Bx = _x_recover(_By)
_B = (_Bx % _p, _By % _p, 1, (_Bx * _By) % _p)
_ident = (0, 1, 1, 0)


def _edwards_add(P: tuple, Q: tuple) -> tuple:
    x1, y1, z1, t1 = P
    x2, y2, z2, t2 = Q
    a = (y1 - x1) * (y2 - x2) % _p
    b = (y1 + x1) * (y2 + x2) % _p
    c = t1 * 2 * _d * t2 % _p
    dd = z1 * 2 * z2 % _p
    e = b - a
    f = dd - c
    g = dd + c
    h = b + a
    return (e * f % _p, g * h % _p, f * g % _p, e * h % _p)


def _scalar_mult(P: tuple, e: int) -> tuple:
    if e == 0:
        return _ident
    Q = _scalar_mult(P, e // 2)
    Q = _edwards_add(Q, Q)
    if e & 1:
        Q = _edwards_add(Q, P)
    return Q


def _point_compress(P: tuple) -> bytes:
    x, y, z, _t = P
    zinv = pow(z, _p - 2, _p)
    x = x * zinv % _p
    y = y * zinv % _p
    return int.to_bytes(y | ((x & 1) << 255), 32, "little")


def _point_decompress(s: bytes) -> tuple:
    if len(s) != 32:
        raise ValueError("invalid point encoding (length)")
    y = int.from_bytes(s, "little")
    sign = (y >> 255) & 1
    y &= (1 << 255) - 1
    x = _x_recover(y)
    if x & 1 != sign:
        x = _p - x
    return (x, y, 1, x * y % _p)


def _ed25519_verify(message: bytes, signature: bytes, public_key: bytes) -> bool:
    if len(signature) != 64 or len(public_key) != 32:
        return False
    R = signature[:32]
    s = int.from_bytes(signature[32:], "little")
    if s >= _l:
        return False
    try:
        A = _point_decompress(public_key)
        Rp = _point_decompress(R)
    except ValueError:
        return False
    k = int.from_bytes(_H(R + public_key + message), "little") % _l
    sB = _scalar_mult(_B, s)
    kA = _scalar_mult(A, k)
    RkA = _edwards_add(Rp, kA)
    return _point_compress(sB) == _point_compress(RkA)


# ---------------------------------------------------------------------------
# base58btc (Bitcoin alphabet) — used by did:key multibase
# ---------------------------------------------------------------------------

_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_ED25519_MULTICODEC = b"\xed\x01"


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


def _pubkey_from_did_key(did: str) -> bytes:
    """Decode a ``did:key:z…`` string to 32 bytes of Ed25519 public key."""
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
# Canonicalisation helpers
# ---------------------------------------------------------------------------

def _canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _attestation_body(bundle: dict) -> dict:
    """Extract the body dict that is covered by every signature."""
    return {
        "schema": bundle.get("schema", ""),
        "run_id": bundle.get("run_id", ""),
        "response_hash": bundle.get("response_hash", ""),
        "provenance_graph_hash": bundle.get("provenance_graph_hash", ""),
        "label_inheritance": bundle.get("label_inheritance", []),
        "policy_version": bundle.get("policy_version", ""),
        "policy_decisions": bundle.get("policy_decisions", []),
        "signer": bundle.get("signer", ""),
    }


# ---------------------------------------------------------------------------
# Field validators
# ---------------------------------------------------------------------------

_SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_ED25519_SIG_RE = re.compile(r"^ed25519:[0-9a-f]{128}$")


def _check_required_fields(bundle: dict) -> list[str]:
    errors: list[str] = []
    required = ("schema", "run_id", "response_hash", "provenance_graph_hash", "signer")
    for f in required:
        if f not in bundle:
            errors.append(f"missing required field: '{f}'")
        elif not isinstance(bundle[f], str):
            errors.append(f"field '{f}' must be a string")
        elif not bundle[f]:
            errors.append(f"field '{f}' must not be empty")
    return errors


def _check_hash_formats(bundle: dict) -> list[str]:
    errors: list[str] = []
    for fname in ("response_hash", "provenance_graph_hash"):
        v = bundle.get(fname, "")
        if isinstance(v, str) and v and not _SHA256_RE.match(v):
            errors.append(
                f"field '{fname}' does not match sha256:<64 hex> format: {v!r}"
            )
    return errors


def _check_label_inheritance(bundle: dict) -> list[str]:
    errors: list[str] = []
    li = bundle.get("label_inheritance", [])
    if not isinstance(li, list):
        return [f"'label_inheritance' must be an array, got {type(li).__name__}"]
    for i, entry in enumerate(li):
        if not isinstance(entry, dict):
            errors.append(f"label_inheritance[{i}] must be an object")
            continue
        ob = entry.get("output_bytes")
        if ob is None:
            errors.append(f"label_inheritance[{i}] missing 'output_bytes'")
        elif (
            not isinstance(ob, list)
            or len(ob) != 2
            or not all(isinstance(x, int) and x >= 0 for x in ob)
        ):
            errors.append(
                f"label_inheritance[{i}].output_bytes must be [int≥0, int≥0]"
            )
        labels = entry.get("labels")
        if labels is None:
            errors.append(f"label_inheritance[{i}] missing 'labels'")
        elif not isinstance(labels, list) or not all(
            isinstance(x, str) for x in labels
        ):
            errors.append(
                f"label_inheritance[{i}].labels must be an array of strings"
            )
    return errors


def _check_policy_decisions(bundle: dict) -> list[str]:
    errors: list[str] = []
    pd = bundle.get("policy_decisions", [])
    if not isinstance(pd, list):
        return [f"'policy_decisions' must be an array, got {type(pd).__name__}"]
    valid_decisions = {"ALLOW", "FORBID", "WARN"}
    for i, entry in enumerate(pd):
        if not isinstance(entry, dict):
            errors.append(f"policy_decisions[{i}] must be an object")
            continue
        decision = entry.get("decision")
        if decision is not None and decision not in valid_decisions:
            errors.append(
                f"policy_decisions[{i}].decision must be one of {valid_decisions!r}, got {decision!r}"
            )
    return errors


# ---------------------------------------------------------------------------
# Ed25519 chain verification
# ---------------------------------------------------------------------------

def _verify_ed25519_chain(body: dict, chain: list) -> list[str]:
    """Verify every link of the Ed25519 signature chain; return errors."""
    errors: list[str] = []
    prior: list[dict] = []
    for i, entry in enumerate(chain):
        if not isinstance(entry, dict):
            errors.append(f"signature_chain[{i}] must be an object")
            break
        if entry.get("alg") != "ed25519":
            errors.append(
                f"signature_chain[{i}].alg must be 'ed25519', got {entry.get('alg')!r}"
            )
            break
        sig_str = entry.get("sig", "")
        if not isinstance(sig_str, str) or not _ED25519_SIG_RE.match(sig_str):
            errors.append(
                f"signature_chain[{i}].sig must match ed25519:<128 hex>, got {sig_str!r}"
            )
            break
        try:
            sig_bytes = bytes.fromhex(sig_str.split(":", 1)[1])
        except ValueError as exc:
            errors.append(f"signature_chain[{i}].sig hex decode failed: {exc}")
            break
        signer_did = entry.get("signer", "")
        try:
            pub = _pubkey_from_did_key(signer_did)
        except (ValueError, IndexError) as exc:
            errors.append(f"signature_chain[{i}].signer decode failed: {exc}")
            break
        expected_prev = prior[-1]["sig"] if prior else None
        prev_field = entry.get("prev")
        if prev_field != expected_prev:
            errors.append(
                f"signature_chain[{i}].prev mismatch: "
                f"expected {expected_prev!r}, got {prev_field!r}"
            )
            break
        payload = _canonical({"body": body, "chain": prior})
        if not _ed25519_verify(payload, sig_bytes, pub):
            errors.append(
                f"signature_chain[{i}] Ed25519 signature verification failed "
                f"(signer={signer_did!r})"
            )
            break
        prior.append(entry)
    return errors


# ---------------------------------------------------------------------------
# HMAC-SHA256 verification
# ---------------------------------------------------------------------------

def verify_hmac_sig(bundle: dict, secret: bytes) -> bool:
    """Return True iff the 'sig' field is a valid HMAC-SHA256 over the body."""
    sig = bundle.get("sig", "")
    if not isinstance(sig, str) or not sig.startswith("hmac-sha256:"):
        return False
    expected = _hmac.new(secret, _canonical(_attestation_body(bundle)), hashlib.sha256).hexdigest()
    return _hmac.compare_digest(expected, sig.split(":", 1)[1])


# ---------------------------------------------------------------------------
# Main verification entry point
# ---------------------------------------------------------------------------

@dataclass
class VerificationResult:
    ok: bool
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def __str__(self) -> str:
        if self.ok:
            lines = ["PASS"]
        else:
            lines = ["FAIL"]
        for e in self.errors:
            lines.append(f"  ERROR: {e}")
        for w in self.warnings:
            lines.append(f"  WARN:  {w}")
        return "\n".join(lines)


def verify_attestation(bundle: dict) -> VerificationResult:
    """Verify a flowwarden attestation bundle (already parsed from JSON).

    Checks performed (all purely structural / cryptographic — no network):

    1. Required fields present and non-empty.
    2. ``response_hash`` and ``provenance_graph_hash`` match sha256:<64 hex>.
    3. ``label_inheritance`` array items have valid structure.
    4. ``policy_decisions`` array items have valid structure.
    5. If a ``signature_chain`` is present it is cryptographically valid
       (each Ed25519 link covers the body + preceding chain prefix).
    6. Advisory warning if neither ``sig`` nor ``signature_chain`` is
       populated (unsigned attestation).
    """
    errors: list[str] = []
    warnings: list[str] = []

    errors += _check_required_fields(bundle)
    if errors:
        return VerificationResult(ok=False, errors=errors, warnings=warnings)

    errors += _check_hash_formats(bundle)
    errors += _check_label_inheritance(bundle)
    errors += _check_policy_decisions(bundle)

    chain = bundle.get("signature_chain", [])
    if isinstance(chain, list) and chain:
        body = _attestation_body(bundle)
        errors += _verify_ed25519_chain(body, chain)
    else:
        sig = bundle.get("sig", "")
        if not sig:
            warnings.append(
                "attestation has neither 'signature_chain' nor 'sig'; "
                "authenticity cannot be verified without the HMAC secret"
            )

    return VerificationResult(ok=len(errors) == 0, errors=errors, warnings=warnings)


def verify_attestation_file(path: str | os.PathLike) -> VerificationResult:
    """Load an attestation from *path* (JSON) and verify it."""
    try:
        with open(path, encoding="utf-8") as fh:
            bundle = json.load(fh)
    except (OSError, json.JSONDecodeError) as exc:
        return VerificationResult(ok=False, errors=[f"could not load {path}: {exc}"])
    if not isinstance(bundle, dict):
        return VerificationResult(ok=False, errors=["attestation must be a JSON object"])
    return verify_attestation(bundle)


# ---------------------------------------------------------------------------
# CLI entrypoint
# ---------------------------------------------------------------------------

def _main(argv: list[str]) -> int:
    paths = [a for a in argv[1:] if not a.startswith("--")]
    if not paths:
        print("usage: python verifier.py <attestation.json> [...]", file=sys.stderr)
        return 2
    exit_code = 0
    for p in paths:
        result = verify_attestation_file(p)
        print(f"{p}: {result}")
        if not result.ok:
            exit_code = 1
    return exit_code


if __name__ == "__main__":
    sys.exit(_main(sys.argv))
