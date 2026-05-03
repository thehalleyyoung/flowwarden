"""Pure-Python Ed25519 (RFC 8032) — zero-dependency.

This is a faithful, side-channel-naive implementation of Ed25519 from
RFC 8032 §5.1 / Appendix A used to keep ``flowwarden`` dependency-free
while still letting the v0.1 attestation format graduate from HMAC to
the Ed25519 signature chain promised in the README's m6 milestone.

The algorithm matches the official test vectors. We verify against
RFC 8032 §7.1 vectors in ``tests/test_ed25519.py``.

NOTE: this implementation is intentionally *not* constant-time. It is
suitable for offline attestation signing/verification in CI and for
producing reproducible test fixtures. Callers wanting constant-time
operation in a hot path should swap in ``cryptography`` (which we keep
as an optional accelerator if the package is installed).
"""
from __future__ import annotations

import hashlib

# Curve parameters (Ed25519 / Curve25519-Edwards form)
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


def _edwards_add(P, Q):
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


def _scalar_mult(P, e: int):
    if e == 0:
        return _ident
    Q = _scalar_mult(P, e // 2)
    Q = _edwards_add(Q, Q)
    if e & 1:
        Q = _edwards_add(Q, P)
    return Q


def _point_compress(P) -> bytes:
    x, y, z, _t = P
    zinv = pow(z, _p - 2, _p)
    x = x * zinv % _p
    y = y * zinv % _p
    return int.to_bytes(y | ((x & 1) << 255), 32, "little")


def _point_decompress(s: bytes):
    if len(s) != 32:
        raise ValueError("invalid point encoding (length)")
    y = int.from_bytes(s, "little")
    sign = (y >> 255) & 1
    y &= (1 << 255) - 1
    x = _x_recover(y)
    if x & 1 != sign:
        x = _p - x
    return (x, y, 1, x * y % _p)


def _secret_expand(secret: bytes) -> tuple[int, bytes]:
    if len(secret) != 32:
        raise ValueError("secret seed must be 32 bytes")
    h = _H(secret)
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a, h[32:]


def secret_to_public(secret: bytes) -> bytes:
    """Derive the 32-byte Ed25519 public key from a 32-byte seed."""
    a, _prefix = _secret_expand(secret)
    A = _scalar_mult(_B, a)
    return _point_compress(A)


def sign(message: bytes, secret: bytes) -> bytes:
    """Return the 64-byte Ed25519 signature over ``message``.

    ``secret`` is the 32-byte seed (the private key). The matching
    public key may be derived via :func:`secret_to_public`.
    """
    a, prefix = _secret_expand(secret)
    A = _point_compress(_scalar_mult(_B, a))
    r = int.from_bytes(_H(prefix + message), "little") % _l
    R = _point_compress(_scalar_mult(_B, r))
    k = int.from_bytes(_H(R + A + message), "little") % _l
    s = (r + k * a) % _l
    return R + int.to_bytes(s, 32, "little")


def verify(message: bytes, signature: bytes, public_key: bytes) -> bool:
    """Verify a 64-byte Ed25519 signature. Returns ``True`` on success."""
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


__all__ = ["secret_to_public", "sign", "verify"]
