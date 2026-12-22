# -*- coding: utf-8 -*-
"""Pure-Python Ed25519 (RFC 8032) — signing and verification, stdlib only.

The shared cPanel host has no guaranteed crypto packages, and Python's
standard library has no Ed25519, so this module implements RFC 8032
directly on top of hashlib.sha512 and big-int arithmetic.

Only the 32-byte seed form of the private key is used here (the same form
Go's crypto/ed25519 derives from ed25519.NewKeyFromSeed).
"""

import hashlib

_q = 2 ** 255 - 19
_l = 2 ** 252 + 27742317777372353535851937790883648493
_d = (-121665 * pow(121666, _q - 2, _q)) % _q
_I = pow(2, (_q - 1) // 4, _q)


def _sha512(data):
    return hashlib.sha512(data).digest()


def _xrecover(y):
    xx = (y * y - 1) * pow(_d * y * y + 1, _q - 2, _q)
    x = pow(xx, (_q + 3) // 8, _q)
    if (x * x - xx) % _q != 0:
        x = (x * _I) % _q
    if x % 2 != 0:
        x = _q - x
    return x


_By = (4 * pow(5, _q - 2, _q)) % _q
_Bx = _xrecover(_By)
_B = (_Bx, _By)


def _edwards(P, Q):
    x1, y1 = P
    x2, y2 = Q
    denom = pow(1 + _d * x1 * x2 * y1 * y2, _q - 2, _q)
    x3 = (x1 * y2 + x2 * y1) * denom % _q
    denom2 = pow(1 - _d * x1 * x2 * y1 * y2, _q - 2, _q)
    y3 = (y1 * y2 + x1 * x2) * denom2 % _q
    return (x3, y3)


def _scalarmult(P, e):
    if e == 0:
        return (0, 1)
    Q = _scalarmult(P, e // 2)
    Q = _edwards(Q, Q)
    if e & 1:
        Q = _edwards(Q, P)
    return Q


def _encodeint(y):
    return y.to_bytes(32, "little")


def _encodepoint(P):
    x, y = P
    bits = [(y >> i) & 1 for i in range(255)] + [x & 1]
    return bytes(
        sum(bits[i * 8 + j] << j for j in range(8)) for i in range(32)
    )


def _bit(h, i):
    return (h[i // 8] >> (i % 8)) & 1


def _decodeint(s):
    return int.from_bytes(s, "little")


def _decodepoint(s):
    if len(s) != 32:
        raise ValueError("bad point length")
    y = int.from_bytes(s, "little") & ((1 << 255) - 1)
    sign = (s[31] >> 7) & 1
    if y >= _q:
        raise ValueError("bad point y")
    x = _xrecover(y)
    if x & 1 != sign:
        x = _q - x
    # Check the point is on the curve: -x^2 + y^2 = 1 + d x^2 y^2
    if (-x * x + y * y - 1 - _d * x * x * y * y) % _q != 0:
        raise ValueError("point not on curve")
    return (x, y)


def _clamp(h):
    a = 2 ** 254
    for i in range(3, 254):
        a += 2 ** i * _bit(h, i)
    return a


def public_key_from_seed(seed):
    """Return the 32-byte Ed25519 public key for a 32-byte seed."""
    if len(seed) != 32:
        raise ValueError("seed must be 32 bytes")
    h = _sha512(seed)
    a = _clamp(h)
    return _encodepoint(_scalarmult(_B, a))


def sign(seed, msg, public_key=None):
    """Sign msg (bytes) with the 32-byte seed; return the 64-byte signature.

    public_key may be passed when the caller has it cached, to skip one
    scalar multiplication (pure Python is slow on shared hosting).
    """
    if len(seed) != 32:
        raise ValueError("seed must be 32 bytes")
    h = _sha512(seed)
    a = _clamp(h)
    pub = public_key if public_key is not None else _encodepoint(
        _scalarmult(_B, a))
    r = _decodeint(_sha512(h[32:64] + msg)) % _l
    R = _scalarmult(_B, r)
    S = (r + _decodeint(_sha512(_encodepoint(R) + pub + msg)) * a) % _l
    return _encodepoint(R) + _encodeint(S)


def verify(public_key, msg, signature):
    """Verify a 64-byte signature. Returns True/False, never raises."""
    try:
        if len(public_key) != 32 or len(signature) != 64:
            return False
        R = _decodepoint(signature[:32])
        A = _decodepoint(public_key)
        S = _decodeint(signature[32:64])
        if S >= _l:
            return False
        h = _decodeint(_sha512(signature[:32] + public_key + msg)) % _l
        # Check [S]B == R + [h]A
        return _scalarmult(_B, S) == _edwards(R, _scalarmult(A, h))
    except Exception:
        return False
