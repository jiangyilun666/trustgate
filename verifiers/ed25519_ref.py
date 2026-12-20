# Vendored from agent-supply (MIT, (c) Aether_J) — pure-Python RFC 8032 Ed25519 for the TrustGate
# independent verifier. Constant-time properties are NOT provided; verification only.
"""Pure-Python Ed25519 (RFC 8032).

This module intentionally has no third-party dependencies.  It implements the
Ed25519 signature scheme using extended twisted-Edwards coordinates and
SHA-512 from :mod:`hashlib`.

Security note: Python big integers and branches are not constant-time.  This
implementation is suitable for portable verification, CI, and the reference
toolchain, but a production signer should use libsodium, OpenSSL, an HSM, or a
constant-time native implementation.
"""

from __future__ import annotations

import hashlib
from typing import Final

FIELD_PRIME: Final = 2**255 - 19
GROUP_ORDER: Final = 2**252 + 27742317777372353535851937790883648493
SEED_SIZE: Final = 32
PUBLIC_KEY_SIZE: Final = 32
SIGNATURE_SIZE: Final = 64

Point = tuple[int, int, int, int]
_IDENTITY: Final[Point] = (0, 1, 1, 0)


class Ed25519Error(ValueError):
    """Invalid key, point, or signature encoding."""


def _invert(value: int) -> int:
    return pow(value, FIELD_PRIME - 2, FIELD_PRIME)


_D = (-121665 * _invert(121666)) % FIELD_PRIME
_SQRT_M1 = pow(2, (FIELD_PRIME - 1) // 4, FIELD_PRIME)


def _x_recover(y: int) -> int:
    """Recover the even x coordinate for a given y on the curve."""

    xx = (y * y - 1) * _invert(_D * y * y + 1) % FIELD_PRIME
    x = pow(xx, (FIELD_PRIME + 3) // 8, FIELD_PRIME)
    if (x * x - xx) % FIELD_PRIME != 0:
        x = x * _SQRT_M1 % FIELD_PRIME
    if (x * x - xx) % FIELD_PRIME != 0:
        raise Ed25519Error("point is not on the Ed25519 curve")
    if x & 1:
        x = FIELD_PRIME - x
    return x


_BASE_Y = 4 * _invert(5) % FIELD_PRIME
_BASE_X = _x_recover(_BASE_Y)
_BASE: Final[Point] = (
    _BASE_X,
    _BASE_Y,
    1,
    _BASE_X * _BASE_Y % FIELD_PRIME,
)


def _point_add(left: Point, right: Point) -> Point:
    x1, y1, z1, t1 = left
    x2, y2, z2, t2 = right
    a = (y1 - x1) * (y2 - x2) % FIELD_PRIME
    b = (y1 + x1) * (y2 + x2) % FIELD_PRIME
    c = t1 * 2 * _D * t2 % FIELD_PRIME
    d = z1 * 2 * z2 % FIELD_PRIME
    e = b - a
    f = d - c
    g = d + c
    h = b + a
    return (
        e * f % FIELD_PRIME,
        g * h % FIELD_PRIME,
        f * g % FIELD_PRIME,
        e * h % FIELD_PRIME,
    )


def _point_double(point: Point) -> Point:
    x1, y1, z1, _ = point
    a = x1 * x1 % FIELD_PRIME
    b = y1 * y1 % FIELD_PRIME
    c = 2 * z1 * z1 % FIELD_PRIME
    d = -a % FIELD_PRIME
    e = ((x1 + y1) ** 2 - a - b) % FIELD_PRIME
    g = (d + b) % FIELD_PRIME
    f = (g - c) % FIELD_PRIME
    h = (d - b) % FIELD_PRIME
    return (
        e * f % FIELD_PRIME,
        g * h % FIELD_PRIME,
        f * g % FIELD_PRIME,
        e * h % FIELD_PRIME,
    )


def _scalar_mult(point: Point, scalar: int) -> Point:
    result = _IDENTITY
    addend = point
    while scalar:
        if scalar & 1:
            result = _point_add(result, addend)
        addend = _point_double(addend)
        scalar >>= 1
    return result


def _point_equal(left: Point, right: Point) -> bool:
    x1, y1, z1, _ = left
    x2, y2, z2, _ = right
    return (x1 * z2 - x2 * z1) % FIELD_PRIME == 0 and (y1 * z2 - y2 * z1) % FIELD_PRIME == 0


def _is_small_order(point: Point) -> bool:
    return _point_equal(_scalar_mult(point, 8), _IDENTITY)


def _encode_point(point: Point) -> bytes:
    x, y, z, _ = point
    z_inverse = _invert(z)
    x = x * z_inverse % FIELD_PRIME
    y = y * z_inverse % FIELD_PRIME
    encoded = y | ((x & 1) << 255)
    return encoded.to_bytes(PUBLIC_KEY_SIZE, "little")


def _decode_point(encoded: bytes) -> Point:
    if len(encoded) != PUBLIC_KEY_SIZE:
        raise Ed25519Error("Ed25519 point must be 32 bytes")
    value = int.from_bytes(encoded, "little")
    sign = value >> 255
    y = value & ((1 << 255) - 1)
    if y >= FIELD_PRIME:
        raise Ed25519Error("non-canonical Ed25519 point encoding")
    x = _x_recover(y)
    if (x & 1) != sign:
        x = FIELD_PRIME - x
    if x >= FIELD_PRIME:
        raise Ed25519Error("invalid Ed25519 point sign")
    if (-x * x + y * y - 1 - _D * x * x * y * y) % FIELD_PRIME != 0:
        raise Ed25519Error("point is not on the Ed25519 curve")
    return (x, y, 1, x * y % FIELD_PRIME)


def _clamped_scalar(seed: bytes) -> tuple[int, bytes]:
    digest = hashlib.sha512(seed).digest()
    scalar_bytes = bytearray(digest[:32])
    scalar_bytes[0] &= 248
    scalar_bytes[31] &= 127
    scalar_bytes[31] |= 64
    return int.from_bytes(scalar_bytes, "little"), digest[32:]


def generate_seed() -> bytes:
    """Return 32 bytes from the operating-system CSPRNG."""

    import secrets

    return secrets.token_bytes(SEED_SIZE)


def public_key_from_seed(seed: bytes) -> bytes:
    """Derive the 32-byte Ed25519 public key for a private seed."""

    if not isinstance(seed, bytes) or len(seed) != SEED_SIZE:
        raise Ed25519Error(f"Ed25519 seed must be {SEED_SIZE} bytes")
    scalar, _ = _clamped_scalar(seed)
    return _encode_point(_scalar_mult(_BASE, scalar))


def sign(seed: bytes, message: bytes) -> bytes:
    """Create a deterministic 64-byte Ed25519 signature over ``message``."""

    if not isinstance(seed, bytes) or len(seed) != SEED_SIZE:
        raise Ed25519Error(f"Ed25519 seed must be {SEED_SIZE} bytes")
    if not isinstance(message, bytes):
        raise Ed25519Error("message must be bytes")
    scalar, prefix = _clamped_scalar(seed)
    public_key = _encode_point(_scalar_mult(_BASE, scalar))
    nonce = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little")
    nonce %= GROUP_ORDER
    encoded_nonce = _encode_point(_scalar_mult(_BASE, nonce))
    challenge = int.from_bytes(
        hashlib.sha512(encoded_nonce + public_key + message).digest(), "little"
    )
    challenge %= GROUP_ORDER
    response = (nonce + challenge * scalar) % GROUP_ORDER
    return encoded_nonce + response.to_bytes(32, "little")


def verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Verify a signature.  Returns ``False`` for every malformed input."""

    if not isinstance(public_key, bytes) or len(public_key) != PUBLIC_KEY_SIZE:
        return False
    if not isinstance(signature, bytes) or len(signature) != SIGNATURE_SIZE:
        return False
    if not isinstance(message, bytes):
        return False
    try:
        public_point = _decode_point(public_key)
        nonce_point = _decode_point(signature[:32])
    except Ed25519Error:
        return False
    response = int.from_bytes(signature[32:], "little")
    if response >= GROUP_ORDER:
        return False
    if _is_small_order(public_point) or _is_small_order(nonce_point):
        return False
    challenge = int.from_bytes(
        hashlib.sha512(signature[:32] + public_key + message).digest(), "little"
    )
    challenge %= GROUP_ORDER
    left = _scalar_mult(_BASE, response)
    right = _point_add(nonce_point, _scalar_mult(public_point, challenge))
    return _point_equal(left, right)
