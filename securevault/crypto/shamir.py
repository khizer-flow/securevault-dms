"""Shamir's Secret Sharing (k-of-n threshold scheme) over GF(2^8).

Implements byte-wise polynomial interpolation over the Rijndael finite field
GF(2^8) with irreducible polynomial x^8 + x^4 + x^3 + x + 1 (0x11B).
Used for zero-trust threshold recovery of a user's master recovery key:
  - Any k shares reconstruct the exact secret.
  - Any k-1 shares reveal zero information (information-theoretic security).
"""

from __future__ import annotations

import base64
import secrets
from dataclasses import dataclass
from typing import List, Sequence

# Irreducible polynomial for GF(2^8): x^8 + x^4 + x^3 + x + 1
_GF256_POLY = 0x11B


def _gf_add(a: int, b: int) -> int:
    return a ^ b


def _gf_mul(a: int, b: int) -> int:
    """Multiplication in GF(2^8) using Russian peasant algorithm."""
    result = 0
    for _ in range(8):
        if b & 1:
            result ^= a
        hi_bit = a & 0x80
        a = (a << 1) & 0xFF
        if hi_bit:
            a ^= (_GF256_POLY & 0xFF)
        b >>= 1
    return result


def _gf_pow(base: int, exp: int) -> int:
    result = 1
    while exp > 0:
        if exp & 1:
            result = _gf_mul(result, base)
        base = _gf_mul(base, base)
        exp >>= 1
    return result


def _gf_inv(a: int) -> int:
    """Multiplicative inverse in GF(2^8): a^(254) = a^(-1) by Fermat's Little Theorem."""
    if a == 0:
        raise ZeroDivisionError("Cannot invert 0 in GF(2^8)")
    return _gf_pow(a, 254)


def _eval_poly(coeffs: Sequence[int], x: int) -> int:
    """Evaluate polynomial with coefficients [a_0, a_1, ..., a_{k-1}] at x using Horner's method."""
    acc = 0
    for coeff in reversed(coeffs):
        acc = _gf_add(_gf_mul(acc, x), coeff)
    return acc


def _lagrange_interpolate_at_zero(xs: Sequence[int], ys: Sequence[int]) -> int:
    """Reconstruct f(0) from k distinct points (x_i, y_i) in GF(2^8)."""
    secret_byte = 0
    k = len(xs)
    for i in range(k):
        num = 1
        den = 1
        xi = xs[i]
        for j in range(k):
            if i == j:
                continue
            xj = xs[j]
            num = _gf_mul(num, xj)              # (0 - x_j) = x_j in GF(2^8)
            den = _gf_mul(den, _gf_add(xi, xj)) # (x_i - x_j) = x_i ^ x_j
        basis = _gf_mul(num, _gf_inv(den))
        secret_byte = _gf_add(secret_byte, _gf_mul(ys[i], basis))
    return secret_byte


@dataclass(frozen=True)
class SecretShare:
    """A single (index, payload) share."""
    index: int       # 1..255
    threshold: int   # k
    total: int       # n
    data: bytes

    def encode(self) -> str:
        """Compact portable share token: svshare:v1:<k>:<n>:<idx>:<b64>."""
        b64 = base64.urlsafe_b64encode(self.data).decode("ascii")
        return f"svshare:v1:{self.threshold}:{self.total}:{self.index}:{b64}"

    @classmethod
    def decode(cls, token: str) -> "SecretShare":
        parts = token.strip().split(":")
        if len(parts) != 6 or parts[0] != "svshare" or parts[1] != "v1":
            raise ValueError("Invalid Shamir share format")
        k = int(parts[2])
        n = int(parts[3])
        idx = int(parts[4])
        data = base64.urlsafe_b64decode(parts[5].encode("ascii"))
        return cls(index=idx, threshold=k, total=n, data=data)


class ShamirSecretSharing:
    """Threshold secret sharing over GF(2^8)."""

    @staticmethod
    def split(secret: bytes, threshold: int, total_shares: int) -> List[SecretShare]:
        """Split arbitrary-length secret into n shares with recovery threshold k."""
        if not secret:
            raise ValueError("Secret cannot be empty")
        if not (2 <= threshold <= total_shares <= 255):
            raise ValueError("Require 2 <= threshold <= total_shares <= 255")

        share_buffers = [bytearray(len(secret)) for _ in range(total_shares)]

        for byte_pos, secret_byte in enumerate(secret):
            # Random degree-(k-1) polynomial with constant term = secret_byte
            coeffs = [secret_byte] + [secrets.randbelow(256) for _ in range(threshold - 1)]
            for idx in range(1, total_shares + 1):
                share_buffers[idx - 1][byte_pos] = _eval_poly(coeffs, idx)

        return [
            SecretShare(
                index=idx,
                threshold=threshold,
                total=total_shares,
                data=bytes(share_buffers[idx - 1]),
            )
            for idx in range(1, total_shares + 1)
        ]

    @staticmethod
    def combine(shares: Sequence[SecretShare]) -> bytes:
        """Reconstruct secret from at least k distinct shares."""
        if len(shares) < 2:
            raise ValueError("At least 2 shares are required")

        threshold = shares[0].threshold
        if len(shares) < threshold:
            raise ValueError(f"Insufficient shares: need at least {threshold}, got {len(shares)}")

        secret_len = len(shares[0].data)
        seen_indices = set()
        for s in shares:
            if len(s.data) != secret_len:
                raise ValueError("All shares must have identical length")
            if s.index in seen_indices or not (1 <= s.index <= 255):
                raise ValueError(f"Invalid or duplicate share index: {s.index}")
            seen_indices.add(s.index)

        selected = shares[:threshold]
        xs = [s.index for s in selected]
        recovered = bytearray(secret_len)

        for byte_pos in range(secret_len):
            ys = [s.data[byte_pos] for s in selected]
            recovered[byte_pos] = _lagrange_interpolate_at_zero(xs, ys)

        return bytes(recovered)
