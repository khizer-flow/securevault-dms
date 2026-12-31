"""PADME Length-Hiding Padding (PURBs, USENIX Security 2019).

Mitigates ciphertext length / compression-ratio side-channel leakage when using
Compress-then-Encrypt (zlib -> AES-256-GCM) by padding payloads to the next
PADME bucket size with at most O(log log N) information leakage and <= 12%
worst-case space overhead.

Reference:
    Nikitin, Barman, Lueks, Underwood, Hubaux, Ford (USENIX Security 2019),
    "Reducing Metadata Leakage from Encrypted Files and Communication with PURBs."
"""

from __future__ import annotations

import math
import struct

_HEADER_LEN = 4  # 32-bit big-endian original payload length


def padme_padded_length(length: int) -> int:
    """Compute the PADME padded length for an input of `length` bytes."""
    if length <= 0:
        return 1
    e = int(math.floor(math.log2(length)))
    s = int(math.floor(math.log2(e))) + 1 if e > 0 else 1
    last_bits = e - s
    if last_bits <= 0:
        return length
    bit_mask = (1 << last_bits) - 1
    return (length + bit_mask) & ~bit_mask


def padme_pad(data: bytes) -> bytes:
    """Prefix 4-byte original length and zero-pad to the next PADME bucket."""
    total_unpadded = _HEADER_LEN + len(data)
    target_len = max(total_unpadded, padme_padded_length(total_unpadded))
    pad_len = target_len - total_unpadded
    return struct.pack(">I", len(data)) + data + (b"\x00" * pad_len)


def padme_unpad(padded: bytes) -> bytes:
    """Verify length header and strip PADME padding."""
    if len(padded) < _HEADER_LEN:
        raise ValueError("Padded payload too short to contain PADME length header")
    (orig_len,) = struct.unpack(">I", padded[:_HEADER_LEN])
    if _HEADER_LEN + orig_len > len(padded):
        raise ValueError("Corrupted PADME length header")
    return padded[_HEADER_LEN : _HEADER_LEN + orig_len]
