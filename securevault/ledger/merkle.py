"""RFC 6962-style Append-Only Merkle Tree with Inclusion & Consistency Proofs.

Key cryptographic properties:
  - Domain-separated SHA-256 hashing:
        leaf_hash(d)     = SHA-256(0x00 || d)
        node_hash(l, r)  = SHA-256(0x01 || l || r)
    Prevents second-preimage attacks where an internal node is forged as a leaf.
  - O(log N) Merkle Inclusion Proofs (audit paths).
  - O(log N) Merkle Consistency Proofs (proves tree of size m is an append-only
    prefix of tree of size n, guaranteeing no historical entries were rewritten).
  - Compatible with on-chain verification in contracts/AuditAnchor.sol.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import List, Sequence, Tuple


def hash_leaf(data: bytes) -> bytes:
    """RFC 6962 Section 2.1 leaf hash: SHA-256(0x00 || data)."""
    return hashlib.sha256(b"\x00" + data).digest()


def hash_children(left: bytes, right: bytes) -> bytes:
    """RFC 6962 Section 2.1 interior node hash: SHA-256(0x01 || left || right)."""
    return hashlib.sha256(b"\x01" + left + right).digest()


def _largest_power_of_two_less_than(n: int) -> int:
    """Return largest power of 2 strictly less than n (for n >= 2)."""
    k = 1
    while (k << 1) < n:
        k <<= 1
    return k


@dataclass(frozen=True)
class InclusionProof:
    """O(log N) Merkle inclusion proof for leaf at `leaf_index` in tree of `tree_size`."""
    leaf_index: int
    tree_size: int
    leaf_hash: str
    root_hash: str
    audit_path: List[str]  # Hex-encoded sibling hashes from leaf to root

    def to_dict(self) -> dict:
        return {
            "leaf_index": self.leaf_index,
            "tree_size": self.tree_size,
            "leaf_hash": self.leaf_hash,
            "root_hash": self.root_hash,
            "audit_path": self.audit_path,
        }


@dataclass(frozen=True)
class ConsistencyProof:
    """O(log N) Merkle consistency proof between tree sizes `first_size` <= `second_size`."""
    first_size: int
    second_size: int
    first_root: str
    second_root: str
    proof_hashes: List[str]

    def to_dict(self) -> dict:
        return {
            "first_size": self.first_size,
            "second_size": self.second_size,
            "first_root": self.first_root,
            "second_root": self.second_root,
            "proof_hashes": self.proof_hashes,
        }


class MerkleTree:
    """RFC 6962 Merkle Hash Tree supporting inclusion and consistency proofs."""

    def __init__(self, leaf_payloads: Sequence[bytes] = ()):
        self._leaf_hashes: List[bytes] = [hash_leaf(p) for p in leaf_payloads]

    @classmethod
    def from_leaf_hashes(cls, leaf_hashes: Sequence[bytes]) -> "MerkleTree":
        tree = cls()
        tree._leaf_hashes = list(leaf_hashes)
        return tree

    @property
    def size(self) -> int:
        return len(self._leaf_hashes)

    def append(self, payload: bytes) -> int:
        """Append a leaf payload and return its 0-based index."""
        self._leaf_hashes.append(hash_leaf(payload))
        return len(self._leaf_hashes) - 1

    def _mth(self, start: int, end: int) -> bytes:
        """Merkle Tree Hash over leaf slice [start, end)."""
        n = end - start
        if n == 0:
            return hashlib.sha256(b"").digest()
        if n == 1:
            return self._leaf_hashes[start]
        k = _largest_power_of_two_less_than(n)
        left = self._mth(start, start + k)
        right = self._mth(start + k, end)
        return hash_children(left, right)

    def root(self, up_to_size: int | None = None) -> bytes:
        """Return the 32-byte Merkle root (optionally for prefix of size `up_to_size`)."""
        n = self.size if up_to_size is None else up_to_size
        if n < 0 or n > self.size:
            raise ValueError(f"Invalid tree size {n} for tree of size {self.size}")
        return self._mth(0, n)

    def root_hex(self, up_to_size: int | None = None) -> str:
        return self.root(up_to_size).hex()

    # ------------------------------------------------------------------
    # RFC 6962 Inclusion Proof
    # ------------------------------------------------------------------

    def _audit_path(self, m: int, start: int, end: int) -> List[bytes]:
        """Compute RFC 6962 PATH(m, D[start:end])."""
        n = end - start
        if n <= 1:
            return []
        k = _largest_power_of_two_less_than(n)
        if m < k:
            return self._audit_path(m, start, start + k) + [self._mth(start + k, end)]
        else:
            return self._audit_path(m - k, start + k, end) + [self._mth(start, start + k)]

    def get_inclusion_proof(self, leaf_index: int, tree_size: int | None = None) -> InclusionProof:
        n = self.size if tree_size is None else tree_size
        if not (0 <= leaf_index < n <= self.size):
            raise ValueError(f"Invalid leaf_index={leaf_index} for tree_size={n}")
        path = self._audit_path(leaf_index, 0, n)
        return InclusionProof(
            leaf_index=leaf_index,
            tree_size=n,
            leaf_hash=self._leaf_hashes[leaf_index].hex(),
            root_hash=self.root(n).hex(),
            audit_path=[h.hex() for h in path],
        )

    @staticmethod
    def verify_inclusion_proof(proof: InclusionProof, raw_payload: bytes | None = None) -> bool:
        """Verify an RFC 6962 inclusion proof in O(log N) time."""
        if proof.tree_size <= 0 or not (0 <= proof.leaf_index < proof.tree_size):
            return False

        leaf_bytes = hash_leaf(raw_payload) if raw_payload is not None else bytes.fromhex(proof.leaf_hash)
        if raw_payload is not None and leaf_bytes.hex() != proof.leaf_hash:
            return False

        fn = proof.leaf_index
        sn = proof.tree_size - 1
        r = leaf_bytes

        for sibling_hex in proof.audit_path:
            sibling = bytes.fromhex(sibling_hex)
            if sn == 0:
                return False
            if (fn & 1) == 1 or fn == sn:
                r = hash_children(sibling, r)
                while fn != 0 and (fn & 1) == 0:
                    fn >>= 1
                    sn >>= 1
            else:
                r = hash_children(r, sibling)
            fn >>= 1
            sn >>= 1

        return sn == 0 and r.hex() == proof.root_hash

    # ------------------------------------------------------------------
    # RFC 6962 Consistency Proof
    # ------------------------------------------------------------------

    def _subproof(self, m: int, start: int, end: int, complete_subtree: bool) -> List[bytes]:
        """Compute RFC 6962 SUBPROOF(m, D[start:end], b)."""
        n = end - start
        if m == n:
            return [] if complete_subtree else [self._mth(start, end)]
        k = _largest_power_of_two_less_than(n)
        if m <= k:
            return self._subproof(m, start, start + k, complete_subtree) + [self._mth(start + k, end)]
        else:
            return self._subproof(m - k, start + k, end, False) + [self._mth(start, start + k)]

    def get_consistency_proof(self, first_size: int, second_size: int | None = None) -> ConsistencyProof:
        n = self.size if second_size is None else second_size
        if not (0 < first_size <= n <= self.size):
            raise ValueError(f"Require 0 < first_size <= second_size <= {self.size}")
        hashes = self._subproof(first_size, 0, n, True)
        return ConsistencyProof(
            first_size=first_size,
            second_size=n,
            first_root=self.root(first_size).hex(),
            second_root=self.root(n).hex(),
            proof_hashes=[h.hex() for h in hashes],
        )

    @staticmethod
    def verify_consistency_proof(proof: ConsistencyProof) -> bool:
        """Verify RFC 6962 consistency proof (proves append-only history)."""
        m = proof.first_size
        n = proof.second_size
        if m <= 0 or m > n:
            return False
        if m == n:
            return len(proof.proof_hashes) == 0 and proof.first_root == proof.second_root

        path = [bytes.fromhex(h) for h in proof.proof_hashes]
        if not path:
            return False

        # If m is a power of 2, prepend first_root as per RFC 6962-bis / Certificate Transparency
        is_pow2 = (m & (m - 1)) == 0
        if is_pow2:
            path = [bytes.fromhex(proof.first_root)] + path

        fn = m - 1
        sn = n - 1
        while (fn & 1) == 1:
            fn >>= 1
            sn >>= 1

        fr = path[0]
        sr = path[0]
        for c in path[1:]:
            if sn == 0:
                return False
            if (fn & 1) == 1 or fn == sn:
                fr = hash_children(c, fr)
                sr = hash_children(c, sr)
                while fn != 0 and (fn & 1) == 0:
                    fn >>= 1
                    sn >>= 1
            else:
                sr = hash_children(sr, c)
            fn >>= 1
            sn >>= 1

        return (
            sn == 0
            and fr.hex() == proof.first_root
            and sr.hex() == proof.second_root
        )
