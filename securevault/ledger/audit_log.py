"""Tamper-evident Ed25519-signed Audit Ledger with Merkle Proofs & Anchor Batches.

Every security-relevant action (register, login, failed_login, upload, download,
share, revoke, delete, search, key_recovery) is canonicalized into JSON, linked
to the previous entry's hash, signed by the Ledger's Ed25519 authority key, and
committed into an RFC 6962 Merkle Tree.

Periodic Merkle roots are exported as `anchor_batches` ready for on-chain
anchoring via `contracts/AuditAnchor.sol`.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from securevault.crypto.primitives import CryptoPrimitives
from securevault.ledger.merkle import ConsistencyProof, InclusionProof, MerkleTree


@dataclass
class AuditEvent:
    seq: int
    timestamp: float
    actor_id: Optional[int]
    actor_username: str
    action: str
    target_doc_id: Optional[int]
    metadata: Dict[str, Any]
    prev_hash: str
    entry_hash: str
    signature_hex: str

    def canonical_payload(self) -> bytes:
        obj = {
            "seq": self.seq,
            "timestamp": round(self.timestamp, 6),
            "actor_id": self.actor_id,
            "actor_username": self.actor_username,
            "action": self.action,
            "target_doc_id": self.target_doc_id,
            "metadata": self.metadata,
            "prev_hash": self.prev_hash,
        }
        return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def to_dict(self) -> dict:
        return {
            "seq": self.seq,
            "timestamp": self.timestamp,
            "actor_id": self.actor_id,
            "actor_username": self.actor_username,
            "action": self.action,
            "target_doc_id": self.target_doc_id,
            "metadata": self.metadata,
            "prev_hash": self.prev_hash,
            "entry_hash": self.entry_hash,
            "signature_hex": self.signature_hex,
        }


class AuditLedger:
    """Append-only signed audit log backed by SQLite + RFC 6962 Merkle Tree."""

    GENESIS_HASH = "0" * 64

    def __init__(self, db):
        self.db = db
        self._signing_priv_pem, self._signing_pub_pem = self._load_or_create_ledger_key()

    def _load_or_create_ledger_key(self):
        row = self.db.fetch_one(
            "SELECT private_key_pem, public_key_pem FROM ledger_keys WHERE id = 1"
        )
        if row:
            return row[0].encode("utf-8"), row[1]
        priv_pem, pub_pem = CryptoPrimitives.generate_ed25519_keypair()
        self.db.execute(
            "INSERT INTO ledger_keys (id, private_key_pem, public_key_pem) VALUES (1, ?, ?)",
            (priv_pem.decode("utf-8"), pub_pem),
        )
        return priv_pem, pub_pem

    @property
    def ledger_public_key_pem(self) -> str:
        return self._signing_pub_pem

    def append_event(
        self,
        actor_id: Optional[int],
        actor_username: str,
        action: str,
        target_doc_id: Optional[int] = None,
        metadata: Optional[Dict[str, Any]] = None,
        timestamp: Optional[float] = None,
    ) -> AuditEvent:
        """Append a signed, hash-chained audit entry."""
        ts = round(time.time() if timestamp is None else timestamp, 6)
        meta = metadata or {}

        last = self.db.fetch_one(
            "SELECT seq, entry_hash FROM audit_entries ORDER BY seq DESC LIMIT 1"
        )
        next_seq = 0 if last is None else last[0] + 1
        prev_hash = self.GENESIS_HASH if last is None else last[1]

        draft = AuditEvent(
            seq=next_seq,
            timestamp=ts,
            actor_id=actor_id,
            actor_username=actor_username,
            action=action,
            target_doc_id=target_doc_id,
            metadata=meta,
            prev_hash=prev_hash,
            entry_hash="",
            signature_hex="",
        )
        payload = draft.canonical_payload()
        entry_hash = CryptoPrimitives.sha256_bytes(payload)
        sig_hex = CryptoPrimitives.sign_ed25519(payload, self._signing_priv_pem).hex()

        draft.entry_hash = entry_hash
        draft.signature_hex = sig_hex

        self.db.execute(
            """INSERT INTO audit_entries
               (seq, timestamp, actor_id, actor_username, action, target_doc_id,
                metadata_json, prev_hash, entry_hash, signature_hex)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                draft.seq,
                draft.timestamp,
                draft.actor_id,
                draft.actor_username,
                draft.action,
                draft.target_doc_id,
                json.dumps(draft.metadata, sort_keys=True),
                draft.prev_hash,
                draft.entry_hash,
                draft.signature_hex,
            ),
        )
        return draft

    def get_all_events(self) -> List[AuditEvent]:
        rows = self.db.fetch_all(
            """SELECT seq, timestamp, actor_id, actor_username, action, target_doc_id,
                      metadata_json, prev_hash, entry_hash, signature_hex
               FROM audit_entries ORDER BY seq ASC"""
        )
        events = []
        for r in rows:
            events.append(
                AuditEvent(
                    seq=r[0],
                    timestamp=r[1],
                    actor_id=r[2],
                    actor_username=r[3],
                    action=r[4],
                    target_doc_id=r[5],
                    metadata=json.loads(r[6]),
                    prev_hash=r[7],
                    entry_hash=r[8],
                    signature_hex=r[9],
                )
            )
        return events

    def build_merkle_tree(self) -> MerkleTree:
        events = self.get_all_events()
        return MerkleTree([e.canonical_payload() for e in events])

    def get_merkle_root(self) -> dict:
        tree = self.build_merkle_tree()
        return {
            "tree_size": tree.size,
            "merkle_root": tree.root_hex(),
            "ledger_public_key": self._signing_pub_pem,
        }

    def get_inclusion_proof(self, seq: int) -> InclusionProof:
        tree = self.build_merkle_tree()
        return tree.get_inclusion_proof(seq)

    def get_consistency_proof(self, first_size: int, second_size: Optional[int] = None) -> ConsistencyProof:
        tree = self.build_merkle_tree()
        return tree.get_consistency_proof(first_size, second_size)

    def verify_full_integrity(self) -> dict:
        """Independently verify every hash-chain link, Ed25519 signature, and Merkle root."""
        events = self.get_all_events()
        expected_prev = self.GENESIS_HASH
        errors: List[str] = []

        for idx, ev in enumerate(events):
            if ev.seq != idx:
                errors.append(f"Sequence gap at index {idx}: found seq={ev.seq}")
            if ev.prev_hash != expected_prev:
                errors.append(f"Broken hash chain at seq={ev.seq}")
            payload = ev.canonical_payload()
            recomputed = CryptoPrimitives.sha256_bytes(payload)
            if recomputed != ev.entry_hash:
                errors.append(f"Entry hash mismatch (tampered payload) at seq={ev.seq}")
            if not CryptoPrimitives.verify_ed25519(
                payload, bytes.fromhex(ev.signature_hex), self._signing_pub_pem
            ):
                errors.append(f"Invalid Ed25519 signature at seq={ev.seq}")
            expected_prev = ev.entry_hash

        tree = MerkleTree([e.canonical_payload() for e in events])

        # Also verify every previously anchored Merkle root is consistent with current tree
        anchors = self.list_anchors()
        for anchor in anchors:
            a_size = anchor["tree_size"]
            a_root = anchor["merkle_root"]
            if a_size > tree.size:
                errors.append(f"Ledger rollback detected: anchor batch #{anchor['batch_id']} expects size {a_size} > current {tree.size}")
            else:
                cproof = tree.get_consistency_proof(a_size, tree.size)
                if cproof.first_root != a_root or not MerkleTree.verify_consistency_proof(cproof):
                    errors.append(f"Consistency proof failed against anchor batch #{anchor['batch_id']}")

        return {
            "valid": len(errors) == 0,
            "entries_verified": len(events),
            "anchors_verified": len(anchors),
            "merkle_root": tree.root_hex(),
            "errors": errors,
        }

    def anchor_current_root(self, chain_name: str = "evm-local-simulator") -> dict:
        """Create a signed Merkle root checkpoint for on-chain AuditAnchor.sol submission."""
        tree = self.build_merkle_tree()
        if tree.size == 0:
            raise ValueError("Cannot anchor an empty audit ledger")

        root_hex = tree.root_hex()
        ts = round(time.time(), 6)
        anchor_msg = f"securevault:anchor:{tree.size}:{root_hex}:{ts}".encode("utf-8")
        sig_hex = CryptoPrimitives.sign_ed25519(anchor_msg, self._signing_priv_pem).hex()
        # Deterministic simulated EVM tx hash (replaced by real tx_hash when broadcast via web3/Foundry)
        tx_hash = "0x" + CryptoPrimitives.sha256_bytes(anchor_msg + bytes.fromhex(sig_hex))

        cur = self.db.execute(
            """INSERT INTO anchor_batches
               (tree_size, merkle_root, anchor_signature_hex, chain_name, tx_hash, anchored_at)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (tree.size, root_hex, sig_hex, chain_name, tx_hash, ts),
        )
        return {
            "batch_id": cur.lastrowid,
            "tree_size": tree.size,
            "merkle_root": "0x" + root_hex,
            "anchor_signature_hex": sig_hex,
            "chain_name": chain_name,
            "tx_hash": tx_hash,
            "anchored_at": ts,
            "solidity_calldata_args": {
                "treeSize": tree.size,
                "merkleRoot": "0x" + root_hex,
            },
        }

    def list_anchors(self) -> List[dict]:
        rows = self.db.fetch_all(
            """SELECT id, tree_size, merkle_root, anchor_signature_hex, chain_name, tx_hash, anchored_at
               FROM anchor_batches ORDER BY id DESC"""
        )
        return [
            {
                "batch_id": r[0],
                "tree_size": r[1],
                "merkle_root": r[2],
                "anchor_signature_hex": r[3],
                "chain_name": r[4],
                "tx_hash": r[5],
                "anchored_at": r[6],
            }
            for r in rows
        ]
