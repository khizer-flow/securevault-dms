"""Standalone Trustless Cryptographic Verification Bundle (.aegisproof.json).

Allows any third-party auditor, courtroom, or evaluator to independently verify:
  1. Canonical audit event hash integrity (SHA-256)
  2. Ledger authority Ed25519 signature over the canonical event
  3. RFC 6962 O(log N) Merkle Inclusion Proof directly from the raw event bytes
  4. Optional owner Ed25519 non-repudiation signature over the document plaintext hash
  5. Optional live on-chain EVM verification against AuditAnchor.sol via any public RPC

Zero trust in the AegisLedger API server or SQLite database is required.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, Optional

from securevault.crypto.primitives import CryptoPrimitives
from securevault.ledger.audit_log import AuditEvent, AuditLedger
from securevault.ledger.merkle import InclusionProof, MerkleTree


def export_proof_bundle(ledger: AuditLedger, seq: int) -> Dict[str, Any]:
    """Export a self-contained .aegisproof.json bundle for audit event `seq`."""
    events = ledger.get_all_events()
    if not (0 <= seq < len(events)):
        raise ValueError(f"Audit event #{seq} not found (ledger size: {len(events)})")
    ev = events[seq]

    anchors = ledger.list_anchors()
    covering = [a for a in anchors if a["tree_size"] > seq]
    batch = covering[0] if covering else None

    tree = MerkleTree([e.canonical_payload() for e in events])
    proof_tree_size = batch["tree_size"] if batch else tree.size
    proof = tree.get_inclusion_proof(seq, tree_size=proof_tree_size)

    evm_anchor: Optional[Dict[str, Any]] = None
    if batch:
        explorer = ledger.evm.explorer_base_url
        evm_anchor = {
            "chain_name": batch["chain_name"],
            "contract_address": batch["contract_address"],
            "onchain_batch_id": batch["onchain_batch_id"],
            "tree_size": batch["tree_size"],
            "merkle_root": batch["merkle_root"],
            "block_number": batch["block_number"],
            "tx_hash": batch["tx_hash"],
            "anchor_signature_hex": batch["anchor_signature_hex"],
            "explorer_tx_url": f"{explorer}/tx/{batch['tx_hash']}" if explorer else None,
        }

    doc_attestation: Optional[Dict[str, Any]] = None
    if ev.target_doc_id is not None:
        row = ledger.db.fetch_one(
            """SELECT d.doc_uuid, d.version, d.sha256_plaintext, d.signature_hex, u.ed25519_public_key
               FROM documents d JOIN users u ON d.owner_id = u.id
               WHERE d.id = ?""",
            (ev.target_doc_id,),
        )
        if row:
            doc_attestation = {
                "doc_uuid": row[0],
                "version": row[1],
                "sha256_plaintext": row[2],
                "signature_hex": row[3],
                "owner_ed25519_public_key": row[4],
            }

    return {
        "schema": "aegisledger.proof.v1",
        "audit_event": ev.to_dict(),
        "ledger_public_key_pem": ledger.ledger_public_key_pem,
        "merkle_inclusion_proof": proof.to_dict(),
        "evm_anchor": evm_anchor,
        "document_attestation": doc_attestation,
    }


def verify_proof_bundle(bundle: Dict[str, Any], rpc_url: Optional[str] = None) -> Dict[str, Any]:
    """Independently verify a .aegisproof.json bundle without accessing the server or DB."""
    if bundle.get("schema") != "aegisledger.proof.v1":
        return {"valid": False, "errors": ["Unsupported or missing bundle schema"]}

    errors = []
    ev_data = bundle["audit_event"]
    ev = AuditEvent(
        seq=ev_data["seq"],
        timestamp=ev_data["timestamp"],
        actor_id=ev_data["actor_id"],
        actor_username=ev_data["actor_username"],
        action=ev_data["action"],
        target_doc_id=ev_data["target_doc_id"],
        metadata=ev_data["metadata"],
        prev_hash=ev_data["prev_hash"],
        entry_hash=ev_data["entry_hash"],
        signature_hex=ev_data["signature_hex"],
    )
    canonical = ev.canonical_payload()

    # 1. Verify SHA-256 entry hash
    entry_hash_ok = CryptoPrimitives.sha256_bytes(canonical) == ev.entry_hash
    if not entry_hash_ok:
        errors.append("Audit event canonical SHA-256 hash mismatch (tampered event payload)")

    # 2. Verify Ledger Ed25519 signature
    ledger_sig_ok = CryptoPrimitives.verify_ed25519(
        canonical, bytes.fromhex(ev.signature_hex), bundle["ledger_public_key_pem"]
    )
    if not ledger_sig_ok:
        errors.append("Invalid Ed25519 ledger authority signature")

    # 3. Verify RFC 6962 Merkle inclusion proof against raw canonical bytes
    p = bundle["merkle_inclusion_proof"]
    proof = InclusionProof(
        leaf_index=p["leaf_index"],
        tree_size=p["tree_size"],
        leaf_hash=p["leaf_hash"],
        root_hash=p["root_hash"],
        audit_path=p["audit_path"],
    )
    merkle_ok = MerkleTree.verify_inclusion_proof(proof, raw_payload=canonical)
    if not merkle_ok:
        errors.append("RFC 6962 Merkle inclusion proof verification failed")

    # 4. Verify optional document Ed25519 non-repudiation attestation
    doc_sig_ok: Optional[bool] = None
    doc_att = bundle.get("document_attestation")
    if doc_att:
        sig_msg = f"sv:doc-sig:{doc_att['doc_uuid']}:{doc_att['version']}:{doc_att['sha256_plaintext']}".encode("utf-8")
        doc_sig_ok = CryptoPrimitives.verify_ed25519(
            sig_msg, bytes.fromhex(doc_att["signature_hex"]), doc_att["owner_ed25519_public_key"]
        )
        if not doc_sig_ok:
            errors.append("Owner Ed25519 document non-repudiation signature failed")

    # 5. Check EVM anchor consistency (+ optional live RPC on-chain verification)
    anchor_root_match: Optional[bool] = None
    onchain_verified: Optional[bool] = None
    anchor = bundle.get("evm_anchor")
    if anchor:
        anchor_root_match = (
            anchor["merkle_root"].removeprefix("0x") == proof.root_hash.removeprefix("0x")
            and anchor["tree_size"] == proof.tree_size
        )
        if not anchor_root_match:
            errors.append("Merkle proof root/size does not match recorded EVM anchor checkpoint")

        if rpc_url:
            from web3 import Web3

            artifact_path = Path(__file__).resolve().parents[2] / "contracts" / "AuditAnchor.json"
            abi = json.loads(artifact_path.read_text(encoding="utf-8"))["abi"]
            w3 = Web3(Web3.HTTPProvider(rpc_url))
            contract = w3.eth.contract(
                address=Web3.to_checksum_address(anchor["contract_address"]), abi=abi
            )
            onchain_verified = bool(
                contract.functions.verifyInclusionProof(
                    int(anchor["onchain_batch_id"]),
                    int(proof.leaf_index),
                    bytes.fromhex(proof.leaf_hash),
                    [bytes.fromhex(h) for h in proof.audit_path],
                ).call()
            )
            if not onchain_verified:
                errors.append("Live EVM AuditAnchor.verifyInclusionProof() returned False")

    return {
        "valid": len(errors) == 0,
        "checks": {
            "entry_hash_sha256": entry_hash_ok,
            "ledger_ed25519_signature": ledger_sig_ok,
            "rfc6962_merkle_inclusion": merkle_ok,
            "document_ed25519_attestation": doc_sig_ok,
            "evm_anchor_root_match": anchor_root_match,
            "live_evm_rpc_verified": onchain_verified,
        },
        "errors": errors,
    }
