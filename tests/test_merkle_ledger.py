"""Tests for RFC 6962 Merkle Tree proofs & Tamper-Evident Signed Audit Ledger."""

from securevault.ledger.audit_log import AuditLedger
from securevault.ledger.merkle import MerkleTree
from securevault.storage.database import Database


def test_merkle_inclusion_and_consistency_proofs():
    payloads = [f"audit-event-{i}".encode("utf-8") for i in range(19)]
    tree = MerkleTree(payloads)

    # Every leaf's inclusion proof must verify
    for i, payload in enumerate(payloads):
        proof = tree.get_inclusion_proof(i)
        assert MerkleTree.verify_inclusion_proof(proof, raw_payload=payload)
        # Tampered payload must fail
        assert not MerkleTree.verify_inclusion_proof(proof, raw_payload=payload + b"!")

    # Consistency proofs across arbitrary prefix sizes (including powers of 2 and non-powers of 2)
    for m in (1, 2, 3, 4, 7, 8, 13, 16, 19):
        cproof = tree.get_consistency_proof(m, 19)
        assert MerkleTree.verify_consistency_proof(cproof)


def test_audit_ledger_detects_database_tampering(tmp_path):
    db = Database(tmp_path / "ledger.db")
    ledger = AuditLedger(db)

    for i in range(6):
        ledger.append_event(actor_id=1, actor_username="alice", action="upload", target_doc_id=i + 1)

    anchor = ledger.anchor_current_root()
    assert anchor["tree_size"] == 6

    ledger.append_event(actor_id=1, actor_username="alice", action="download", target_doc_id=1)
    report_ok = ledger.verify_full_integrity()
    assert report_ok["valid"] is True
    assert report_ok["entries_verified"] == 7
    assert report_ok["anchors_verified"] == 1

    # Adversary directly tampers with SQLite row #2 (e.g., hiding a malicious delete)
    db.execute("UPDATE audit_entries SET action = 'search' WHERE seq = 2")

    report_tampered = ledger.verify_full_integrity()
    assert report_tampered["valid"] is False
    assert any("tampered" in e.lower() or "signature" in e.lower() or "consistency" in e.lower() for e in report_tampered["errors"])


def test_real_evm_solidity_onchain_inclusion_verification(tmp_path):
    """Deploys real compiled AuditAnchor.sol bytecode to py-evm, anchors a Merkle root,
    and executes Solidity verifyInclusionProof() directly on the EVM."""
    db = Database(tmp_path / "evm_test.db")
    ledger = AuditLedger(db)

    for i in range(9):
        ledger.append_event(actor_id=1, actor_username="alice", action="upload", target_doc_id=i + 1)

    anchor = ledger.anchor_current_root()
    assert anchor["status"] == "CONFIRMED"
    assert anchor["block_number"] >= 1
    assert anchor["gas_used"] > 21000
    assert anchor["contract_address"].startswith("0x")

    # Verify every single anchored event directly inside AuditAnchor.sol on the EVM!
    for seq in range(9):
        res = ledger.verify_event_onchain(seq)
        assert res["anchored"] is True
        assert res["offchain_verified"] is True
        assert res["onchain_verified"] is True

    # Negative test: forged leaf hash MUST return False from AuditAnchor.sol on EVM
    proof = ledger.get_inclusion_proof(3)
    forged_leaf = "ff" * 32
    assert ledger.evm.verify_inclusion_onchain(
        onchain_batch_id=anchor["onchain_batch_id"],
        leaf_index=proof.leaf_index,
        leaf_hash_hex=forged_leaf,
        audit_path_hex=proof.audit_path,
    ) is False


def test_offline_proof_bundle_export_and_tamper_detection(tmp_path):
    from securevault.ledger.proof_bundle import export_proof_bundle, verify_proof_bundle

    db = Database(tmp_path / "bundle.db")
    ledger = AuditLedger(db)
    for i in range(5):
        ledger.append_event(actor_id=1, actor_username="alice", action="upload", target_doc_id=None, metadata={"idx": i})
    ledger.anchor_current_root()

    bundle = export_proof_bundle(ledger, 2)
    report = verify_proof_bundle(bundle)
    assert report["valid"] is True
    assert report["checks"]["entry_hash_sha256"] is True
    assert report["checks"]["ledger_ed25519_signature"] is True
    assert report["checks"]["rfc6962_merkle_inclusion"] is True
    assert report["checks"]["evm_anchor_root_match"] is True

    # Tampering with a single field in the offline bundle MUST fail verification
    bundle["audit_event"]["action"] = "delete"
    bad_report = verify_proof_bundle(bundle)
    assert bad_report["valid"] is False
    assert bad_report["checks"]["entry_hash_sha256"] is False
    assert bad_report["checks"]["rfc6962_merkle_inclusion"] is False
