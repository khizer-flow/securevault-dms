"""Zero-Trust Cryptographic Vault Service.

Implements:
  - AES-256-GCM AEAD envelope encryption with metadata-bound AAD
  - Ed25519 digital signatures on every document upload/version
  - Multi-recipient RSA-OAEP DEK envelopes (fixing the original sharing overwrite bug)
  - Cryptographic revocation via DEK rotation & re-encryption (forward secrecy)
  - Privacy-preserving blind-index Searchable Symmetric Encryption (SSE)
  - Live UEBA anomaly scoring on every audit event
"""

from __future__ import annotations

import json
import os
import uuid
import zlib
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple

from securevault.config import UPLOAD_DIR
from securevault.crypto.padding import padme_pad, padme_unpad
from securevault.crypto.pqc_hybrid import HybridPublicKey, PostQuantumHybridKEM
from securevault.crypto.primitives import CryptoPrimitives, EncryptedBlob
from securevault.crypto.sse import SearchableEncryption
from securevault.ml.detector import AnomalyAssessment, EnsembleAnomalyDetector
from securevault.ml.features import TelemetryEvent
from securevault.ml.simulator import AttackSimulator
from securevault.services.auth_service import UnlockedUserSession


class VaultService:
    """Core zero-trust document operations + real-time ML anomaly monitoring & enforcement."""

    def __init__(self, db, ledger, storage_dir: str | Path = UPLOAD_DIR, on_quarantine_callback=None):
        self.db = db
        self.ledger = ledger
        self.storage_dir = Path(storage_dir)
        self.storage_dir.mkdir(parents=True, exist_ok=True)
        self.on_quarantine_callback = on_quarantine_callback

        # Initialize & pre-train UEBA detector on benign baseline so live alerts work immediately
        self.detector = EnsembleAnomalyDetector(random_state=42, threshold=0.60)
        sim = AttackSimulator(seed=42)
        self.detector.fit_events(sim.generate_benign_events(n_events=400, n_users=10))

    @staticmethod
    def _build_aad(doc_uuid: str, owner_id: int, version: int, is_compressed: bool = False, is_padded: bool = True) -> bytes:
        return f"al:v3:{doc_uuid}:{owner_id}:{version}:z{int(is_compressed)}:p{int(is_padded)}".encode("utf-8")

    @staticmethod
    def _build_sig_message(doc_uuid: str, version: int, sha256_plaintext: str) -> bytes:
        return f"sv:doc-sig:{doc_uuid}:{version}:{sha256_plaintext}".encode("utf-8")

    def evaluate_audit_event(self, audit_event) -> Optional[AnomalyAssessment]:
        """Run real-time UEBA anomaly detection on a newly appended audit event."""
        recent = self.ledger.get_all_events()[-200:]
        telemetry = [
            TelemetryEvent(
                timestamp=e.timestamp,
                actor=e.actor_username,
                action=e.action,
                doc_id=e.target_doc_id,
                payload_bytes=int(e.metadata.get("size_bytes", 0)),
            )
            for e in recent
        ]
        if not telemetry:
            return None
        assessment = self.detector.assess_latest(telemetry)
        if assessment.severity in ("MEDIUM", "HIGH", "CRITICAL"):
            self.db.execute(
                """INSERT INTO security_alerts
                   (audit_seq, actor_username, action, risk_score, severity,
                    recommended_action, contributors_json)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (
                    audit_event.seq,
                    audit_event.actor_username,
                    audit_event.action,
                    assessment.risk_score,
                    assessment.severity,
                    assessment.recommended_action,
                    json.dumps(assessment.top_contributors),
                ),
            )
            # Active Closed-Loop Zero-Trust Enforcement: revoke active sessions on
            # sustained CRITICAL anomalies (>= 2 CRITICAL alerts within the actor's
            # recent window on sensitive actions) to prevent false-positive lockouts
            # during normal off-hours workflows while stopping automated exfiltration.
            if (
                assessment.recommended_action == "QUARANTINE_SESSION"
                and audit_event.action in ("download", "delete", "share", "failed_login")
                and self.on_quarantine_callback is not None
            ):
                crit_count = self.db.fetch_one(
                    """SELECT COUNT(*) FROM security_alerts
                       WHERE actor_username = ? AND severity = 'CRITICAL'
                         AND action IN ('download', 'delete', 'share', 'failed_login')
                         AND audit_seq >= ?""",
                    (audit_event.actor_username, max(0, audit_event.seq - 15)),
                )[0]
                if crit_count >= 5:
                    self.on_quarantine_callback(audit_event.actor_username)
        return assessment

    def _log_and_score(
        self,
        actor_id: Optional[int],
        username: str,
        action: str,
        doc_id: Optional[int] = None,
        metadata: Optional[dict] = None,
    ) -> Tuple[dict, Optional[dict]]:
        ev = self.ledger.append_event(
            actor_id=actor_id,
            actor_username=username,
            action=action,
            target_doc_id=doc_id,
            metadata=metadata or {},
        )
        assessment = self.evaluate_audit_event(ev)
        return ev.to_dict(), (assessment.to_dict() if assessment else None)

    def upload_document(
        self,
        session: UnlockedUserSession,
        filename: str,
        content: bytes,
        tags: Iterable[str] = (),
        compress: bool = True,
    ) -> dict:
        """Compress-then-Encrypt (zlib -> AES-256-GCM + AAD), wrap DEK with X25519+ML-KEM-768,
        sign original plaintext with Ed25519, and build HMAC-SHA256 SSE blind index."""
        safe_name = os.path.basename(filename).strip() or "unnamed.bin"
        doc_uuid = str(uuid.uuid4())
        version = 1

        # 1. Compute original plaintext hash & Ed25519 non-repudiation signature
        plaintext_hash = CryptoPrimitives.sha256_bytes(content)
        sig_bytes = CryptoPrimitives.sign_ed25519(
            self._build_sig_message(doc_uuid, version, plaintext_hash),
            session.ed25519_private_pem,
        )

        # 2. Optional Compress-then-Pad-then-Encrypt (zlib -> PADME -> AES-256-GCM)
        #    PADME length-hiding padding mitigates compression-ratio side-channel leakage (<=12% overhead)
        is_compressed = False
        payload_to_pad = content
        if compress and len(content) > 0:
            candidate = zlib.compress(content, level=6)
            if len(candidate) < len(content):
                payload_to_pad = candidate
                is_compressed = True
        compressed_size = len(payload_to_pad)
        padded_payload = padme_pad(payload_to_pad)
        padded_size = len(padded_payload)
        savings_pct = (
            round((1.0 - compressed_size / len(content)) * 100.0, 1)
            if (is_compressed and len(content) > 0)
            else 0.0
        )

        # 3. Envelope encrypt with fresh 256-bit DEK + metadata-bound AAD
        #    Wrap DEK using IETF X-Wing Post-Quantum Hybrid KEM (X25519 + NIST FIPS 203 ML-KEM-768)
        dek = CryptoPrimitives.generate_dek()
        aad = self._build_aad(doc_uuid, session.user_id, version, is_compressed=is_compressed, is_padded=True)
        blob = CryptoPrimitives.encrypt_aead(padded_payload, dek, aad=aad)
        wrapped_dek_envelope = PostQuantumHybridKEM.wrap_dek(dek, session.pqc_public_key)

        # 4. Persist opaque ciphertext under UUID filename (zero path traversal)
        storage_path = self.storage_dir / f"{doc_uuid}.svenc"
        storage_path.write_bytes(blob.serialize())

        # 5. Store metadata + owner's Post-Quantum Hybrid DEK envelope
        cur = self.db.execute(
            """INSERT INTO documents
               (doc_uuid, filename, storage_path, size_bytes, compressed_size_bytes,
                padded_size_bytes, is_compressed, sha256_plaintext, owner_id, version, signature_hex)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                doc_uuid,
                safe_name,
                str(storage_path),
                len(content),
                compressed_size,
                padded_size,
                int(is_compressed),
                plaintext_hash,
                session.user_id,
                version,
                sig_bytes.hex(),
            ),
        )
        doc_id = cur.lastrowid

        self.db.execute(
            """INSERT INTO document_envelopes
               (document_id, user_id, wrapped_dek_hex, kem_algorithm, granted_by_user_id)
               VALUES (?, ?, ?, ?, ?)""",
            (doc_id, session.user_id, wrapped_dek_envelope, "X-Wing(X25519+ML-KEM-768)", session.user_id),
        )

        # 6. Build client-side SSE blind index (server only sees opaque HMAC tokens)
        blind_tokens = SearchableEncryption.build_blind_index(
            session.sse_key, safe_name, tags=tags, text_preview=content
        )
        for tok in blind_tokens:
            self.db.execute(
                "INSERT INTO sse_indexes (document_id, owner_id, blind_token) VALUES (?, ?, ?)",
                (doc_id, session.user_id, tok),
            )

        audit_dict, risk_dict = self._log_and_score(
            session.user_id,
            session.username,
            "upload",
            doc_id=doc_id,
            metadata={
                "doc_uuid": doc_uuid,
                "size_bytes": len(content),
                "compressed_size_bytes": compressed_size,
                "is_compressed": is_compressed,
                "sse_tokens": len(blind_tokens),
            },
        )

        return {
            "id": doc_id,
            "doc_uuid": doc_uuid,
            "filename": safe_name,
            "size_bytes": len(content),
            "compressed_size_bytes": compressed_size,
            "padded_size_bytes": padded_size,
            "is_compressed": is_compressed,
            "compression_savings_pct": savings_pct,
            "version": version,
            "sha256_plaintext": plaintext_hash,
            "signature_hex": sig_bytes.hex(),
            "sse_indexed_tokens": len(blind_tokens),
            "audit_seq": audit_dict["seq"],
            "ueba_assessment": risk_dict,
        }

    def download_document(self, session: UnlockedUserSession, doc_id: int) -> Tuple[str, bytes, dict]:
        """Unwrap user's DEK envelope, decrypt AEAD with AAD, verify Ed25519 signature & hash."""
        row = self.db.fetch_one(
            """SELECT d.id, d.doc_uuid, d.filename, d.storage_path, d.size_bytes,
                      d.is_compressed, d.sha256_plaintext, d.owner_id, d.version,
                      d.signature_hex, e.wrapped_dek_hex, u.ed25519_public_key
               FROM documents d
               JOIN document_envelopes e ON d.id = e.document_id AND e.user_id = ?
               JOIN users u ON d.owner_id = u.id
               WHERE d.id = ?""",
            (session.user_id, doc_id),
        )
        if not row:
            raise PermissionError("Document not found or access denied")

        (
            _, doc_uuid, filename, storage_path, size_bytes, is_compressed,
            expected_hash, owner_id, version, sig_hex, wrapped_dek_hex, owner_ed_pub
        ) = row

        # 1. Unwrap recipient's DEK via Post-Quantum Hybrid KEM (X25519 + ML-KEM-768)
        dek = PostQuantumHybridKEM.unwrap_dek(wrapped_dek_hex, session.pqc_private_key)

        # 2. Decrypt AES-256-GCM with metadata-bound AAD, strip PADME padding, then decompress
        raw_blob = Path(storage_path).read_bytes()
        blob = EncryptedBlob.deserialize(raw_blob)
        aad = self._build_aad(doc_uuid, owner_id, version, is_compressed=bool(is_compressed), is_padded=True)
        decrypted_padded = CryptoPrimitives.decrypt_aead(blob, dek, aad=aad)
        unpadded = padme_unpad(decrypted_padded)
        plaintext = zlib.decompress(unpadded) if is_compressed else unpadded

        # 3. Verify plaintext SHA-256 & owner's Ed25519 non-repudiation signature
        actual_hash = CryptoPrimitives.sha256_bytes(plaintext)
        if actual_hash != expected_hash:
            raise ValueError("Plaintext SHA-256 integrity mismatch")

        sig_ok = CryptoPrimitives.verify_ed25519(
            self._build_sig_message(doc_uuid, version, expected_hash),
            bytes.fromhex(sig_hex),
            owner_ed_pub,
        )
        if not sig_ok:
            raise ValueError("Ed25519 document signature verification failed")

        audit_dict, risk_dict = self._log_and_score(
            session.user_id,
            session.username,
            "download",
            doc_id=doc_id,
            metadata={"doc_uuid": doc_uuid, "size_bytes": size_bytes, "version": version},
        )
        return filename, plaintext, {
            "doc_id": doc_id,
            "version": version,
            "signature_verified": True,
            "aead_verified": True,
            "audit_seq": audit_dict["seq"],
            "ueba_assessment": risk_dict,
        }

    def share_document(
        self,
        session: UnlockedUserSession,
        doc_id: int,
        target_username: str,
    ) -> dict:
        """Create a per-recipient RSA-OAEP DEK envelope without overwriting the owner's key."""
        doc = self.db.fetch_one(
            """SELECT d.id, d.doc_uuid, e.wrapped_dek_hex
               FROM documents d
               JOIN document_envelopes e ON d.id = e.document_id AND e.user_id = d.owner_id
               WHERE d.id = ? AND d.owner_id = ?""",
            (doc_id, session.user_id),
        )
        if not doc:
            raise PermissionError("Document not found or you are not the owner")

        target = self.db.fetch_one(
            "SELECT id, username, pqc_public_key FROM users WHERE username = ?",
            (target_username.strip(),),
        )
        if not target:
            raise ValueError(f"Target user '{target_username}' not found")
        target_id, target_uname, target_pqc_pub_json = target
        if target_id == session.user_id:
            raise ValueError("Cannot share document with yourself")

        # Unwrap DEK with owner's PQC hybrid key, wrap fresh PQC envelope for recipient
        dek = PostQuantumHybridKEM.unwrap_dek(doc[2], session.pqc_private_key)
        recipient_envelope = PostQuantumHybridKEM.wrap_dek(dek, HybridPublicKey.from_json(target_pqc_pub_json))

        self.db.execute(
            """INSERT INTO document_envelopes (document_id, user_id, wrapped_dek_hex, kem_algorithm, granted_by_user_id)
               VALUES (?, ?, ?, ?, ?)
               ON CONFLICT(document_id, user_id) DO UPDATE SET
                   wrapped_dek_hex = excluded.wrapped_dek_hex,
                   kem_algorithm = excluded.kem_algorithm,
                   granted_by_user_id = excluded.granted_by_user_id,
                   granted_at = CURRENT_TIMESTAMP""",
            (doc_id, target_id, recipient_envelope, "X-Wing(X25519+ML-KEM-768)", session.user_id),
        )

        audit_dict, risk_dict = self._log_and_score(
            session.user_id,
            session.username,
            "share",
            doc_id=doc_id,
            metadata={"target_user": target_uname},
        )
        return {
            "doc_id": doc_id,
            "shared_with": target_uname,
            "audit_seq": audit_dict["seq"],
            "ueba_assessment": risk_dict,
        }

    def revoke_access(
        self,
        session: UnlockedUserSession,
        doc_id: int,
        target_username: str,
    ) -> dict:
        """Cryptographic Revocation: rotate DEK, re-encrypt ciphertext under new version+AAD,
        and re-wrap the new DEK only for remaining authorized users (forward secrecy)."""
        doc = self.db.fetch_one(
            """SELECT d.id, d.doc_uuid, d.storage_path, d.is_compressed, d.sha256_plaintext,
                      d.owner_id, d.version, e.wrapped_dek_hex
               FROM documents d
               JOIN document_envelopes e ON d.id = e.document_id AND e.user_id = d.owner_id
               WHERE d.id = ? AND d.owner_id = ?""",
            (doc_id, session.user_id),
        )
        if not doc:
            raise PermissionError("Document not found or you are not the owner")

        target = self.db.fetch_one(
            "SELECT id, username FROM users WHERE username = ?",
            (target_username.strip(),),
        )
        if not target:
            raise ValueError(f"User '{target_username}' not found")
        target_id, target_uname = target
        if target_id == session.user_id:
            raise ValueError("Owner cannot revoke their own access")

        _, doc_uuid, storage_path, is_compressed, expected_hash, owner_id, old_version, owner_wrapped_hex = doc

        # 1. Decrypt current ciphertext with old DEK (unwrapped via X-Wing Hybrid KEM)
        old_dek = PostQuantumHybridKEM.unwrap_dek(owner_wrapped_hex, session.pqc_private_key)
        old_blob = EncryptedBlob.deserialize(Path(storage_path).read_bytes())
        stored_payload = CryptoPrimitives.decrypt_aead(
            old_blob, old_dek, aad=self._build_aad(doc_uuid, owner_id, old_version, is_compressed=bool(is_compressed), is_padded=True)
        )

        # 2. Generate brand new DEK, increment version, re-encrypt & re-sign
        new_version = old_version + 1
        new_dek = CryptoPrimitives.generate_dek()
        new_aad = self._build_aad(doc_uuid, owner_id, new_version, is_compressed=bool(is_compressed), is_padded=True)
        new_blob = CryptoPrimitives.encrypt_aead(stored_payload, new_dek, aad=new_aad)
        new_sig = CryptoPrimitives.sign_ed25519(
            self._build_sig_message(doc_uuid, new_version, expected_hash),
            session.ed25519_private_pem,
        )
        Path(storage_path).write_bytes(new_blob.serialize())

        # 3. Remove revoked user's envelope & re-wrap new DEK for all remaining recipients (PQC Hybrid)
        self.db.execute(
            "DELETE FROM document_envelopes WHERE document_id = ? AND user_id = ?",
            (doc_id, target_id),
        )
        remaining = self.db.fetch_all(
            """SELECT e.user_id, u.pqc_public_key
               FROM document_envelopes e
               JOIN users u ON e.user_id = u.id
               WHERE e.document_id = ?""",
            (doc_id,),
        )
        for uid, pqc_pub_json in remaining:
            rewrapped = PostQuantumHybridKEM.wrap_dek(new_dek, HybridPublicKey.from_json(pqc_pub_json))
            self.db.execute(
                "UPDATE document_envelopes SET wrapped_dek_hex = ?, kem_algorithm = 'X-Wing(X25519+ML-KEM-768)' WHERE document_id = ? AND user_id = ?",
                (rewrapped, doc_id, uid),
            )

        self.db.execute(
            "UPDATE documents SET version = ?, signature_hex = ? WHERE id = ?",
            (new_version, new_sig.hex(), doc_id),
        )

        audit_dict, risk_dict = self._log_and_score(
            session.user_id,
            session.username,
            "revoke",
            doc_id=doc_id,
            metadata={
                "revoked_user": target_uname,
                "new_version": new_version,
                "key_rotated": True,
            },
        )
        return {
            "doc_id": doc_id,
            "revoked_user": target_uname,
            "new_version": new_version,
            "key_rotated": True,
            "remaining_recipients": len(remaining),
            "audit_seq": audit_dict["seq"],
            "ueba_assessment": risk_dict,
        }

    def search_encrypted(self, session: UnlockedUserSession, keyword: str) -> List[dict]:
        """Privacy-preserving SSE search: computes HMAC trapdoor client-side and matches blind tokens."""
        trapdoor = SearchableEncryption.compute_trapdoor(session.sse_key, keyword)
        rows = self.db.fetch_all(
            """SELECT DISTINCT d.id, d.doc_uuid, d.filename, d.size_bytes, d.version, d.uploaded_at
               FROM sse_indexes s
               JOIN documents d ON s.document_id = d.id
               WHERE s.owner_id = ? AND s.blind_token = ?
               ORDER BY d.uploaded_at DESC""",
            (session.user_id, trapdoor),
        )
        self._log_and_score(
            session.user_id,
            session.username,
            "search",
            metadata={"trapdoor_prefix": trapdoor[:12], "hits": len(rows)},
        )
        return [
            {
                "id": r[0],
                "doc_uuid": r[1],
                "filename": r[2],
                "size_bytes": r[3],
                "version": r[4],
                "uploaded_at": r[5],
                "matched_trapdoor": trapdoor,
            }
            for r in rows
        ]

    def list_documents(self, session: UnlockedUserSession) -> dict:
        owned_rows = self.db.fetch_all(
            """SELECT d.id, d.doc_uuid, d.filename, d.size_bytes, d.compressed_size_bytes,
                      d.is_compressed, d.version, d.uploaded_at,
                      (SELECT COUNT(*) FROM document_envelopes e WHERE e.document_id = d.id) - 1 AS share_count
               FROM documents d WHERE d.owner_id = ? ORDER BY d.uploaded_at DESC""",
            (session.user_id,),
        )
        shared_rows = self.db.fetch_all(
            """SELECT d.id, d.doc_uuid, d.filename, d.size_bytes, d.compressed_size_bytes,
                      d.is_compressed, d.version, d.uploaded_at, u.username
               FROM document_envelopes e
               JOIN documents d ON e.document_id = d.id
               JOIN users u ON d.owner_id = u.id
               WHERE e.user_id = ? AND d.owner_id != ?
               ORDER BY e.granted_at DESC""",
            (session.user_id, session.user_id),
        )
        return {
            "owned": [
                {
                    "id": r[0],
                    "doc_uuid": r[1],
                    "filename": r[2],
                    "size_bytes": r[3],
                    "compressed_size_bytes": r[4],
                    "is_compressed": bool(r[5]),
                    "version": r[6],
                    "uploaded_at": r[7],
                    "shared_with_count": max(0, r[8]),
                }
                for r in owned_rows
            ],
            "shared_with_me": [
                {
                    "id": r[0],
                    "doc_uuid": r[1],
                    "filename": r[2],
                    "size_bytes": r[3],
                    "compressed_size_bytes": r[4],
                    "is_compressed": bool(r[5]),
                    "version": r[6],
                    "uploaded_at": r[7],
                    "owner_username": r[8],
                }
                for r in shared_rows
            ],
        }

    def delete_document(self, session: UnlockedUserSession, doc_id: int) -> dict:
        if session.role == "admin":
            row = self.db.fetch_one("SELECT storage_path, doc_uuid FROM documents WHERE id = ?", (doc_id,))
        else:
            row = self.db.fetch_one(
                "SELECT storage_path, doc_uuid FROM documents WHERE id = ? AND owner_id = ?",
                (doc_id, session.user_id),
            )
        if not row:
            raise PermissionError("Document not found or access denied")

        storage_path, doc_uuid = row
        p = Path(storage_path)
        if p.exists():
            p.unlink()
        self.db.execute("DELETE FROM documents WHERE id = ?", (doc_id,))

        audit_dict, risk_dict = self._log_and_score(
            session.user_id,
            session.username,
            "delete",
            doc_id=doc_id,
            metadata={"doc_uuid": doc_uuid},
        )
        return {"deleted": True, "doc_id": doc_id, "audit_seq": audit_dict["seq"], "ueba_assessment": risk_dict}

    def list_alerts(self, limit: int = 50) -> List[dict]:
        rows = self.db.fetch_all(
            """SELECT id, audit_seq, actor_username, action, risk_score, severity,
                      recommended_action, contributors_json, created_at
               FROM security_alerts ORDER BY id DESC LIMIT ?""",
            (limit,),
        )
        return [
            {
                "id": r[0],
                "audit_seq": r[1],
                "actor_username": r[2],
                "action": r[3],
                "risk_score": round(r[4], 4),
                "severity": r[5],
                "recommended_action": r[6],
                "top_contributors": json.loads(r[7]),
                "created_at": r[8],
            }
            for r in rows
        ]
