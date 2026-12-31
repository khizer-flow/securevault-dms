"""FastAPI REST API for SecureVault DMS v2.0.

Exposes:
  - /api/auth/*        : Argon2id registration, login, Shamir k-of-n key recovery
  - /api/documents/*   : AEAD upload/download, multi-recipient share, cryptographic revocation, SSE search
  - /api/ledger/*      : RFC 6962 Merkle root, inclusion/consistency proofs, integrity audit, EVM anchor
  - /api/ml/*          : Live UEBA security alerts & on-demand attack simulation benchmark
  - /                  : Interactive Research & Operations Web Dashboard
"""

from __future__ import annotations

from pathlib import Path
from typing import List, Optional

from fastapi import Depends, FastAPI, File, Form, Header, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from securevault.config import BASE_DIR, DB_PATH, UPLOAD_DIR
from securevault.ledger.audit_log import AuditLedger
from securevault.ledger.merkle import MerkleTree
from securevault.ledger.proof_bundle import export_proof_bundle, verify_proof_bundle
from securevault.ml.simulator import AttackSimulator
from securevault.services.auth_service import AuthService, UnlockedUserSession
from securevault.services.vault_service import VaultService
from securevault.storage.database import Database


class RegisterRequest(BaseModel):
    username: str
    password: str
    role: str = "user"
    admin_token: Optional[str] = None


class LoginRequest(BaseModel):
    username: str
    password: str


class ShareRequest(BaseModel):
    target_username: str


class ShamirSplitRequest(BaseModel):
    threshold: int = 2
    total_shares: int = 3


class ShamirVerifyRequest(BaseModel):
    shares: List[str]


class ShamirRecoverRequest(BaseModel):
    username: str
    shares: List[str]
    new_password: str


def create_app(db_path: str | Path = DB_PATH, storage_dir: str | Path = UPLOAD_DIR) -> FastAPI:
    app = FastAPI(
        title="AegisLedger",
        description="Zero-Trust Post-Quantum Document Vault with X-Wing Hybrid KEM, PADME Padding, RFC 6962 Merkle Ledger, Live EVM Anchoring & Active UEBA",
        version="2.3.0",
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=False,
        allow_methods=["*"],
        allow_headers=["*"],
        expose_headers=[
            "Content-Disposition",
            "X-SecureVault-Signature-Verified",
            "X-SecureVault-AEAD-Verified",
            "X-SecureVault-Audit-Seq",
        ],
    )

    db = Database(db_path)
    ledger = AuditLedger(db)
    auth = AuthService(db, ledger=ledger)
    vault = VaultService(
        db,
        ledger,
        storage_dir=storage_dir,
        on_quarantine_callback=auth.quarantine_user_sessions,
    )
    auth.on_event_callback = vault.evaluate_audit_event

    # Expose internals for testing/inspection
    app.state.db = db
    app.state.ledger = ledger
    app.state.vault = vault
    app.state.auth = auth

    def require_session(authorization: Optional[str] = Header(default=None)) -> UnlockedUserSession:
        if not authorization or not authorization.startswith("Bearer "):
            raise HTTPException(status_code=401, detail="Missing Bearer token")
        token = authorization.split(" ", 1)[1].strip()
        try:
            return auth.get_session(token)
        except PermissionError as exc:
            raise HTTPException(status_code=401, detail=str(exc)) from exc

    # ------------------------------------------------------------------
    # Health & System Overview
    # ------------------------------------------------------------------

    @app.get("/api/health")
    def health():
        root_info = ledger.get_merkle_root()
        return {
            "status": "ok",
            "version": "2.3.0",
            "kem": "X-Wing(X25519+ML-KEM-768)",
            "merkle_tree_size": root_info["tree_size"],
            "merkle_root": root_info["merkle_root"],
            "active_alerts": len(vault.list_alerts(limit=100)),
            "evm": ledger.evm.get_status(),
        }

    # ------------------------------------------------------------------
    # Authentication & Shamir Threshold Key Recovery
    # ------------------------------------------------------------------

    @app.post("/api/auth/register")
    def register(req: RegisterRequest):
        try:
            return auth.register(req.username, req.password, req.role, req.admin_token)
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/auth/login")
    def login(req: LoginRequest):
        try:
            token, session = auth.login(req.username, req.password)
            return {
                "access_token": token,
                "token_type": "bearer",
                "user": {
                    "id": session.user_id,
                    "username": session.username,
                    "role": session.role,
                },
            }
        except PermissionError as exc:
            raise HTTPException(status_code=401, detail=str(exc)) from exc

    @app.post("/api/auth/recovery/split")
    def recovery_split(req: ShamirSplitRequest, session: UnlockedUserSession = Depends(require_session)):
        try:
            shares = auth.create_recovery_shares(session, req.threshold, req.total_shares)
            return {"threshold": req.threshold, "total_shares": req.total_shares, "shares": shares}
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/auth/recovery/verify")
    def recovery_verify(req: ShamirVerifyRequest, session: UnlockedUserSession = Depends(require_session)):
        try:
            ok = auth.verify_recovery_shares(session, req.shares)
            return {"verified": ok}
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/auth/recovery/reset-password")
    def recovery_reset_password(req: ShamirRecoverRequest):
        """Passwordless account recovery using k-of-n Shamir shares (no prior login required)."""
        try:
            return auth.recover_account_with_shares(req.username, req.shares, req.new_password)
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    # ------------------------------------------------------------------
    # Cryptographic Document Vault & SSE Search
    # ------------------------------------------------------------------

    @app.post("/api/documents/upload")
    async def upload_document(
        file: UploadFile = File(...),
        tags: str = Form(default=""),
        compress: bool = Form(default=True),
        session: UnlockedUserSession = Depends(require_session),
    ):
        content = await file.read()
        tag_list = [t.strip() for t in tags.split(",") if t.strip()]
        return vault.upload_document(session, file.filename or "document.bin", content, tags=tag_list, compress=compress)

    @app.get("/api/documents")
    def list_documents(session: UnlockedUserSession = Depends(require_session)):
        return vault.list_documents(session)

    @app.get("/api/documents/search")
    def search_documents(q: str, session: UnlockedUserSession = Depends(require_session)):
        try:
            return {"query_mode": "HMAC-SHA256 Blind Index (SSE)", "results": vault.search_encrypted(session, q)}
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/documents/{doc_id}/download")
    def download_document(doc_id: int, session: UnlockedUserSession = Depends(require_session)):
        try:
            filename, data, meta = vault.download_document(session, doc_id)
            return Response(
                content=data,
                media_type="application/octet-stream",
                headers={
                    "Content-Disposition": f'attachment; filename="{filename}"',
                    "X-SecureVault-Signature-Verified": str(meta["signature_verified"]),
                    "X-SecureVault-AEAD-Verified": str(meta["aead_verified"]),
                    "X-SecureVault-Audit-Seq": str(meta["audit_seq"]),
                },
            )
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except Exception as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/documents/{doc_id}/share")
    def share_document(doc_id: int, req: ShareRequest, session: UnlockedUserSession = Depends(require_session)):
        try:
            return vault.share_document(session, doc_id, req.target_username)
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/documents/{doc_id}/revoke")
    def revoke_document(doc_id: int, req: ShareRequest, session: UnlockedUserSession = Depends(require_session)):
        try:
            return vault.revoke_access(session, doc_id, req.target_username)
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.delete("/api/documents/{doc_id}")
    def delete_document(doc_id: int, session: UnlockedUserSession = Depends(require_session)):
        try:
            return vault.delete_document(session, doc_id)
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

    # ------------------------------------------------------------------
    # Tamper-Evident RFC 6962 Merkle Ledger & EVM Anchoring
    # ------------------------------------------------------------------

    @app.get("/api/ledger/events")
    def ledger_events(limit: int = 50, _session: UnlockedUserSession = Depends(require_session)):
        events = [e.to_dict() for e in ledger.get_all_events()]
        return {"total": len(events), "events": list(reversed(events[-limit:]))}

    @app.get("/api/ledger/root")
    def ledger_root():
        return ledger.get_merkle_root()

    @app.get("/api/ledger/verify")
    def ledger_verify():
        return ledger.verify_full_integrity()

    @app.get("/api/ledger/proof/inclusion/{seq}")
    def inclusion_proof(seq: int):
        try:
            proof = ledger.get_inclusion_proof(seq)
            return {
                "proof": proof.to_dict(),
                "verified_independently": MerkleTree.verify_inclusion_proof(proof),
            }
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.get("/api/ledger/proof-bundle/{seq}")
    def proof_bundle(seq: int, _session: UnlockedUserSession = Depends(require_session)):
        """Export a standalone .aegisproof.json bundle for offline/trustless verification."""
        try:
            bundle = export_proof_bundle(ledger, seq)
            return {
                "bundle": bundle,
                "offline_verification": verify_proof_bundle(bundle),
            }
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.get("/api/ledger/proof/consistency")
    def consistency_proof(first_size: int, second_size: Optional[int] = None):
        try:
            proof = ledger.get_consistency_proof(first_size, second_size)
            return {
                "proof": proof.to_dict(),
                "verified_independently": MerkleTree.verify_consistency_proof(proof),
            }
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/ledger/evm-status")
    def evm_status():
        return ledger.evm.get_status()

    @app.get("/api/ledger/verify-onchain/{seq}")
    def verify_onchain(seq: int):
        try:
            return ledger.verify_event_onchain(seq)
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.post("/api/ledger/anchor")
    def anchor_root(_session: UnlockedUserSession = Depends(require_session)):
        try:
            return ledger.anchor_current_root()
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/ledger/anchors")
    def list_anchors():
        return {"anchors": ledger.list_anchors()}

    # ------------------------------------------------------------------
    # Explainable ML UEBA Anomaly Detection & Live Evaluation
    # ------------------------------------------------------------------

    @app.get("/api/ml/alerts")
    def get_alerts(limit: int = 50, _session: UnlockedUserSession = Depends(require_session)):
        return {"alerts": vault.list_alerts(limit=limit)}

    @app.post("/api/ml/evaluate-simulation")
    def run_ml_simulation(_session: UnlockedUserSession = Depends(require_session)):
        sim = AttackSimulator(seed=42)
        _, metrics = sim.evaluate_detector()
        return metrics

    # ------------------------------------------------------------------
    # Static Interactive Web Dashboard
    # ------------------------------------------------------------------

    web_dir = BASE_DIR / "web"
    if web_dir.exists():
        app.mount("/static", StaticFiles(directory=str(web_dir)), name="static")

        @app.get("/")
        def dashboard_index():
            return FileResponse(str(web_dir / "index.html"))

    return app
