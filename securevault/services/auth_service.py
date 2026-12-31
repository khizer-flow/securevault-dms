"""Zero-Trust Authentication, MKEK Key Hierarchy, JWT Sessions & Real Shamir Recovery.

Key Hierarchy (Zero-Knowledge at Rest):
    User Password ──Argon2id──▶ KEK_pwd ──AES-GCM──▶ MKEK (256-bit Master KEK)
    Shamir k-of-n ──Lagrange──▶ KEK_rec ──AES-GCM──▶ MKEK (same 256-bit Master KEK)
    MKEK ──AES-GCM(AAD)──▶ { Ed25519 private key, X-Wing (X25519+ML-KEM-768) private key }

This separation allows real passwordless account recovery and password rotation
using k-of-n Shamir shares without invalidating existing document envelopes,
Ed25519 identities, or SSE blind-index keys.
"""

from __future__ import annotations

import base64
import datetime
import json
import secrets
from dataclasses import dataclass
from typing import Dict, List, Optional, Set, Tuple

import jwt
from cryptography.exceptions import InvalidTag

from securevault.config import (
    ADMIN_BOOTSTRAP_TOKEN,
    JWT_ALGORITHM,
    JWT_EXPIRY_MINUTES,
    JWT_SECRET,
)
from securevault.crypto.pqc_hybrid import HybridPrivateKey, HybridPublicKey, PostQuantumHybridKEM
from securevault.crypto.primitives import CryptoPrimitives, EncryptedBlob, WrappedKeyBundle
from securevault.crypto.shamir import SecretShare, ShamirSecretSharing
from securevault.crypto.sse import SearchableEncryption


@dataclass
class UnlockedUserSession:
    """In-memory unlocked cryptographic session (private keys decrypted in RAM only)."""
    user_id: int
    username: str
    role: str
    mkek: bytes
    ed25519_public_pem: str
    ed25519_private_pem: bytes
    pqc_public_key: HybridPublicKey
    pqc_private_key: HybridPrivateKey
    sse_key: bytes


class AuthService:
    """Handles Argon2id auth, MKEK zero-knowledge key custody, Shamir recovery, and session quarantine."""

    def __init__(self, db, ledger=None, on_event_callback=None):
        self.db = db
        self.ledger = ledger
        self.on_event_callback = on_event_callback
        # Active unlocked sessions indexed by JWT token (ephemeral in RAM, never persisted)
        self._active_sessions: Dict[str, UnlockedUserSession] = {}
        # Users quarantined by real-time UEBA policy enforcement
        self._quarantined_users: Set[str] = set()

    def _record_audit(self, actor_id: Optional[int], username: str, action: str, meta: dict):
        if self.ledger is not None:
            ev = self.ledger.append_event(
                actor_id=actor_id,
                actor_username=username,
                action=action,
                metadata=meta,
            )
            if self.on_event_callback is not None:
                self.on_event_callback(ev)

    @staticmethod
    def _wrap_with_mkek(secret_bytes: bytes, mkek: bytes, aad: bytes) -> str:
        blob = CryptoPrimitives.encrypt_aead(secret_bytes, mkek, aad=aad)
        return json.dumps({
            "mode": "mkek-aead-v2",
            "nonce": base64.b64encode(blob.nonce).decode("ascii"),
            "ct": base64.b64encode(blob.ciphertext).decode("ascii"),
        })

    @staticmethod
    def _unwrap_with_mkek(payload_json: str, mkek: bytes, aad: bytes) -> bytes:
        d = json.loads(payload_json)
        blob = EncryptedBlob(
            nonce=base64.b64decode(d["nonce"]),
            ciphertext=base64.b64decode(d["ct"]),
        )
        return CryptoPrimitives.decrypt_aead(blob, mkek, aad=aad)

    def register(
        self,
        username: str,
        password: str,
        role: str = "user",
        admin_token: Optional[str] = None,
    ) -> dict:
        """Register user with Argon2id password hash and MKEK-wrapped X-Wing + Ed25519 keys."""
        username = username.strip()
        if not username or len(username) < 3:
            raise ValueError("Username must be at least 3 characters")
        if len(password) < 8:
            raise ValueError("Password must be at least 8 characters")

        if role == "admin":
            if admin_token != ADMIN_BOOTSTRAP_TOKEN:
                raise PermissionError("Valid admin bootstrap token required for admin registration")
        else:
            role = "user"

        existing = self.db.fetch_one("SELECT id FROM users WHERE username = ?", (username,))
        if existing:
            raise ValueError(f"Username '{username}' is already taken")

        password_hash = CryptoPrimitives.hash_password(password)
        ed_priv, ed_pub = CryptoPrimitives.generate_ed25519_keypair()
        pqc_priv, pqc_pub = PostQuantumHybridKEM.generate_keypair()

        # Generate 256-bit Master Key Encryption Key (MKEK)
        mkek = CryptoPrimitives.generate_dek()
        wrapped_mkek_pwd = CryptoPrimitives.wrap_private_material(
            mkek, password, context_aad=f"mkek-pwd:{username}".encode("utf-8")
        )
        wrapped_ed = self._wrap_with_mkek(
            ed_priv, mkek, aad=f"ed25519-priv:{username}".encode("utf-8")
        )
        wrapped_pqc = self._wrap_with_mkek(
            pqc_priv.to_bytes(), mkek, aad=f"pqc-priv:{username}".encode("utf-8")
        )

        cur = self.db.execute(
            """INSERT INTO users
               (username, password_hash, role,
                ed25519_public_key, wrapped_ed25519_private_key,
                pqc_public_key, wrapped_pqc_private_key,
                wrapped_mkek_password, wrapped_mkek_recovery)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                username,
                password_hash,
                role,
                ed_pub,
                wrapped_ed,
                pqc_pub.to_json(),
                wrapped_pqc,
                wrapped_mkek_pwd.to_json(),
                "",
            ),
        )
        user_id = cur.lastrowid
        self._record_audit(
            user_id,
            username,
            "register",
            {"role": role, "kem": "X-Wing(X25519+ML-KEM-768)"},
        )
        return {
            "user_id": user_id,
            "username": username,
            "role": role,
            "kem": "X-Wing(X25519+ML-KEM-768)",
        }

    def login(self, username: str, password: str) -> Tuple[str, UnlockedUserSession]:
        """Verify Argon2id password, unwrap MKEK + private keys into RAM session, and issue JWT."""
        uname_clean = username.strip()
        row = self.db.fetch_one(
            """SELECT id, username, password_hash, role,
                      ed25519_public_key, wrapped_ed25519_private_key,
                      pqc_public_key, wrapped_pqc_private_key,
                      wrapped_mkek_password
               FROM users WHERE username = ?""",
            (uname_clean,),
        )
        if not row or not CryptoPrimitives.verify_password(password, row[2]):
            self._record_audit(None, uname_clean, "failed_login", {"reason": "invalid_credentials"})
            raise PermissionError("Invalid username or password")

        (
            user_id, uname, _, role,
            ed_pub, wrapped_ed_json,
            pqc_pub_json, wrapped_pqc_json,
            wrapped_mkek_pwd_json,
        ) = row

        # Unwrap MKEK -> unwrap Ed25519 & X-Wing private keys (with legacy v2.1 fallback)
        if wrapped_mkek_pwd_json:
            mkek = CryptoPrimitives.unwrap_private_material(
                WrappedKeyBundle.from_json(wrapped_mkek_pwd_json),
                password,
                context_aad=f"mkek-pwd:{uname}".encode("utf-8"),
            )
            ed_priv = self._unwrap_with_mkek(
                wrapped_ed_json, mkek, aad=f"ed25519-priv:{uname}".encode("utf-8")
            )
            pqc_priv_raw = self._unwrap_with_mkek(
                wrapped_pqc_json, mkek, aad=f"pqc-priv:{uname}".encode("utf-8")
            )
        else:
            mkek = CryptoPrimitives.generate_dek()
            ed_priv = CryptoPrimitives.unwrap_private_material(
                WrappedKeyBundle.from_json(wrapped_ed_json),
                password,
                context_aad=f"ed25519-priv:{uname}".encode("utf-8"),
            )
            pqc_priv_raw = CryptoPrimitives.unwrap_private_material(
                WrappedKeyBundle.from_json(wrapped_pqc_json),
                password,
                context_aad=f"pqc-priv:{uname}".encode("utf-8"),
            )

        sse_key = SearchableEncryption.derive_search_key(ed_priv)

        # Successful fresh re-authentication clears any prior UEBA quarantine lock
        self._quarantined_users.discard(uname)

        session = UnlockedUserSession(
            user_id=user_id,
            username=uname,
            role=role,
            mkek=mkek,
            ed25519_public_pem=ed_pub,
            ed25519_private_pem=ed_priv,
            pqc_public_key=HybridPublicKey.from_json(pqc_pub_json),
            pqc_private_key=HybridPrivateKey.from_bytes(pqc_priv_raw),
            sse_key=sse_key,
        )

        now = datetime.datetime.now(datetime.timezone.utc)
        payload = {
            "sub": str(user_id),
            "username": uname,
            "role": role,
            "jti": secrets.token_hex(12),
            "iat": now,
            "exp": now + datetime.timedelta(minutes=JWT_EXPIRY_MINUTES),
        }
        token = jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)
        self._active_sessions[token] = session

        self._record_audit(user_id, uname, "login", {"role": role})
        return token, session

    def get_session(self, token: str) -> UnlockedUserSession:
        """Validate JWT, check UEBA quarantine status, and return unlocked session."""
        try:
            claims = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
        except Exception as exc:
            raise PermissionError(f"Invalid or expired token: {exc}") from exc

        uname = claims.get("username", "")
        if uname in self._quarantined_users:
            self._active_sessions.pop(token, None)
            raise PermissionError(
                "Session quarantined by Zero-Trust UEBA policy due to anomalous activity; re-authenticate to resume."
            )

        session = self._active_sessions.get(token)
        if session is None:
            raise PermissionError("Session expired or locked; please log in again")
        return session

    def logout(self, token: str) -> None:
        self._active_sessions.pop(token, None)

    def quarantine_user_sessions(self, username: str) -> int:
        """Immediately revoke all active RAM sessions for a user flagged CRITICAL by UEBA."""
        self._quarantined_users.add(username)
        to_revoke = [tok for tok, s in self._active_sessions.items() if s.username == username]
        for tok in to_revoke:
            self._active_sessions.pop(tok, None)
        return len(to_revoke)

    def is_user_quarantined(self, username: str) -> bool:
        return username in self._quarantined_users

    # ------------------------------------------------------------------
    # True Zero-Knowledge Shamir k-of-n Threshold Account Recovery
    # ------------------------------------------------------------------

    def create_recovery_shares(
        self,
        session: UnlockedUserSession,
        threshold: int = 2,
        total_shares: int = 3,
    ) -> List[str]:
        """Generate a 256-bit recovery key, AEAD-wrap user's MKEK under it, and split
        the recovery key into k-of-n GF(2^8) Shamir shares.

        Any k shares can later reset a forgotten password and unwrap the exact same
        MKEK (preserving all documents, PQC envelopes, Ed25519 identity & SSE keys).
        Any k-1 shares reveal strictly zero bits of information.
        """
        recovery_key = CryptoPrimitives.generate_dek()
        wrapped_mkek_rec = self._wrap_with_mkek(
            session.mkek,
            recovery_key,
            aad=f"mkek-recovery:{session.username}".encode("utf-8"),
        )
        self.db.execute(
            "UPDATE users SET wrapped_mkek_recovery = ? WHERE id = ?",
            (wrapped_mkek_rec, session.user_id),
        )

        shares = ShamirSecretSharing.split(
            recovery_key, threshold=threshold, total_shares=total_shares
        )
        self._record_audit(
            session.user_id,
            session.username,
            "key_recovery",
            {"action": "split_mkek_shares", "threshold": threshold, "total": total_shares},
        )
        return [s.encode() for s in shares]

    def verify_recovery_shares(self, session: UnlockedUserSession, encoded_shares: List[str]) -> bool:
        """Verify that k Shamir shares reconstruct the exact key that unwraps the user's MKEK."""
        row = self.db.fetch_one(
            "SELECT wrapped_mkek_recovery FROM users WHERE id = ?",
            (session.user_id,),
        )
        if not row or not row[0]:
            raise ValueError("No Shamir recovery envelope has been configured for this account")
        parsed = [SecretShare.decode(tok) for tok in encoded_shares]
        recovered_key = ShamirSecretSharing.combine(parsed)
        try:
            unwrapped_mkek = self._unwrap_with_mkek(
                row[0], recovered_key, aad=f"mkek-recovery:{session.username}".encode("utf-8")
            )
            return unwrapped_mkek == session.mkek
        except InvalidTag:
            return False

    def recover_account_with_shares(
        self,
        username: str,
        encoded_shares: List[str],
        new_password: str,
    ) -> dict:
        """Passwordless account recovery: reconstruct MKEK from k Shamir shares and
        re-wrap MKEK under a brand-new Argon2id password without losing any vault data."""
        uname = username.strip()
        if len(new_password) < 8:
            raise ValueError("New password must be at least 8 characters")

        row = self.db.fetch_one(
            "SELECT id, wrapped_mkek_recovery FROM users WHERE username = ?",
            (uname,),
        )
        if not row:
            raise ValueError(f"User '{uname}' not found")
        user_id, wrapped_mkek_rec = row
        if not wrapped_mkek_rec:
            raise ValueError("Account has no Shamir recovery shares configured")

        parsed = [SecretShare.decode(tok) for tok in encoded_shares]
        recovered_key = ShamirSecretSharing.combine(parsed)
        try:
            mkek = self._unwrap_with_mkek(
                wrapped_mkek_rec,
                recovered_key,
                aad=f"mkek-recovery:{uname}".encode("utf-8"),
            )
        except InvalidTag as exc:
            self._record_audit(user_id, uname, "failed_login", {"reason": "invalid_shamir_shares"})
            raise PermissionError("Invalid or tampered Shamir recovery shares (AEAD verification failed)") from exc

        new_pwd_hash = CryptoPrimitives.hash_password(new_password)
        new_wrapped_mkek_pwd = CryptoPrimitives.wrap_private_material(
            mkek, new_password, context_aad=f"mkek-pwd:{uname}".encode("utf-8")
        )
        self.db.execute(
            "UPDATE users SET password_hash = ?, wrapped_mkek_password = ? WHERE id = ?",
            (new_pwd_hash, new_wrapped_mkek_pwd.to_json(), user_id),
        )
        # Invalidate old sessions and clear quarantine
        self.quarantine_user_sessions(uname)
        self._quarantined_users.discard(uname)

        self._record_audit(
            user_id,
            uname,
            "key_recovery",
            {"action": "password_reset_via_shamir", "shares_used": len(parsed)},
        )
        return {
            "recovered": True,
            "username": uname,
            "message": "MKEK verified via Shamir threshold reconstruction; password rotated without key loss.",
        }
