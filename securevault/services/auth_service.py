"""Zero-Trust Authentication, Key Custody, JWT Sessions & Shamir Recovery."""

from __future__ import annotations

import datetime
import json
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

import jwt

from securevault.config import (
    ADMIN_BOOTSTRAP_TOKEN,
    JWT_ALGORITHM,
    JWT_EXPIRY_MINUTES,
    JWT_SECRET,
)
from securevault.crypto.pqc_hybrid import HybridPrivateKey, HybridPublicKey, PostQuantumHybridKEM
from securevault.crypto.primitives import CryptoPrimitives, WrappedKeyBundle
from securevault.crypto.shamir import SecretShare, ShamirSecretSharing
from securevault.crypto.sse import SearchableEncryption


@dataclass
class UnlockedUserSession:
    """In-memory unlocked cryptographic session (private keys decrypted in RAM only)."""
    user_id: int
    username: str
    role: str
    rsa_public_pem: str
    rsa_private_pem: bytes
    ed25519_public_pem: str
    ed25519_private_pem: bytes
    pqc_public_key: HybridPublicKey
    pqc_private_key: HybridPrivateKey
    sse_key: bytes


class AuthService:
    """Handles Argon2id auth, zero-knowledge private key wrapping, and Shamir recovery."""

    def __init__(self, db, ledger=None, on_event_callback=None):
        self.db = db
        self.ledger = ledger
        self.on_event_callback = on_event_callback
        # Active unlocked sessions indexed by JWT jti / token (ephemeral in RAM, never persisted)
        self._active_sessions: Dict[str, UnlockedUserSession] = {}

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

    def register(
        self,
        username: str,
        password: str,
        role: str = "user",
        admin_token: Optional[str] = None,
    ) -> dict:
        """Register user with Argon2id password hash and password-wrapped RSA + Ed25519 keys."""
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
        rsa_priv, rsa_pub = CryptoPrimitives.generate_rsa_keypair()
        ed_priv, ed_pub = CryptoPrimitives.generate_ed25519_keypair()
        pqc_priv, pqc_pub = PostQuantumHybridKEM.generate_keypair()

        # Wrap all private keys with Argon2id-derived KEK + user-bound AAD
        wrapped_rsa = CryptoPrimitives.wrap_private_material(
            rsa_priv, password, context_aad=f"rsa-priv:{username}".encode("utf-8")
        )
        wrapped_ed = CryptoPrimitives.wrap_private_material(
            ed_priv, password, context_aad=f"ed25519-priv:{username}".encode("utf-8")
        )
        wrapped_pqc = CryptoPrimitives.wrap_private_material(
            pqc_priv.to_bytes(), password, context_aad=f"pqc-priv:{username}".encode("utf-8")
        )

        cur = self.db.execute(
            """INSERT INTO users
               (username, password_hash, role, rsa_public_key, wrapped_rsa_private_key,
                ed25519_public_key, wrapped_ed25519_private_key,
                pqc_public_key, wrapped_pqc_private_key)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                username,
                password_hash,
                role,
                rsa_pub,
                wrapped_rsa.to_json(),
                ed_pub,
                wrapped_ed.to_json(),
                pqc_pub.to_json(),
                wrapped_pqc.to_json(),
            ),
        )
        user_id = cur.lastrowid
        self._record_audit(user_id, username, "register", {"role": role, "kem": "X25519+ML-KEM-768"})
        return {"user_id": user_id, "username": username, "role": role, "kem": "X25519+ML-KEM-768"}

    def login(self, username: str, password: str) -> Tuple[str, UnlockedUserSession]:
        """Verify Argon2id password, unwrap private keys into RAM session, and issue JWT."""
        row = self.db.fetch_one(
            """SELECT id, username, password_hash, role,
                      rsa_public_key, wrapped_rsa_private_key,
                      ed25519_public_key, wrapped_ed25519_private_key,
                      pqc_public_key, wrapped_pqc_private_key
               FROM users WHERE username = ?""",
            (username.strip(),),
        )
        if not row or not CryptoPrimitives.verify_password(password, row[2]):
            self._record_audit(None, username.strip(), "failed_login", {"reason": "invalid_credentials"})
            raise PermissionError("Invalid username or password")

        (
            user_id, uname, _, role,
            rsa_pub, wrapped_rsa_json,
            ed_pub, wrapped_ed_json,
            pqc_pub_json, wrapped_pqc_json,
        ) = row

        rsa_priv = CryptoPrimitives.unwrap_private_material(
            WrappedKeyBundle.from_json(wrapped_rsa_json),
            password,
            context_aad=f"rsa-priv:{uname}".encode("utf-8"),
        )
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

        session = UnlockedUserSession(
            user_id=user_id,
            username=uname,
            role=role,
            rsa_public_pem=rsa_pub,
            rsa_private_pem=rsa_priv,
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
            "iat": now,
            "exp": now + datetime.timedelta(minutes=JWT_EXPIRY_MINUTES),
        }
        token = jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)
        self._active_sessions[token] = session

        self._record_audit(user_id, uname, "login", {"role": role})
        return token, session

    def get_session(self, token: str) -> UnlockedUserSession:
        """Validate JWT and return unlocked session."""
        try:
            jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
        except Exception as exc:
            raise PermissionError(f"Invalid or expired token: {exc}") from exc
        session = self._active_sessions.get(token)
        if session is None:
            raise PermissionError("Session expired or locked; please log in again")
        return session

    def logout(self, token: str) -> None:
        self._active_sessions.pop(token, None)

    def create_recovery_shares(
        self,
        session: UnlockedUserSession,
        threshold: int = 2,
        total_shares: int = 3,
    ) -> List[str]:
        """Split a user's Ed25519 + RSA recovery seed into k-of-n Shamir shares.

        Demonstrates threshold key custody: any k shares reconstruct the 32-byte
        recovery key used to verify/recover key custody; k-1 shares leak 0 bits.
        """
        # Derive a deterministic 32-byte master recovery secret from user's Ed25519 key
        recovery_secret = CryptoPrimitives.derive_subkey(
            session.ed25519_private_pem, b"securevault-master-recovery-v1", length=32
        )
        shares = ShamirSecretSharing.split(recovery_secret, threshold=threshold, total_shares=total_shares)
        self._record_audit(
            session.user_id,
            session.username,
            "key_recovery",
            {"action": "split_shares", "threshold": threshold, "total": total_shares},
        )
        return [s.encode() for s in shares]

    @staticmethod
    def verify_recovery_shares(session: UnlockedUserSession, encoded_shares: List[str]) -> bool:
        """Reconstruct recovery secret from k shares and verify it matches user's master secret."""
        parsed = [SecretShare.decode(tok) for tok in encoded_shares]
        recovered = ShamirSecretSharing.combine(parsed)
        expected = CryptoPrimitives.derive_subkey(
            session.ed25519_private_pem, b"securevault-master-recovery-v1", length=32
        )
        return recovered == expected
