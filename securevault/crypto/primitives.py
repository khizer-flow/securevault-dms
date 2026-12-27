"""Modern authenticated cryptography primitives for SecureVault DMS.

Replaces naive SHA-256 password hashing, unauthenticated AES-CBC, and plaintext
private key storage with:
  - Argon2id for password hashing and key derivation (KDF)
  - AES-256-GCM (AEAD) with Associated Data (AAD) for document & key encryption
  - RSA-2048-OAEP (SHA-256) for multi-recipient DEK envelope wrapping
  - Ed25519 for non-repudiable document & audit-entry signatures
  - HKDF-SHA256 for domain-separated subkey derivation
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
from dataclasses import dataclass
from typing import Tuple

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from securevault.config import (
    AES_KEY_BYTES,
    ARGON2_MEMORY_COST,
    ARGON2_PARALLELISM,
    ARGON2_TIME_COST,
    GCM_NONCE_BYTES,
    KEY_SALT_BYTES,
)


@dataclass(frozen=True)
class EncryptedBlob:
    """Container for AES-256-GCM authenticated ciphertext."""
    nonce: bytes
    ciphertext: bytes  # Includes 16-byte GCM authentication tag

    def serialize(self) -> bytes:
        return self.nonce + self.ciphertext

    @classmethod
    def deserialize(cls, raw: bytes) -> "EncryptedBlob":
        if len(raw) < GCM_NONCE_BYTES + 16:
            raise ValueError("Ciphertext blob too short to contain nonce and GCM tag")
        return cls(nonce=raw[:GCM_NONCE_BYTES], ciphertext=raw[GCM_NONCE_BYTES:])


@dataclass(frozen=True)
class WrappedKeyBundle:
    """Password-wrapped private key bundle stored on the server (zero-knowledge custody)."""
    salt_b64: str
    nonce_b64: str
    ciphertext_b64: str
    kdf_params: dict

    def to_json(self) -> str:
        return json.dumps({
            "salt": self.salt_b64,
            "nonce": self.nonce_b64,
            "ct": self.ciphertext_b64,
            "kdf": self.kdf_params,
        })

    @classmethod
    def from_json(cls, payload: str) -> "WrappedKeyBundle":
        data = json.loads(payload)
        return cls(
            salt_b64=data["salt"],
            nonce_b64=data["nonce"],
            ciphertext_b64=data["ct"],
            kdf_params=data["kdf"],
        )


class CryptoPrimitives:
    """Stateless cryptographic operations using audited modern primitives."""

    _ph = PasswordHasher(
        time_cost=ARGON2_TIME_COST,
        memory_cost=ARGON2_MEMORY_COST,
        parallelism=ARGON2_PARALLELISM,
        hash_len=32,
        salt_len=16,
        type=Type.ID,
    )

    # ------------------------------------------------------------------
    # Password Hashing & Key Derivation (Argon2id + HKDF)
    # ------------------------------------------------------------------

    @classmethod
    def hash_password(cls, password: str) -> str:
        """Hash password with Argon2id (salted, memory-hard)."""
        if not password or len(password) < 8:
            raise ValueError("Password must be at least 8 characters long")
        return cls._ph.hash(password)

    @classmethod
    def verify_password(cls, password: str, password_hash: str) -> bool:
        """Constant-time verification of Argon2id password hash."""
        try:
            return cls._ph.verify(password_hash, password)
        except VerifyMismatchError:
            return False
        except Exception:
            return False

    @staticmethod
    def derive_kek_from_password(
        password: str,
        salt: bytes,
        time_cost: int = ARGON2_TIME_COST,
        memory_cost: int = ARGON2_MEMORY_COST,
        parallelism: int = ARGON2_PARALLELISM,
    ) -> bytes:
        """Derive a 256-bit Key Encryption Key (KEK) from user password via Argon2id."""
        return hash_secret_raw(
            secret=password.encode("utf-8"),
            salt=salt,
            time_cost=time_cost,
            memory_cost=memory_cost,
            parallelism=parallelism,
            hash_len=AES_KEY_BYTES,
            type=Type.ID,
        )

    @staticmethod
    def derive_subkey(master_key: bytes, info: bytes, length: int = 32) -> bytes:
        """Domain-separated subkey derivation using HKDF-SHA256."""
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=length,
            salt=None,
            info=info,
        )
        return hkdf.derive(master_key)

    # ------------------------------------------------------------------
    # AEAD Symmetric Encryption (AES-256-GCM with Associated Data)
    # ------------------------------------------------------------------

    @staticmethod
    def generate_dek() -> bytes:
        """Generate a cryptographically secure 256-bit Data Encryption Key."""
        return secrets.token_bytes(AES_KEY_BYTES)

    @staticmethod
    def encrypt_aead(plaintext: bytes, key: bytes, aad: bytes = b"") -> EncryptedBlob:
        """Encrypt bytes using AES-256-GCM with optional Associated Data (AAD).

        Binding metadata (e.g., doc_id|owner_id|version) in AAD prevents
        ciphertext-swapping and confused-deputy attacks.
        """
        if len(key) != AES_KEY_BYTES:
            raise ValueError("AES-256-GCM requires a 32-byte key")
        nonce = secrets.token_bytes(GCM_NONCE_BYTES)
        aesgcm = AESGCM(key)
        ciphertext = aesgcm.encrypt(nonce, plaintext, aad)
        return EncryptedBlob(nonce=nonce, ciphertext=ciphertext)

    @staticmethod
    def decrypt_aead(blob: EncryptedBlob, key: bytes, aad: bytes = b"") -> bytes:
        """Decrypt and verify authentication tag using AES-256-GCM.

        Raises cryptography.exceptions.InvalidTag on any tampering or AAD mismatch.
        """
        if len(key) != AES_KEY_BYTES:
            raise ValueError("AES-256-GCM requires a 32-byte key")
        aesgcm = AESGCM(key)
        return aesgcm.decrypt(blob.nonce, blob.ciphertext, aad)

    # ------------------------------------------------------------------
    # Asymmetric Key Encapsulation (RSA-2048-OAEP-SHA256)
    # ------------------------------------------------------------------

    @staticmethod
    def generate_rsa_keypair() -> Tuple[bytes, str]:
        """Generate an RSA-2048 keypair; returns (private_pem_bytes, public_pem_str)."""
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048,
        )
        private_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        public_pem = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("utf-8")
        return private_pem, public_pem

    @staticmethod
    def wrap_dek_for_recipient(dek: bytes, recipient_public_pem: str) -> bytes:
        """Wrap a 256-bit DEK with a recipient's RSA-OAEP-SHA256 public key."""
        pub = serialization.load_pem_public_key(recipient_public_pem.encode("utf-8"))
        return pub.encrypt(
            dek,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )

    @staticmethod
    def unwrap_dek(wrapped_dek: bytes, recipient_private_pem: bytes) -> bytes:
        """Unwrap a DEK using the recipient's RSA-OAEP-SHA256 private key."""
        priv = serialization.load_pem_private_key(recipient_private_pem, password=None)
        return priv.decrypt(
            wrapped_dek,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )

    # ------------------------------------------------------------------
    # Client-Side Zero-Knowledge Private Key Wrapping
    # ------------------------------------------------------------------

    @classmethod
    def wrap_private_material(
        cls,
        raw_secret: bytes,
        password: str,
        context_aad: bytes,
    ) -> WrappedKeyBundle:
        """Encrypt private keys using an Argon2id-derived KEK before DB storage."""
        salt = secrets.token_bytes(KEY_SALT_BYTES)
        kdf_params = {
            "t": ARGON2_TIME_COST,
            "m": ARGON2_MEMORY_COST,
            "p": ARGON2_PARALLELISM,
        }
        kek = cls.derive_kek_from_password(
            password, salt, kdf_params["t"], kdf_params["m"], kdf_params["p"]
        )
        blob = cls.encrypt_aead(raw_secret, kek, aad=context_aad)
        return WrappedKeyBundle(
            salt_b64=base64.b64encode(salt).decode("ascii"),
            nonce_b64=base64.b64encode(blob.nonce).decode("ascii"),
            ciphertext_b64=base64.b64encode(blob.ciphertext).decode("ascii"),
            kdf_params=kdf_params,
        )

    @classmethod
    def unwrap_private_material(
        cls,
        bundle: WrappedKeyBundle,
        password: str,
        context_aad: bytes,
    ) -> bytes:
        """Decrypt password-wrapped private keys."""
        salt = base64.b64decode(bundle.salt_b64)
        nonce = base64.b64decode(bundle.nonce_b64)
        ct = base64.b64decode(bundle.ciphertext_b64)
        p = bundle.kdf_params
        kek = cls.derive_kek_from_password(password, salt, p["t"], p["m"], p["p"])
        return cls.decrypt_aead(EncryptedBlob(nonce=nonce, ciphertext=ct), kek, aad=context_aad)

    # ------------------------------------------------------------------
    # Digital Signatures (Ed25519) for Non-Repudiation
    # ------------------------------------------------------------------

    @staticmethod
    def generate_ed25519_keypair() -> Tuple[bytes, str]:
        """Generate an Ed25519 signing keypair; returns (private_pem_bytes, public_pem_str)."""
        private_key = ed25519.Ed25519PrivateKey.generate()
        private_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        public_pem = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("utf-8")
        return private_pem, public_pem

    @staticmethod
    def sign_ed25519(message: bytes, private_pem: bytes) -> bytes:
        """Create a deterministic Ed25519 signature over message."""
        priv = serialization.load_pem_private_key(private_pem, password=None)
        return priv.sign(message)

    @staticmethod
    def verify_ed25519(message: bytes, signature: bytes, public_pem: str) -> bool:
        """Verify an Ed25519 signature; returns False on any invalidity."""
        try:
            pub = serialization.load_pem_public_key(public_pem.encode("utf-8"))
            pub.verify(signature, message)
            return True
        except Exception:
            return False

    # ------------------------------------------------------------------
    # Hashing
    # ------------------------------------------------------------------

    @staticmethod
    def sha256_bytes(data: bytes) -> str:
        return hashlib.sha256(data).hexdigest()

    @staticmethod
    def sha256_raw(data: bytes) -> bytes:
        return hashlib.sha256(data).digest()
