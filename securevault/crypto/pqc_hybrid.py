"""Post-Quantum Hybrid Key Encapsulation Mechanism following IETF X-Wing
(X25519 + NIST FIPS 203 ML-KEM-768, draft-connolly-cfrg-xwing-kem).

Protects against "Harvest Now, Decrypt Later" quantum adversaries by combining:
  - Classical Elliptic-Curve Diffie-Hellman (X25519)
  - Post-Quantum Module-Lattice KEM (ML-KEM-768 / NIST FIPS 203)

IETF X-Wing Transcript-Bound Combiner:
    KEK = SHA3-256(ss_M || ss_X || ct_X || pk_X || XWING_LABEL)
where:
    ss_M        = ML-KEM-768 shared secret (32 bytes)
    ss_X        = X25519(eph_sk, recip_pk) shared secret (32 bytes)
    ct_X        = ephemeral X25519 public key (32 bytes)
    pk_X        = recipient static X25519 public key (32 bytes)
    XWING_LABEL = 0x5c2e2f2f5e5c (b"\\.//^\\")

Security property:
    Binding ct_X and pk_X into SHA3-256 achieves multi-target IND-CCA2 hybrid
    security (Barbosa, Connolly, Duarte, Kaiser, Schwabe, Varner, Westerbaan):
    confidentiality holds as long as AT LEAST ONE of X25519 or ML-KEM-768
    remains unbroken.
"""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass
from typing import Tuple

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import x25519
from kyber_py.ml_kem import ML_KEM_768

from securevault.crypto.primitives import CryptoPrimitives, EncryptedBlob


@dataclass(frozen=True)
class HybridPublicKey:
    """Serializable X-Wing hybrid public key (X25519 + ML-KEM-768 encapsulation key)."""
    x25519_pub_b64: str
    mlkem768_ek_b64: str

    def to_json(self) -> str:
        return json.dumps({
            "alg": "X-Wing(X25519+ML-KEM-768)",
            "x25519_pub": self.x25519_pub_b64,
            "mlkem768_ek": self.mlkem768_ek_b64,
        }, sort_keys=True)

    @classmethod
    def from_json(cls, payload: str) -> "HybridPublicKey":
        d = json.loads(payload)
        return cls(x25519_pub_b64=d["x25519_pub"], mlkem768_ek_b64=d["mlkem768_ek"])


@dataclass(frozen=True)
class HybridPrivateKey:
    """Serializable X-Wing hybrid private key (must be MKEK-wrapped before DB storage)."""
    x25519_priv_b64: str
    mlkem768_dk_b64: str

    def to_bytes(self) -> bytes:
        return json.dumps({
            "alg": "X-Wing(X25519+ML-KEM-768)",
            "x25519_priv": self.x25519_priv_b64,
            "mlkem768_dk": self.mlkem768_dk_b64,
        }, sort_keys=True).encode("utf-8")

    @classmethod
    def from_bytes(cls, raw: bytes) -> "HybridPrivateKey":
        d = json.loads(raw.decode("utf-8"))
        return cls(x25519_priv_b64=d["x25519_priv"], mlkem768_dk_b64=d["mlkem768_dk"])


class PostQuantumHybridKEM:
    """IETF X-Wing (ML-KEM-768 + X25519) Hybrid DEK Envelope Wrapper."""

    # Exact 6-byte IETF X-Wing domain separation label: 0x5c2e2f2f5e5c
    XWING_LABEL = bytes.fromhex("5c2e2f2f5e5c")

    @staticmethod
    def generate_keypair() -> Tuple[HybridPrivateKey, HybridPublicKey]:
        """Generate a matched (X25519 + ML-KEM-768) hybrid keypair."""
        x_priv = x25519.X25519PrivateKey.generate()
        x_priv_raw = x_priv.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
        x_pub_raw = x_priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )

        ek, dk = ML_KEM_768.keygen()

        priv = HybridPrivateKey(
            x25519_priv_b64=base64.b64encode(x_priv_raw).decode("ascii"),
            mlkem768_dk_b64=base64.b64encode(dk).decode("ascii"),
        )
        pub = HybridPublicKey(
            x25519_pub_b64=base64.b64encode(x_pub_raw).decode("ascii"),
            mlkem768_ek_b64=base64.b64encode(ek).decode("ascii"),
        )
        return priv, pub

    @classmethod
    def _xwing_combiner(
        cls,
        ss_mlkem: bytes,
        ss_x25519: bytes,
        ct_x25519: bytes,
        pk_x25519: bytes,
    ) -> bytes:
        """IETF X-Wing SHA3-256 transcript-bound KEM combiner."""
        return hashlib.sha3_256(
            ss_mlkem + ss_x25519 + ct_x25519 + pk_x25519 + cls.XWING_LABEL
        ).digest()

    @classmethod
    def wrap_dek(cls, dek: bytes, recipient_pub: HybridPublicKey) -> str:
        """Encapsulate a 256-bit DEK under recipient's X-Wing (X25519 + ML-KEM-768) public key."""
        # 1. Classical X25519 ephemeral ECDH
        eph_priv = x25519.X25519PrivateKey.generate()
        eph_pub_raw = eph_priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        recip_x_pub_raw = base64.b64decode(recipient_pub.x25519_pub_b64)
        recip_x_pub = x25519.X25519PublicKey.from_public_bytes(recip_x_pub_raw)
        ss_x25519 = eph_priv.exchange(recip_x_pub)

        # 2. Post-Quantum ML-KEM-768 encapsulation
        ek = base64.b64decode(recipient_pub.mlkem768_ek_b64)
        ss_mlkem, kem_ct = ML_KEM_768.encaps(ek)

        # 3. X-Wing transcript-bound combiner -> AES-256-GCM wrap DEK
        kek = cls._xwing_combiner(ss_mlkem, ss_x25519, eph_pub_raw, recip_x_pub_raw)
        aad = b"al:xwing-envelope:v2:" + eph_pub_raw + hashlib.sha256(kem_ct).digest()
        wrapped_blob = CryptoPrimitives.encrypt_aead(dek, kek, aad=aad)

        return json.dumps({
            "alg": "X-Wing(X25519+ML-KEM-768)+AES-256-GCM",
            "eph_x25519_pub": base64.b64encode(eph_pub_raw).decode("ascii"),
            "mlkem768_ct": base64.b64encode(kem_ct).decode("ascii"),
            "wrapped_dek": base64.b64encode(wrapped_blob.serialize()).decode("ascii"),
        }, sort_keys=True)

    @classmethod
    def unwrap_dek(cls, envelope_json: str, recipient_priv: HybridPrivateKey) -> bytes:
        """Decapsulate a 256-bit DEK using recipient's X-Wing private key."""
        env = json.loads(envelope_json)
        eph_pub_raw = base64.b64decode(env["eph_x25519_pub"])
        kem_ct = base64.b64decode(env["mlkem768_ct"])
        wrapped_raw = base64.b64decode(env["wrapped_dek"])

        # 1. Classical X25519 exchange + derive recipient static public key for transcript binding
        x_priv = x25519.X25519PrivateKey.from_private_bytes(
            base64.b64decode(recipient_priv.x25519_priv_b64)
        )
        recip_x_pub_raw = x_priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        eph_pub = x25519.X25519PublicKey.from_public_bytes(eph_pub_raw)
        ss_x25519 = x_priv.exchange(eph_pub)

        # 2. Post-Quantum ML-KEM-768 decapsulation
        dk = base64.b64decode(recipient_priv.mlkem768_dk_b64)
        ss_mlkem = ML_KEM_768.decaps(dk, kem_ct)

        # 3. Derive X-Wing KEK & decrypt DEK
        kek = cls._xwing_combiner(ss_mlkem, ss_x25519, eph_pub_raw, recip_x_pub_raw)
        aad = b"al:xwing-envelope:v2:" + eph_pub_raw + hashlib.sha256(kem_ct).digest()
        return CryptoPrimitives.decrypt_aead(EncryptedBlob.deserialize(wrapped_raw), kek, aad=aad)
