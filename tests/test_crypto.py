"""Cryptographic property & negative security tests."""

import secrets
import pytest
from cryptography.exceptions import InvalidTag

from securevault.crypto.padding import padme_pad, padme_padded_length, padme_unpad
from securevault.crypto.pqc_hybrid import PostQuantumHybridKEM
from securevault.crypto.primitives import CryptoPrimitives, EncryptedBlob
from securevault.crypto.shamir import ShamirSecretSharing, SecretShare
from securevault.crypto.sse import SearchableEncryption


def test_padme_length_hiding_padding_roundtrip_and_overhead():
    for size in (0, 1, 17, 255, 1024, 5000, 65537):
        payload = secrets.token_bytes(size)
        padded = padme_pad(payload)
        assert padme_unpad(padded) == payload
        # PADME worst-case overhead is <= 12% for non-trivial files
        if size >= 256:
            assert len(padded) <= int((size + 4) * 1.13) + 1
    assert padme_padded_length(1000) == padme_padded_length(1020)


def test_pqc_hybrid_x25519_mlkem768_wrap_unwrap_and_tamper():
    priv, pub = PostQuantumHybridKEM.generate_keypair()
    other_priv, _ = PostQuantumHybridKEM.generate_keypair()
    dek = CryptoPrimitives.generate_dek()

    envelope = PostQuantumHybridKEM.wrap_dek(dek, pub)
    assert "X-Wing" in envelope
    assert PostQuantumHybridKEM.unwrap_dek(envelope, priv) == dek

    # Wrong recipient's PQC private key MUST fail AEAD verification
    with pytest.raises(InvalidTag):
        PostQuantumHybridKEM.unwrap_dek(envelope, other_priv)


def test_argon2id_password_hashing_and_salting():
    h1 = CryptoPrimitives.hash_password("CorrectHorseBatteryStaple!")
    h2 = CryptoPrimitives.hash_password("CorrectHorseBatteryStaple!")
    assert h1 != h2  # Unique random salts prevent rainbow tables
    assert CryptoPrimitives.verify_password("CorrectHorseBatteryStaple!", h1)
    assert not CryptoPrimitives.verify_password("WrongPassword123", h1)


def test_aead_tampering_and_aad_mismatch_rejected():
    dek = CryptoPrimitives.generate_dek()
    aad = b"sv:v2:doc-123:owner-1:v1"
    plaintext = b"Confidential graduate research thesis draft."

    blob = CryptoPrimitives.encrypt_aead(plaintext, dek, aad=aad)
    assert CryptoPrimitives.decrypt_aead(blob, dek, aad=aad) == plaintext

    # Negative test 1: 1-bit ciphertext flip MUST raise InvalidTag
    tampered_ct = bytearray(blob.ciphertext)
    tampered_ct[0] ^= 0x01
    with pytest.raises(InvalidTag):
        CryptoPrimitives.decrypt_aead(EncryptedBlob(blob.nonce, bytes(tampered_ct)), dek, aad=aad)

    # Negative test 2: Swapped AAD (e.g., doc_id or version mismatch) MUST raise InvalidTag
    with pytest.raises(InvalidTag):
        CryptoPrimitives.decrypt_aead(blob, dek, aad=b"sv:v2:doc-999:owner-1:v1")


def test_zero_knowledge_private_key_wrapping():
    rsa_priv, rsa_pub = CryptoPrimitives.generate_rsa_keypair()
    aad = b"rsa-priv:alice"
    bundle = CryptoPrimitives.wrap_private_material(rsa_priv, "StrongPass#2026", aad)

    # Raw private key must never appear in serialized bundle
    assert "BEGIN PRIVATE KEY" not in bundle.to_json()

    # Correct password unwraps cleanly
    unwrapped = CryptoPrimitives.unwrap_private_material(bundle, "StrongPass#2026", aad)
    assert unwrapped == rsa_priv

    # Wrong password fails AEAD tag check
    with pytest.raises(InvalidTag):
        CryptoPrimitives.unwrap_private_material(bundle, "WrongPass#2026", aad)


def test_ed25519_signature_and_forgery_rejection():
    priv, pub = CryptoPrimitives.generate_ed25519_keypair()
    msg = b"sv:doc-sig:uuid-1:1:abc123"
    sig = CryptoPrimitives.sign_ed25519(msg, priv)

    assert CryptoPrimitives.verify_ed25519(msg, sig, pub)
    assert not CryptoPrimitives.verify_ed25519(msg + b"x", sig, pub)

    forged = bytearray(sig)
    forged[0] ^= 0xFF
    assert not CryptoPrimitives.verify_ed25519(msg, bytes(forged), pub)


def test_shamir_threshold_recovery_and_encoding():
    secret = secrets.token_bytes(32)
    shares = ShamirSecretSharing.split(secret, threshold=3, total_shares=5)
    assert len(shares) == 5

    # Round-trip encode/decode portable tokens
    decoded = [SecretShare.decode(s.encode()) for s in shares]

    # Any 3 shares reconstruct exact secret
    assert ShamirSecretSharing.combine([decoded[0], decoded[2], decoded[4]]) == secret
    assert ShamirSecretSharing.combine([decoded[1], decoded[3], decoded[4]]) == secret

    # Fewer than k shares rejected
    with pytest.raises(ValueError):
        ShamirSecretSharing.combine([decoded[0], decoded[1]])


def test_sse_blind_index_isolation():
    k_alice = SearchableEncryption.derive_search_key(b"alice-secret-material")
    k_bob = SearchableEncryption.derive_search_key(b"bob-secret-material")

    t_alice = SearchableEncryption.compute_trapdoor(k_alice, "confidential")
    t_bob = SearchableEncryption.compute_trapdoor(k_bob, "confidential")
    assert t_alice != t_bob
    assert "confidential" not in t_alice
    assert len(t_alice) == 64  # SHA-256 hex
