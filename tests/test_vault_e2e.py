"""End-to-end security & API tests: multi-user sharing, cryptographic revocation, SSE, and RBAC."""

from fastapi.testclient import TestClient
from securevault.api.app import create_app


def test_e2e_zero_trust_vault_sharing_revocation_and_sse(tmp_path):
    app = create_app(db_path=tmp_path / "e2e.db", storage_dir=tmp_path / "objects")
    client = TestClient(app)

    # 1. Self-promotion to admin without bootstrap token MUST be rejected
    r_bad_admin = client.post("/api/auth/register", json={
        "username": "mallory", "password": "Password123!", "role": "admin"
    })
    assert r_bad_admin.status_code == 403

    # 2. Register & login Alice, Bob, Charlie
    for uname in ("alice", "bob", "charlie"):
        r = client.post("/api/auth/register", json={"username": uname, "password": f"{uname}_Pass2026!"})
        assert r.status_code == 200

    tok_alice = client.post("/api/auth/login", json={"username": "alice", "password": "alice_Pass2026!"}).json()["access_token"]
    tok_bob = client.post("/api/auth/login", json={"username": "bob", "password": "bob_Pass2026!"}).json()["access_token"]
    tok_charlie = client.post("/api/auth/login", json={"username": "charlie", "password": "charlie_Pass2026!"}).json()["access_token"]

    h_alice = {"Authorization": f"Bearer {tok_alice}"}
    h_bob = {"Authorization": f"Bearer {tok_bob}"}
    h_charlie = {"Authorization": f"Bearer {tok_charlie}"}

    # 3. Alice uploads an encrypted document with tags (compressible text -> tests zlib Compress-then-Encrypt)
    secret_payload = (b"Zero-trust thesis proposal for University of Alberta. " * 25)
    r_up = client.post(
        "/api/documents/upload",
        headers=h_alice,
        files={"file": ("thesis_proposal.txt", secret_payload, "text/plain")},
        data={"tags": "alberta, cryptography", "compress": "true"},
    )
    assert r_up.status_code == 200
    up_json = r_up.json()
    doc_id = up_json["id"]
    assert up_json["is_compressed"] is True
    assert up_json["compressed_size_bytes"] < up_json["size_bytes"]
    assert up_json["compression_savings_pct"] > 50.0

    # 4. SSE blind-index search finds the document without plaintext keyword storage
    r_search = client.get("/api/documents/search?q=alberta", headers=h_alice)
    assert r_search.status_code == 200
    assert len(r_search.json()["results"]) == 1
    assert r_search.json()["results"][0]["id"] == doc_id

    # 5. Multi-user share: Alice shares with BOTH Bob and Charlie, and Alice STILL keeps access!
    assert client.post(f"/api/documents/{doc_id}/share", headers=h_alice, json={"target_username": "bob"}).status_code == 200
    assert client.post(f"/api/documents/{doc_id}/share", headers=h_alice, json={"target_username": "charlie"}).status_code == 200

    for headers in (h_alice, h_bob, h_charlie):
        r_dl = client.get(f"/api/documents/{doc_id}/download", headers=headers)
        assert r_dl.status_code == 200
        assert r_dl.content == secret_payload
        assert r_dl.headers["X-SecureVault-AEAD-Verified"] == "True"
        assert r_dl.headers["X-SecureVault-Signature-Verified"] == "True"

    # 6. Cryptographic Revocation: Alice revokes Bob -> DEK rotates to v2
    r_rev = client.post(f"/api/documents/{doc_id}/revoke", headers=h_alice, json={"target_username": "bob"})
    assert r_rev.status_code == 200
    assert r_rev.json()["new_version"] == 2
    assert r_rev.json()["key_rotated"] is True

    # Bob is now cryptographically locked out; Alice and Charlie still decrypt v2 cleanly!
    assert client.get(f"/api/documents/{doc_id}/download", headers=h_bob).status_code == 403
    assert client.get(f"/api/documents/{doc_id}/download", headers=h_alice).content == secret_payload
    assert client.get(f"/api/documents/{doc_id}/download", headers=h_charlie).content == secret_payload

    # 7. Shamir 2-of-3 recovery split, verification & REAL passwordless account recovery!
    shares = client.post("/api/auth/recovery/split", headers=h_alice, json={"threshold": 2, "total_shares": 3}).json()["shares"]
    assert len(shares) == 3
    r_rec = client.post("/api/auth/recovery/verify", headers=h_alice, json={"shares": [shares[0], shares[2]]})
    assert r_rec.json()["verified"] is True

    # Passwordless reset via 2 Shamir shares (NO Authorization header!)
    r_reset = client.post("/api/auth/recovery/reset-password", json={
        "username": "alice",
        "shares": [shares[1], shares[2]],
        "new_password": "Alice_NewPass_2027!",
    })
    assert r_reset.status_code == 200
    assert r_reset.json()["recovered"] is True

    # Old password fails; new password unlocks the EXACT SAME MKEK & decrypts existing v2 document!
    assert client.post("/api/auth/login", json={"username": "alice", "password": "alice_Pass2026!"}).status_code == 401
    tok_alice_new = client.post("/api/auth/login", json={"username": "alice", "password": "Alice_NewPass_2027!"}).json()["access_token"]
    h_alice_new = {"Authorization": f"Bearer {tok_alice_new}"}
    assert client.get(f"/api/documents/{doc_id}/download", headers=h_alice_new).content == secret_payload

    # 8. Auth-protected Merkle anchor, standalone .aegisproof.json export & verification
    assert client.post("/api/ledger/anchor").status_code == 401  # Unauthenticated anchor rejected!
    r_anchor = client.post("/api/ledger/anchor", headers=h_alice_new)
    assert r_anchor.status_code == 200
    r_verify = client.get("/api/ledger/verify")
    assert r_verify.json()["valid"] is True
    r_proof = client.get("/api/ledger/proof/inclusion/0")
    assert r_proof.json()["verified_independently"] is True
    r_bundle = client.get("/api/ledger/proof-bundle/0", headers=h_alice_new)
    assert r_bundle.status_code == 200
    assert r_bundle.json()["offline_verification"]["valid"] is True

    # 9. Active UEBA Session Quarantine enforcement test
    app.state.auth.quarantine_user_sessions("charlie")
    r_quarantined = client.get(f"/api/documents/{doc_id}/download", headers=h_charlie)
    assert r_quarantined.status_code == 401
    assert "quarantined" in r_quarantined.json()["detail"].lower()
