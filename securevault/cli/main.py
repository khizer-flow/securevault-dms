"""Interactive CLI for SecureVault DMS v2.0 (Zero-Trust Crypto + Merkle Ledger + UEBA)."""

from __future__ import annotations

import getpass
from pathlib import Path

from securevault.ledger.audit_log import AuditLedger
from securevault.ledger.merkle import MerkleTree
from securevault.services.auth_service import AuthService
from securevault.services.vault_service import VaultService
from securevault.storage.database import Database


def run_cli() -> None:
    db = Database()
    ledger = AuditLedger(db)
    vault = VaultService(db, ledger)
    auth = AuthService(db, ledger=ledger, on_event_callback=vault.evaluate_audit_event)

    session = None
    token = None

    print("\n" + "=" * 64)
    print("  SecureVault DMS v2.0 — Zero-Trust Cryptographic Vault CLI")
    print("  AES-256-GCM (AAD) | Argon2id | Ed25519 | RFC 6962 Merkle | UEBA")
    print("=" * 64)

    while True:
        try:
            if session is None:
                print("\n[1] Register   [2] Login   [3] Verify Merkle Ledger   [0] Exit")
                choice = input("> ").strip()
                if choice == "1":
                    u = input("Username: ").strip()
                    p = getpass.getpass("Password (min 8 chars): ")
                    res = auth.register(u, p)
                    print(f"[OK] Registered user '{res['username']}' (ID {res['user_id']})")
                elif choice == "2":
                    u = input("Username: ").strip()
                    p = getpass.getpass("Password: ")
                    token, session = auth.login(u, p)
                    print(f"[OK] Authenticated & private keys unwrapped in RAM for '{session.username}'")
                elif choice == "3":
                    report = ledger.verify_full_integrity()
                    print(f"[AUDIT] Valid={report['valid']} | Entries={report['entries_verified']} | Root={report['merkle_root'][:24]}...")
                elif choice == "0":
                    break
            else:
                print(f"\n--- Logged in as {session.username} ({session.role}) ---")
                print("[1] Upload   [2] Download   [3] List   [4] SSE Search   [5] Share")
                print("[6] Revoke (Rotate Key)   [7] Shamir Key Split   [8] Merkle Proof   [9] Logout")
                choice = input("> ").strip()

                if choice == "1":
                    path = Path(input("File path: ").strip())
                    tags = [t.strip() for t in input("Tags (comma-separated, optional): ").split(",") if t.strip()]
                    res = vault.upload_document(session, path.name, path.read_bytes(), tags=tags)
                    print(f"[OK] Uploaded ID={res['id']} v{res['version']} | SSE tokens={res['sse_indexed_tokens']} | Audit seq={res['audit_seq']}")
                elif choice == "2":
                    doc_id = int(input("Document ID: ").strip())
                    out = Path(input("Output file path: ").strip())
                    fname, data, meta = vault.download_document(session, doc_id)
                    out.write_bytes(data)
                    print(f"[OK] Decrypted '{fname}' -> {out} | AEAD={meta['aead_verified']} Ed25519={meta['signature_verified']}")
                elif choice == "3":
                    docs = vault.list_documents(session)
                    print("Owned:", docs["owned"])
                    print("Shared with me:", docs["shared_with_me"])
                elif choice == "4":
                    kw = input("Encrypted search keyword: ").strip()
                    hits = vault.search_encrypted(session, kw)
                    print(f"[SSE] Found {len(hits)} document(s):", [(h["id"], h["filename"]) for h in hits])
                elif choice == "5":
                    doc_id = int(input("Document ID: ").strip())
                    target = input("Target username: ").strip()
                    res = vault.share_document(session, doc_id, target)
                    print(f"[OK] Shared doc {doc_id} with {res['shared_with']}")
                elif choice == "6":
                    doc_id = int(input("Document ID: ").strip())
                    target = input("Revoke username: ").strip()
                    res = vault.revoke_access(session, doc_id, target)
                    print(f"[OK] Revoked {target} & rotated DEK -> v{res['new_version']}")
                elif choice == "7":
                    shares = auth.create_recovery_shares(session, threshold=2, total_shares=3)
                    print("[SHAMIR 2-of-3 Shares]")
                    for s in shares:
                        print(" ", s)
                elif choice == "8":
                    seq = int(input("Audit event sequence #: ").strip())
                    proof = ledger.get_inclusion_proof(seq)
                    ok = MerkleTree.verify_inclusion_proof(proof)
                    print(f"[MERKLE] Inclusion proof verified={ok} | Path length={len(proof.audit_path)} | Root={proof.root_hash[:24]}...")
                elif choice == "9":
                    if token:
                        auth.logout(token)
                    session = None
                    token = None
                    print("[OK] Session locked & keys cleared.")
        except KeyboardInterrupt:
            break
        except Exception as exc:
            print(f"[ERROR] {exc}")
