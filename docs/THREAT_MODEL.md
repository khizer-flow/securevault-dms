# Formal Threat Model & Security Analysis — SecureVault DMS v2.0

## 1. System Scope & Assets
SecureVault DMS protects three primary security assets:
1. **Document Confidentiality & Integrity**: Arbitrary user files encrypted at rest and during multi-recipient sharing.
2. **Cryptographic Identity & Key Material**: Per-user RSA-2048 (key encapsulation), Ed25519 (non-repudiation), and HKDF-derived SSE search keys.
3. **Audit History & Behavioral Telemetry**: The complete append-only sequence of authentication, access, sharing, and revocation events.

---

## 2. Adversary Model
We analyze SecureVault DMS under three distinct, realistic adversary classes:

| Adversary | Capabilities | Assumptions / Boundaries |
|---|---|---|
| **$\mathcal{A}_1$: Honest-but-Curious / Compromised Storage Server** | Full read/write access to SQLite (`securevault.db`), encrypted object store (`data/vault_objects/`), and blind-index tokens. May attempt ciphertext swapping, metadata tampering, or audit-log rewriting. | Cannot break AES-256-GCM, RSA-2048-OAEP, Ed25519, SHA-256, or Argon2id. Does not observe plaintext user passwords during offline compromise. |
| **$\mathcal{A}_2$: Revoked / Malicious Insider** | Previously possessed valid credentials and an authorized RSA-wrapped DEK for document $D$ at version $v$. Attempts unauthorized exfiltration, bulk downloads, or decryption of $D$ after revocation at version $v+1$. | Cannot prevent key rotation by the owner; retains only copies downloaded *prior* to revocation (inherent to any non-DRM system). |
| **$\mathcal{A}_3$: External Network / Brute-Force Attacker** | Can probe `/api/auth/login`, attempt credential stuffing, forge JWTs, or attempt privilege escalation via `/api/auth/register`. | Does not possess the server's JWT signing secret or `ADMIN_BOOTSTRAP_TOKEN`. |

---

## 3. Security Properties & Cryptographic Guarantees

### 3.1 Confidentiality & Ciphertext Integrity (IND-CCA2 / AEAD)
- Every document $D$ is encrypted with a fresh 256-bit random DEK using **AES-256-GCM** with a unique 96-bit CSPRNG nonce.
- **Associated Data (AAD)** binds immutable metadata `sv:v2:{doc_uuid}:{owner_id}:{version}` into the GCM authentication tag. Any bit-flip in ciphertext *or* attempt by $\mathcal{A}_1$ to transplant a ciphertext blob to another `doc_uuid`, `owner_id`, or `version` fails GCM verification (`InvalidTag`).

### 3.2 Zero-Knowledge Key Custody at Rest
- User passwords are never stored in plaintext or unsalted hashes; authentication uses **Argon2id** (`t=2, m=64 MiB, p=2`, unique 128-bit salts).
- User RSA-2048 and Ed25519 private keys are encrypted with **AES-256-GCM** using a separate Argon2id-derived KEK with user-bound AAD (`rsa-priv:{username}`). A full database dump gives $\mathcal{A}_1$ zero raw private keys.

### 3.3 Non-Repudiation & Multi-Recipient Forward Secrecy on Revocation
- Every upload/version is signed with the owner's **Ed25519** key over `sv:doc-sig:{doc_uuid}:{version}:{sha256_plaintext}`.
- Sharing creates a dedicated row in `document_envelopes` (wrapping the DEK with the recipient's RSA-OAEP-SHA256 public key), preserving owner and sibling access.
- **Cryptographic Revocation**: Revoking user $U$ deletes $U$'s envelope, generates a fresh 256-bit DEK, increments `version`, re-encrypts the payload under new AAD, and re-wraps the new DEK exclusively for remaining recipients. $U$'s old DEK cannot decrypt version $v+1$.

### 3.4 Threshold Key Recovery (Information-Theoretic Security)
- Master recovery secrets can be split using **Shamir's Secret Sharing ($k$-of-$n$) over $GF(2^8)$** (irreducible polynomial $x^8+x^4+x^3+x+1$). Any $k$ shares reconstruct the secret via Lagrange interpolation; any $k-1$ shares yield strictly zero bits of information.

### 3.5 Tamper-Evident Auditability (RFC 6962 Merkle Log + EVM Anchoring)
- Audit entries are canonicalized, hash-chained (`prev_hash`), Ed25519-signed by the ledger authority, and inserted into an **RFC 6962 Merkle Tree** with domain-separated hashing (`0x00 || leaf`, `0x01 || left || right`) to prevent second-preimage attacks.
- Periodic 32-byte Merkle roots are anchored in [`contracts/AuditAnchor.sol`](../contracts/AuditAnchor.sol) with strictly monotonic tree sizes. Any retroactive edit, deletion, or rollback by $\mathcal{A}_1$ invalidates either Ed25519 signatures, the hash chain, or the $O(\log N)$ Merkle consistency proof against anchored roots.

### 3.6 Privacy-Preserving Search (SSE Leakage Profile)
- Blind-index tokens are computed as `HMAC-SHA256(k_sse, domain || keyword)` using an HKDF-derived per-user search key.
- **Explicit Leakage Profile**: Following standard SSE literature (Curtmola et al.), the server learns *search pattern* (whether two queries searched the same opaque token) and *access pattern* (which encrypted `doc_id`s matched), while learning **zero plaintext keywords or document content**.

---

## 4. STRIDE Threat Matrix

| STRIDE Category | Concrete Threat | Mitigation in SecureVault DMS v2.0 |
|---|---|---|
| **Spoofing** | Credential stuffing / forged admin signup | Argon2id password hashing, bootstrap-gated admin token, JWT verification, UEBA velocity detection |
| **Tampering** | Ciphertext bit-flip, AAD swap, SQLite audit log edit | AES-256-GCM AEAD+AAD, Ed25519 signatures, RFC 6962 Merkle tree + on-chain `AuditAnchor.sol` |
| **Repudiation** | User denies uploading or sharing a sensitive file | Ed25519 document signatures + signed hash-chained Merkle audit log |
| **Information Disclosure** | SQLite dump, plaintext keyword leakage, revoked user access | Argon2id-wrapped private keys, AES-256-GCM, HMAC blind-index SSE, DEK rotation on revocation |
| **Denial of Service** | Brute-force login floods / exfiltration bursts | Real-time UEBA anomaly scoring (`STEP_UP_AUTH` / `QUARANTINE_SESSION` policy triggers) |
| **Elevation of Privilege** | Self-registration as `admin` (fixed from v1) | Server-enforced `ADMIN_BOOTSTRAP_TOKEN` & per-envelope authorization checks |

---

## 5. Post-Quantum & Browser E2EE Hardening (v2.1) + Remaining Research Frontiers
1. **Post-Quantum Hybrid KEM (`X25519 + ML-KEM-768`, NIST FIPS 203)** *(Implemented in v2.1)*: Document DEKs are wrapped using both classical X25519 ECDH and NIST-standardized ML-KEM-768 lattice KEM combined via HKDF-SHA256, mitigating "Harvest Now, Decrypt Later" quantum adversaries.
2. **Browser-Side Zero-Knowledge E2EE (`WebCrypto API`)** *(Implemented in v2.1)*: Users can optionally encrypt payloads inside the browser (`PBKDF2-SHA256` + `AES-256-GCM`) before transmission so neither plaintext nor client passphrases ever enter API server RAM.
3. **Hardware Key Custody (HSM/TPM)** *(Production Roadmap)*: Production government/enterprise deployments should back ledger signing keys with FIPS 140-3 HSMs and replace SQLite with replicated PostgreSQL + encrypted object storage (Docker Compose packaging included).
4. **SSE Volume & Pattern Leakage** *(Research Frontier)*: Static HMAC blind indexes leak search/access patterns; integrating Dynamic Forward-Private SSE or ORAM is an active research direction.
5. **Real-World Telemetry Validation** *(Research Frontier)*: Extending the UEBA evaluation from synthetic burst + CERT-style low-and-slow scenarios to full public enterprise datasets (e.g., CMU CERT Insider Threat r6.2).
