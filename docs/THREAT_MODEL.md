# Formal Threat Model & Security Analysis — AegisLedger v2.3

## 1. System Scope & Assets
AegisLedger protects three primary security assets:
1. **Document Confidentiality & Integrity**: Arbitrary user files compressed, PADMÉ-padded, and encrypted at rest and during multi-recipient sharing.
2. **Cryptographic Identity & Key Material**: Per-user **MKEK (Master Key Encryption Key)**, **IETF X-Wing (`X25519 + ML-KEM-768`)** post-quantum hybrid KEM keys, **Ed25519** non-repudiation signing keys, and HKDF-derived SSE search keys.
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

### 3.1 Confidentiality, Ciphertext Integrity & Length-Hiding Padding (IND-CCA2 / AEAD + PADMÉ)
- Every document $D$ is optionally compressed (`zlib`), padded via **PADMÉ length-hiding padding** (USENIX Security 2019 PURBs, $\le 12\%$ space overhead, $O(\log \log N)$ length leakage) to mitigate compression-ratio side-channel leakage, and encrypted with a fresh 256-bit random DEK using **AES-256-GCM** with a unique 96-bit CSPRNG nonce.
- **Associated Data (AAD)** binds immutable metadata `al:v3:{doc_uuid}:{owner_id}:{version}:z{0|1}:p1` into the GCM authentication tag. Any bit-flip in ciphertext *or* attempt by $\mathcal{A}_1$ to transplant a ciphertext blob to another `doc_uuid`, `owner_id`, or `version` fails GCM verification (`InvalidTag`).

### 3.2 Zero-Knowledge MKEK Key Custody & Passwordless Shamir Recovery
- User passwords are never stored in plaintext or unsalted hashes; authentication uses **Argon2id** (`t=2, m=64 MiB, p=2`, unique 128-bit salts).
- Per-user **X-Wing (`X25519 + ML-KEM-768`)** and **Ed25519** private keys are AEAD-wrapped under a random 256-bit **MKEK (Master Key Encryption Key)** with user-bound AAD. The MKEK itself is dual-wrapped: (1) under an Argon2id password KEK, and (2) optionally under a 256-bit recovery key split via **$k$-of-$n$ Shamir's Secret Sharing over $GF(2^8)$**. This enables real passwordless account recovery without losing any encrypted documents or identity keys, while $k-1$ shares reveal strictly zero bits of information.

### 3.3 Post-Quantum Multi-Recipient Envelopes, Non-Repudiation & Forward Secrecy on Revocation
- Every upload/version is signed with the owner's **Ed25519** key over `sv:doc-sig:{doc_uuid}:{version}:{sha256_plaintext}`.
- Sharing creates a dedicated row in `document_envelopes` wrapping the DEK via the **IETF X-Wing Hybrid KEM (`X25519 + NIST FIPS 203 ML-KEM-768`)** transcript-bound `SHA3-256(ss_M || ss_X || ct_X || pk_X || XWING_LABEL)` combiner, guaranteeing multi-target IND-CCA2 confidentiality as long as at least one of X25519 or ML-KEM-768 remains unbroken.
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

## 5. Implemented Hardening (v2.3) & Open Research Frontiers
1. **IETF X-Wing Hybrid KEM (`X25519 + ML-KEM-768`, NIST FIPS 203)** *(Implemented)*: Transcript-bound `SHA3-256` combiner mitigating "Harvest Now, Decrypt Later" quantum adversaries.
2. **PADMÉ Length-Hiding Padding + Browser-Side WebCrypto E2EE** *(Implemented)*: Mitigates compression-length side-channels at rest and eliminates server-RAM plaintext exposure in E2EE mode.
3. **Standalone Trustless `.aegisproof.json` Verification Bundles** *(Implemented)*: Offline CLI/auditor verifier (`python main.py verify-proof`) validates SHA-256, Ed25519, RFC 6962 inclusion proofs, and live EVM `AuditAnchor.sol` state without trusting the API server.
4. **Closed-Loop Active UEBA Enforcement & Adaptive Evasion Analysis** *(Implemented)*: `CRITICAL` alerts actively revoke the insider's RAM session; adaptive business-hours throttling curves quantify the recall vs. exfiltration-rate boundary of 5-minute sliding-window features.
5. **Post-Quantum Digital Signatures (`ML-DSA-65` / NIST FIPS 204)** *(Research Frontier)*: Upgrading document & ledger Ed25519 signatures to hybrid `Ed25519 + ML-DSA-65` for full post-quantum authenticity.
6. **Forward-Private Dynamic SSE & Public Enterprise Traces** *(Research Frontier)*: Replacing static HMAC blind indexes with forward-private hash-chain SSE and evaluating UEBA on full CMU CERT Insider Threat r6.2 logs.
