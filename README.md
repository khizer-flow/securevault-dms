# AegisLedger (formerly SecureVault DMS)

**A Zero-Trust Post-Quantum Document Vault with Compress-then-Encrypt AEAD, Browser-Side WebCrypto E2EE, Live EVM Merkle Anchoring, and Explainable ML Insider-Threat Detection**

[![Python 3.10+](https://img.shields.io/badge/Python-3.10+-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Post-Quantum](https://img.shields.io/badge/PQC-X25519%20%2B%20ML--KEM--768%20(FIPS%20203)-a855f7)](securevault/crypto/pqc_hybrid.py)
[![AES-256-GCM](https://img.shields.io/badge/AEAD-zlib%20%2B%20AES--256--GCM-00D084)](https://cryptography.io/)
[![Solidity 0.8.20](https://img.shields.io/badge/EVM-AuditAnchor.sol%20(BSC%20Testnet)-818CF8)](https://testnet.bscscan.com/address/0x1F845B26F26b8E97101394AB3650EAD1C8516Be9)
[![Tests](https://img.shields.io/badge/pytest-13%20security%20tests-34D399)](tests/)

> **Live Demo:** [`https://aegisledger.onrender.com`](https://aegisledger.onrender.com/)  
> **Live On-Chain Deployment (BNB Smart Chain Testnet):**  
> Contract [`0x1F845B26F26b8E97101394AB3650EAD1C8516Be9`](https://testnet.bscscan.com/address/0x1F845B26F26b8E97101394AB3650EAD1C8516Be9) · Block `#150995007` · [View Deployment Tx on BscScan ↗](https://testnet.bscscan.com/tx/0xcdc6787e3a186f263e0bfe560aaaffce59dfaf51c00e3edd972e0d2cda07ccc6)

---

## Abstract

**SecureVault DMS v2.0** is a research-oriented, full-stack secure document management platform integrating **Applied Cryptography**, **Verifiable Distributed Ledgers (Blockchain)**, and **Explainable Machine Learning (UEBA)** under an explicit **Honest-but-Curious Server & Malicious Insider** threat model ([`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md)).

Originally developed as a basic coursework CLI prototype, v2.0 redesigns the system from the ground up to address real cryptographic and systems-security challenges:
1. **Authenticated Envelope Encryption & Zero-Knowledge Key Custody**: AES-256-GCM with metadata-bound Associated Data (AAD), Argon2id password hashing and client-side private key wrapping, Ed25519 non-repudiation signatures, per-recipient DEK envelopes with **cryptographic revocation (DEK rotation)**, **$k$-of-$n$ Shamir's Secret Sharing over $GF(2^8)$**, and **Searchable Symmetric Encryption (SSE)** via HMAC-SHA256 blind-index trapdoors.
2. **Verifiable Tamper-Evident Audit Ledger & On-Chain Anchoring**: An append-only, Ed25519-signed **RFC 6962 Merkle Transparency Log** supporting $O(\log N)$ inclusion and consistency proofs, paired with a Solidity smart contract ([`contracts/AuditAnchor.sol`](contracts/AuditAnchor.sol)) for immutable EVM root anchoring and trustless on-chain proof verification.
3. **Explainable ML Insider-Threat Detection (UEBA)**: An unsupervised ensemble (**Isolation Forest + Neural Bottleneck Autoencoder**) trained exclusively on benign operational telemetry that scores live audit events in real time, provides per-feature $z$-score attributions, and triggers automated zero-trust policy actions (`ALLOW`, `LOG_ALERT`, `STEP_UP_AUTH`, `QUARANTINE_SESSION`).

---

## System Architecture

```text
┌──────────────────────────────────────────────────────────────────────────────┐
│                  CLI / Interactive Research Web Dashboard                    │
│   (Zero-Trust Vault · SSE Search · Merkle Proof Verifier · UEBA Telemetry)  │
└──────────────────────────────────────┬───────────────────────────────────────┘
                                       │ REST API (FastAPI + Bearer JWT)
┌──────────────────────────────────────▼───────────────────────────────────────┐
│  PILLAR 1: Applied Cryptography      │  PILLAR 2: Verifiable Audit Ledger    │
│  • Argon2id Auth & Private Key Wrap  │  • Hash-Chained, Ed25519-Signed Log   │
│  • AES-256-GCM (AEAD + Metadata AAD) │  • RFC 6962 Domain-Separated Merkle   │
│  • Multi-Recipient RSA-OAEP Envelopes│  • O(log N) Inclusion & Consistency   │
│  • Cryptographic Revocation (Rotate) │  • EVM Root Anchor (AuditAnchor.sol)  │
│  • Ed25519 Non-Repudiation Sigs      ├───────────────────────────────────────┤
│  • GF(2^8) Shamir k-of-n Recovery    │  PILLAR 3: Explainable ML (UEBA)      │
│  • HMAC-SHA256 Blind-Index SSE       │  • 10-D Sliding-Window Telemetry      │
│                                      │  • Isolation Forest + MLP Autoencoder │
│                                      │  • Per-Alert Feature Attribution (σ)  │
└──────────────────────────────────────┴───────────────────────────────────────┘
```

---

## Security Evolution: v1.0 Coursework Prototype vs. v2.0 Research System

| Dimension | v1.0 (Initial Class Prototype) | v2.0 (Research-Grade Architecture) |
|---|---|---|
| **Password Storage** | Unsalted `SHA-256` | **Argon2id** (`t=2, m=64 MiB, p=2`, 128-bit random salt) |
| **Symmetric Encryption** | Unauthenticated `AES-256-CBC` (malleable) | **Compress-then-Encrypt (`zlib` → `AES-256-GCM`)** with metadata-bound AAD |
| **Private Key Custody** | Plaintext PEM stored directly in SQLite | **Password-wrapped via Argon2id KEK + AES-GCM**; unwrapped in volatile RAM only |
| **Multi-User Sharing** | Overwrote `documents.encrypted_key` (locked owner out) | **Post-Quantum Hybrid `X25519 + ML-KEM-768` (FIPS 203)** per-recipient envelopes |
| **Client-Side E2EE** | None | **Browser WebCrypto API** (`PBKDF2-SHA256` + `AES-256-GCM`) zero-knowledge mode |
| **Access Revocation** | Not supported | **Cryptographic Revocation**: DEK rotation + re-encryption + version bump |
| **Encrypted Search** | Not supported | **SSE Blind-Index** (`HMAC-SHA256` trapdoors via HKDF subkey) |
| **Key Recovery** | None | **Shamir's Secret Sharing ($k$-of-$n$)** over $GF(2^8)$ |
| **Auditability** | None | **RFC 6962 Merkle Transparency Log** + Ed25519 sigs + [`AuditAnchor.sol`](contracts/AuditAnchor.sol) |
| **Threat Detection** | None | **Ensemble UEBA** (Isolation Forest + Neural Autoencoder) + feature attribution |
| **Admin RBAC** | Self-selectable at registration | Server-enforced `ADMIN_BOOTSTRAP_TOKEN` |

---

## Empirical Evaluation & Benchmarks

All benchmarks are reproducible via `python main.py benchmark` (raw outputs saved in [`benchmarks/results.json`](benchmarks/results.json)).

![SecureVault DMS v2.0 Empirical Benchmarks](docs/figures/benchmarks.png)

### 1. AES-256-GCM AEAD Envelope Throughput (with AAD)
| Payload Size | Encrypt Latency | Decrypt + AAD Verify | Encrypt Throughput | Decrypt Throughput |
|---:|---:|---:|---:|---:|
| 64 KB | 0.019 ms | 0.015 ms | 3,232.5 MB/s | 4,067.7 MB/s |
| 256 KB | 0.062 ms | 0.057 ms | 4,029.7 MB/s | 4,414.2 MB/s |
| 1 MB | 0.408 ms | 0.390 ms | 2,453.9 MB/s | 2,566.4 MB/s |
| 10 MB | 4.197 ms | 3.856 ms | 2,382.6 MB/s | 2,593.3 MB/s |

### 2. Post-Quantum Hybrid KEM (`X25519 + ML-KEM-768`, NIST FIPS 203) vs. Classical RSA-2048
| Key Encapsulation Scheme | KeyGen | Wrap / Encaps | Unwrap / Decaps | Quantum Resistant? |
|---|---:|---:|---:|:---:|
| Classical `RSA-2048-OAEP` | 62.92 ms | 0.06 ms | 27.93 ms | No (Shor's algorithm) |
| **Hybrid `X25519 + ML-KEM-768`** | **9.16 ms** | **4.34 ms** | **5.75 ms** | **Yes (NIST FIPS 203)** |

### 3. RFC 6962 Merkle Inclusion Proof Scaling ($O(\log N)$)
| Audit Log Size ($N$) | Proof Hashes | Proof Size (Bytes) | Proof Verification Latency |
|---:|---:|---:|---:|
| 64 | 6 | 192 B | 7.58 µs |
| 256 | 8 | 256 B | 10.40 µs |
| 1,024 | 10 | 320 B | 12.48 µs |
| 4,096 | 12 | 384 B | 14.77 µs |

### 4. Explainable UEBA Anomaly Detector (5 Attack Classes + 4-Model Ablation)
Evaluated on an 800-event benign training baseline and a held-out mixed test set covering 5 threat classes — including **CERT-style Stealthy Low-and-Slow Insider Exfiltration** (87.5% recall), *Insider Burst Exfiltration* (91.7%), *Credential Stuffing* (100%), *Sharing Fan-Out* (100%), and *Destructive Privilege Abuse* (100%):

| Detector Model (Ablation) | ROC-AUC | PR-AUC |
|---|---:|---:|
| One-Class SVM (RBF Baseline) | 0.9997 | 0.9995 |
| Isolation Forest Only | 0.9984 | 0.9973 |
| Neural Bottleneck Autoencoder Only | 0.9999 | 0.9998 |
| **Calibrated Ensemble (IF + AE)** | **0.9995** | **0.9992** |

> *Note on Evaluation Scope*: The metrics above are measured on our reproducible synthetic enterprise workload simulator (`securevault/ml/simulator.py`), where attack bursts exhibit clear behavioral separation from baseline activity. Evaluating against stealthier, low-and-slow APT exfiltration traces (e.g., CERT Insider Threat datasets) is a planned next step.

---

## Quick Start

### 1. Setup Environment
```bash
git clone https://github.com/khizer-flow/securevault-dms.git
cd securevault-dms
python -m venv .venv
# Windows:
.venv\Scripts\activate
# Linux / macOS:
source .venv/bin/activate

pip install -r requirements.txt
```

### 2. Launch Interactive Web Dashboard & REST API
```bash
python main.py api
# Open http://127.0.0.1:8000 (Dashboard) or http://127.0.0.1:8000/docs (OpenAPI)
```

### 3. Launch Zero-Trust CLI
```bash
python main.py cli
```

### 4. Run Security Test Suite & Empirical Benchmarks
```bash
pytest -v
python main.py benchmark
```

---

## Project Structure

```text
securevault-dms/
├── securevault/
│   ├── crypto/          # AES-256-GCM (AAD), Argon2id, RSA-OAEP, Ed25519, GF(2^8) Shamir, SSE
│   ├── ledger/          # RFC 6962 Merkle Tree (inclusion & consistency proofs) + signed audit log
│   ├── ml/              # 10-D telemetry extractor, IForest+Autoencoder UEBA, attack simulator
│   ├── storage/         # Normalized SQLite schema (WAL + foreign keys)
│   ├── services/        # Zero-trust AuthService & VaultService (revocation + key rotation)
│   ├── api/             # FastAPI REST endpoints
│   └── cli/             # Interactive CLI
├── web/                 # Dark-mode Research & Operations Web Dashboard
├── contracts/           # AuditAnchor.sol (EVM Merkle root anchor + on-chain proof verifier)
├── benchmarks/          # Reproducible throughput, Merkle scaling, and ML evaluation suite
├── tests/               # 11 cryptographic, tamper-detection, ML, and end-to-end API tests
├── docs/                # Formal THREAT_MODEL.md and generated benchmark figures
└── main.py              # Unified entrypoint (api | cli | benchmark)
```

---

## Author

**Khizer Jahangir Khan** — BS Computer Science, COMSATS University Islamabad  
Research Interests: Cybersecurity, Applied Cryptography, AI/ML Security, and Verifiable Distributed Systems  
GitHub: [@khizer-flow](https://github.com/khizer-flow)

## License

MIT License — see [LICENSE](LICENSE).
