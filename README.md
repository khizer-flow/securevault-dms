# AegisLedger (v2.3)

**A Zero-Trust Post-Quantum Document Vault with IETF X-Wing Hybrid KEM, PADMÉ Length-Hiding AEAD, Trustless Offline Merkle/EVM Proofs, and Active Explainable UEBA**

[![Python 3.10+](https://img.shields.io/badge/Python-3.10+-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Post-Quantum](https://img.shields.io/badge/PQC-IETF%20X--Wing%20(X25519%20%2B%20ML--KEM--768)-a855f7)](securevault/crypto/pqc_hybrid.py)
[![AEAD](https://img.shields.io/badge/AEAD-zlib%20%2B%20PADM%C3%89%20%2B%20AES--256--GCM-00D084)](securevault/crypto/padding.py)
[![Solidity 0.8.20](https://img.shields.io/badge/EVM-AuditAnchor.sol%20(BSC%20Testnet)-818CF8)](https://testnet.bscscan.com/address/0x3C6b51a1043A12c380dED7c1802c3Cd02Fb83B5F)
[![Tests](https://img.shields.io/badge/pytest-16%20security%20tests-34D399)](tests/)

> **Live Demo:** [`https://aegisledger.onrender.com`](https://aegisledger.onrender.com/)  
> **Live On-Chain Deployment (BNB Smart Chain Testnet):**  
> Contract [`0x3C6b51a1043A12c380dED7c1802c3Cd02Fb83B5F`](https://testnet.bscscan.com/address/0x3C6b51a1043A12c380dED7c1802c3Cd02Fb83B5F) · Block `#150997164` · [View Deployment Tx on BscScan ↗](https://testnet.bscscan.com/tx/0xefb6588b94604349bf3b761865930f7a58e55deb691bba09ae8290d6f8e430cc)

---

## Abstract

**AegisLedger (v2.3)** is a research-oriented, full-stack zero-trust document platform integrating **Post-Quantum Applied Cryptography**, **Verifiable Transparency Ledgers (RFC 6962 + EVM)**, and **Active Explainable UEBA** under an explicit **Honest-but-Curious Server & Malicious Insider** threat model ([`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md)).

Originally developed as a basic coursework CLI prototype, AegisLedger redesigns the system from the ground up to address real cryptographic and systems-security challenges:
1. **Post-Quantum Authenticated Envelope Encryption & MKEK Key Custody**: Compress-then-**PADMÉ**-then-Encrypt (`zlib` → USENIX '19 PADMÉ length-hiding padding → `AES-256-GCM` with metadata-bound AAD), **IETF X-Wing (`X25519 + NIST FIPS 203 ML-KEM-768`)** transcript-bound hybrid DEK envelopes, Argon2id-wrapped **Master Key Encryption Key (MKEK)** hierarchy with **real passwordless $k$-of-$n$ Shamir account recovery over $GF(2^8)$**, Ed25519 non-repudiation signatures, cryptographic revocation (DEK rotation), and HMAC-SHA256 blind-index SSE.
2. **Verifiable Tamper-Evident Audit Ledger, Live EVM Anchoring & Offline Proofs**: An atomic, append-only, Ed25519-signed **RFC 6962 Merkle Transparency Log** supporting $O(\log N)$ inclusion and consistency proofs, anchored on BNB Smart Chain Testnet via [`contracts/AuditAnchor.sol`](contracts/AuditAnchor.sol), with standalone trustless **`.aegisproof.json` bundles** verifiable offline via `python main.py verify-proof`.
3. **Active Explainable UEBA & Adaptive Evasion Analysis**: An unsupervised ensemble (**Isolation Forest + Neural Bottleneck Autoencoder**) trained exclusively on benign operational telemetry that scores live audit events in real time, explains alerts via **per-feature Autoencoder MSE reconstruction share**, enforces closed-loop **automated session quarantine**, and quantifies **adaptive business-hours evasion trade-offs**.

---

## System Architecture

```text
┌──────────────────────────────────────────────────────────────────────────────┐
│            CLI / Offline Proof Verifier / Interactive Web Dashboard          │
│   (Zero-Trust Vault · WebCrypto E2EE · SSE · .aegisproof · UEBA Telemetry)  │
└──────────────────────────────────────┬───────────────────────────────────────┘
                                       │ REST API (FastAPI + Bearer JWT)
┌──────────────────────────────────────▼───────────────────────────────────────┐
│  PILLAR 1: Applied Cryptography      │  PILLAR 2: Verifiable Audit Ledger    │
│  • Argon2id + MKEK Key Hierarchy     │  • Atomic Hash-Chained Ed25519 Log    │
│  • zlib + PADMÉ + AES-256-GCM (AAD)  │  • RFC 6962 Domain-Separated Merkle   │
│  • IETF X-Wing (X25519 + ML-KEM-768) │  • O(log N) Inclusion & Consistency   │
│  • Cryptographic Revocation (Rotate) │  • Live EVM Anchor (AuditAnchor.sol)  │
│  • Ed25519 Non-Repudiation Sigs      │  • Offline .aegisproof.json Verifier  │
│  • GF(2^8) Shamir Passwordless Reset ├───────────────────────────────────────┤
│  • HMAC-SHA256 Blind-Index SSE       │  PILLAR 3: Active Explainable UEBA    │
│                                      │  • 10-D Sliding-Window Telemetry      │
│                                      │  • Isolation Forest + MLP Autoencoder │
│                                      │  • Per-Feature MSE Reconstruction XAI │
│                                      │  • Closed-Loop Session Quarantine     │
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

### 4. Run Security Test Suite, Benchmarks & Offline Proof Verifier
```bash
pytest -v
python main.py benchmark
python main.py verify-proof path/to/event-0.aegisproof.json --rpc https://data-seed-prebsc-1-s1.binance.org:8545
```

---

## Project Structure

```text
securevault-dms/
├── securevault/
│   ├── crypto/          # IETF X-Wing (X25519+ML-KEM-768), PADMÉ padding, AES-GCM, Argon2id, Ed25519, Shamir, SSE
│   ├── ledger/          # RFC 6962 Merkle Tree, atomic signed audit log, EVM client, offline .aegisproof verifier
│   ├── ml/              # 10-D telemetry extractor, IForest+Autoencoder UEBA, MSE XAI, adaptive evasion simulator
│   ├── storage/         # Normalized SQLite schema (WAL + foreign keys + IMMEDIATE transactions)
│   ├── services/        # MKEK AuthService (passwordless Shamir reset + quarantine) & VaultService
│   ├── api/             # FastAPI REST endpoints
│   └── cli/             # Interactive CLI
├── web/                 # Dark-mode Research & Operations Web Dashboard (WebCrypto E2EE)
├── contracts/           # AuditAnchor.sol (EVM Merkle root anchor + on-chain proof verifier)
├── benchmarks/          # Reproducible throughput, PQC, Merkle scaling & adaptive evasion suite
├── tests/               # 16 cryptographic, PADMÉ, offline-proof, EVM, ML & end-to-end security tests
├── docs/                # Formal THREAT_MODEL.md and 4-panel empirical benchmark figure
├── .github/workflows/   # Automated GitHub Actions CI (Python 3.11 & 3.12)
└── main.py              # Unified entrypoint (api | cli | benchmark | verify-proof)
```

---

## Author

**Khizer Jahangir Khan** — BS Computer Science, COMSATS University Islamabad  
Research Interests: Cybersecurity, Applied Cryptography, AI/ML Security, and Verifiable Distributed Systems  
GitHub: [@khizer-flow](https://github.com/khizer-flow)

## License

MIT License — see [LICENSE](LICENSE).
