"""Reproducible Empirical Benchmarks for SecureVault DMS v2.0.

Measures:
  1. AES-256-GCM AEAD encryption/decryption throughput (MB/s) across payload sizes
  2. RFC 6962 Merkle Tree proof generation/verification latency & O(log N) proof size
  3. Ensemble UEBA Anomaly Detector ROC-AUC, PR-AUC, F1, FPR@95%TPR across 4 attacks

Outputs:
  - benchmarks/results.json
  - docs/figures/benchmarks.png (publication-style 3-panel figure)
"""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path

# Ensure repo root is importable when invoked directly
ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

from securevault.crypto.pqc_hybrid import PostQuantumHybridKEM
from securevault.crypto.primitives import CryptoPrimitives
from securevault.ledger.merkle import MerkleTree
from securevault.ml.simulator import AttackSimulator


def benchmark_pqc_vs_rsa() -> dict:
    """Compare Post-Quantum Hybrid KEM (X25519 + ML-KEM-768) against classical RSA-2048-OAEP."""
    dek = CryptoPrimitives.generate_dek()

    # Classical RSA-2048
    t0 = time.perf_counter()
    rsa_priv, rsa_pub = CryptoPrimitives.generate_rsa_keypair()
    rsa_keygen_ms = (time.perf_counter() - t0) * 1000

    t1 = time.perf_counter()
    for _ in range(25):
        rsa_ct = CryptoPrimitives.wrap_dek_for_recipient(dek, rsa_pub)
    rsa_wrap_ms = ((time.perf_counter() - t1) / 25) * 1000

    t2 = time.perf_counter()
    for _ in range(25):
        _ = CryptoPrimitives.unwrap_dek(rsa_ct, rsa_priv)
    rsa_unwrap_ms = ((time.perf_counter() - t2) / 25) * 1000

    # Post-Quantum Hybrid (X25519 + ML-KEM-768)
    t3 = time.perf_counter()
    pqc_priv, pqc_pub = PostQuantumHybridKEM.generate_keypair()
    pqc_keygen_ms = (time.perf_counter() - t3) * 1000

    t4 = time.perf_counter()
    for _ in range(25):
        pqc_env = PostQuantumHybridKEM.wrap_dek(dek, pqc_pub)
    pqc_wrap_ms = ((time.perf_counter() - t4) / 25) * 1000

    t5 = time.perf_counter()
    for _ in range(25):
        _ = PostQuantumHybridKEM.unwrap_dek(pqc_env, pqc_priv)
    pqc_unwrap_ms = ((time.perf_counter() - t5) / 25) * 1000

    return {
        "rsa_2048_oaep": {
            "keygen_ms": round(rsa_keygen_ms, 3),
            "wrap_ms": round(rsa_wrap_ms, 3),
            "unwrap_ms": round(rsa_unwrap_ms, 3),
            "ciphertext_bytes": len(rsa_ct),
        },
        "hybrid_x25519_mlkem768": {
            "keygen_ms": round(pqc_keygen_ms, 3),
            "wrap_ms": round(pqc_wrap_ms, 3),
            "unwrap_ms": round(pqc_unwrap_ms, 3),
            "envelope_bytes": len(pqc_env.encode("utf-8")),
        },
    }


def benchmark_aead_throughput() -> list[dict]:
    sizes_kb = [16, 64, 256, 1024, 4096, 10240]
    dek = CryptoPrimitives.generate_dek()
    aad = b"al:v3:benchmark-doc:1:1:z0:p1"
    results = []

    # Warmup pass eliminates cold-start jitter on the smallest payload size
    _w = CryptoPrimitives.encrypt_aead(os.urandom(64 * 1024), dek, aad=aad)
    CryptoPrimitives.decrypt_aead(_w, dek, aad=aad)

    for kb in sizes_kb:
        data = os.urandom(kb * 1024)
        iters = 30 if kb <= 1024 else 8

        t0 = time.perf_counter()
        blob = None
        for _ in range(iters):
            blob = CryptoPrimitives.encrypt_aead(data, dek, aad=aad)
        enc_s = (time.perf_counter() - t0) / iters

        t1 = time.perf_counter()
        for _ in range(iters):
            _ = CryptoPrimitives.decrypt_aead(blob, dek, aad=aad)
        dec_s = (time.perf_counter() - t1) / iters

        mb = kb / 1024.0
        results.append({
            "size_kb": kb,
            "encrypt_ms": round(enc_s * 1000, 3),
            "decrypt_ms": round(dec_s * 1000, 3),
            "encrypt_mb_s": round(mb / max(enc_s, 1e-9), 1),
            "decrypt_mb_s": round(mb / max(dec_s, 1e-9), 1),
        })
    return results


def benchmark_merkle_scaling() -> list[dict]:
    tree_sizes = [64, 256, 512, 1024, 2048, 4096]
    results = []

    for n in tree_sizes:
        payloads = [f"event-{i}-payload".encode("utf-8") for i in range(n)]
        tree = MerkleTree(payloads)
        target_idx = n // 2

        t0 = time.perf_counter()
        proof = tree.get_inclusion_proof(target_idx)
        gen_ms = (time.perf_counter() - t0) * 1000

        iters = 200
        t1 = time.perf_counter()
        for _ in range(iters):
            assert MerkleTree.verify_inclusion_proof(proof)
        ver_us = ((time.perf_counter() - t1) / iters) * 1e6

        results.append({
            "tree_size": n,
            "proof_hashes": len(proof.audit_path),
            "proof_bytes": len(proof.audit_path) * 32,
            "gen_ms": round(gen_ms, 3),
            "verify_us": round(ver_us, 2),
        })
    return results


def generate_plots(aead_res: list[dict], merkle_res: list[dict], ml_metrics: dict, out_path: Path) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    plt.style.use("dark_background")
    fig, axes = plt.subplots(2, 2, figsize=(13.5, 9.2), dpi=180)
    fig.patch.set_facecolor("#0b1020")

    # Panel A: AES-256-GCM Throughput
    ax = axes[0, 0]
    ax.set_facecolor("#121a2f")
    labels = [f"{r['size_kb']}KB" if r["size_kb"] < 1024 else f"{r['size_kb']//1024}MB" for r in aead_res]
    x = np.arange(len(labels))
    w = 0.36
    ax.bar(x - w / 2, [r["encrypt_mb_s"] for r in aead_res], width=w, color="#38bdf8", label="Encrypt (AES-256-GCM)")
    ax.bar(x + w / 2, [r["decrypt_mb_s"] for r in aead_res], width=w, color="#34d399", label="Decrypt + AAD Verify")
    ax.set_xticks(x)
    ax.set_xticklabels(labels, fontsize=8.5)
    ax.set_ylabel("Throughput (MB/s)")
    ax.set_title("A. AEAD Envelope Throughput (Warmup-Adjusted)", fontweight="bold")
    ax.grid(axis="y", alpha=0.2)
    ax.legend(fontsize=8.5)

    # Panel B: RFC 6962 Merkle Proof Scaling
    ax = axes[0, 1]
    ax.set_facecolor("#121a2f")
    ns = [r["tree_size"] for r in merkle_res]
    proof_len = [r["proof_hashes"] for r in merkle_res]
    ver_us = [r["verify_us"] for r in merkle_res]
    ax.plot(ns, proof_len, "o-", color="#818cf8", linewidth=2.2, label="Audit Path Length (hashes)")
    ax.set_xscale("log", base=2)
    ax.set_xlabel("Audit Log Size N (log₂ scale)")
    ax.set_ylabel("Proof Hashes (O(log N))", color="#818cf8")
    ax.set_title("B. RFC 6962 Merkle Proof Scaling", fontweight="bold")
    ax.grid(alpha=0.2)

    ax2 = ax.twinx()
    ax2.plot(ns, ver_us, "s--", color="#fbbf24", linewidth=1.8, label="Verify Latency (µs)")
    ax2.set_ylabel("Verification Latency (µs)", color="#fbbf24")

    # Panel C: UEBA Anomaly Detector ROC Curve
    ax = axes[1, 0]
    ax.set_facecolor("#121a2f")
    fpr = ml_metrics["roc_curve"]["fpr"]
    tpr = ml_metrics["roc_curve"]["tpr"]
    ax.plot(fpr, tpr, color="#34d399", linewidth=2.4,
            label=f"Ensemble (AUC = {ml_metrics['ensemble_roc_auc']:.4f})")
    ax.plot([0, 1], [0, 1], "--", color="#64748b", linewidth=1.2, label="Random Baseline")
    ax.set_xlabel("False Positive Rate")
    ax.set_ylabel("True Positive Rate")
    ax.set_title("C. UEBA Synthetic 5-Attack ROC", fontweight="bold")
    ax.grid(alpha=0.2)
    ax.legend(loc="lower right", fontsize=8.5)

    # Panel D: Adaptive Attacker Evasion Trade-off Curve
    ax = axes[1, 1]
    ax.set_facecolor("#121a2f")
    ev = ml_metrics["adaptive_evasion_curve"]
    rates = [p["docs_per_hour"] for p in ev]
    recalls = [p["detection_recall"] * 100.0 for p in ev]
    peaks = [p["peak_risk_score"] * 100.0 for p in ev]
    ax.plot(rates, recalls, "o-", color="#f43f5e", linewidth=2.2, label="Event-Level Recall (%)")
    ax.plot(rates, peaks, "s--", color="#a855f7", linewidth=1.8, label="Peak Campaign Risk (×100)")
    ax.axhline(60.0, color="#fbbf24", linestyle=":", linewidth=1.4, label="Alert Threshold (0.60)")
    ax.set_xscale("log")
    ax.set_xlabel("Adaptive Insider Exfiltration Rate (docs / hour, log scale)")
    ax.set_ylabel("Detection Metric (%)")
    ax.set_ylim(-5, 108)
    ax.set_title("D. Adaptive Business-Hours Evasion Trade-off", fontweight="bold")
    ax.grid(alpha=0.2)
    ax.legend(loc="lower right", fontsize=8)

    plt.tight_layout()
    plt.savefig(out_path, facecolor=fig.get_facecolor())
    plt.close(fig)


def run_all_benchmarks() -> dict:
    print("[1/4] Benchmarking AES-256-GCM AEAD throughput...")
    aead_res = benchmark_aead_throughput()

    print("[2/4] Benchmarking Post-Quantum Hybrid KEM (X25519 + ML-KEM-768) vs RSA-2048...")
    pqc_res = benchmark_pqc_vs_rsa()

    print("[3/4] Benchmarking RFC 6962 Merkle proof scaling (N=64..4096)...")
    merkle_res = benchmark_merkle_scaling()

    print("[4/4] Evaluating Explainable UEBA Anomaly Detector (5 attack classes + 4-model ablation)...")
    sim = AttackSimulator(seed=42)
    _, ml_metrics = sim.evaluate_detector()

    out_json = ROOT / "benchmarks" / "results.json"
    out_fig = ROOT / "docs" / "figures" / "benchmarks.png"

    payload = {
        "aead_throughput": aead_res,
        "pqc_vs_rsa_kem": pqc_res,
        "merkle_scaling": merkle_res,
        "ueba_evaluation": {k: v for k, v in ml_metrics.items() if k != "roc_curve"},
    }
    out_json.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    generate_plots(aead_res, merkle_res, ml_metrics, out_fig)

    print(f"\nSaved metrics -> {out_json}")
    print(f"Saved figure  -> {out_fig}")
    print("PQC vs RSA:", json.dumps(pqc_res, indent=2))
    print("UEBA Ablation:", json.dumps(payload["ueba_evaluation"]["model_ablation"], indent=2))
    print("Per-Attack Recall:", json.dumps(payload["ueba_evaluation"]["per_attack_recall"], indent=2))
    return payload


if __name__ == "__main__":
    run_all_benchmarks()
