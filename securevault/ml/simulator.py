"""Synthetic Enterprise Workload & Insider-Threat Attack Simulator.

Generates realistic benign DMS operational logs alongside 4 labeled attack
scenarios for reproducible empirical evaluation of the UEBA anomaly engine:
  1. insider_exfiltration  : Off-hours burst downloading many distinct documents
  2. credential_stuffing   : High velocity of failed_login attempts
  3. sharing_fanout        : Rapid unauthorized sharing to many recipients
  4. destructive_abuse     : Off-hours rapid document deletions
"""

from __future__ import annotations

import datetime
import random
from typing import Dict, List, Tuple

import numpy as np
from sklearn.metrics import average_precision_score, f1_score, precision_score, recall_score, roc_auc_score, roc_curve
from sklearn.svm import OneClassSVM

from securevault.ml.detector import EnsembleAnomalyDetector
from securevault.ml.features import FeatureExtractor, TelemetryEvent


class AttackSimulator:
    """Deterministic generator for benign training/test logs and labeled attack campaigns."""

    def __init__(self, seed: int = 42):
        self.rng = random.Random(seed)
        self.np_rng = np.random.default_rng(seed)

    def _base_day_ts(self, day_offset: int, hour: float) -> float:
        base = datetime.datetime(2026, 3, 1, 0, 0, 0, tzinfo=datetime.timezone.utc)
        dt = base + datetime.timedelta(days=day_offset, hours=hour)
        return dt.timestamp()

    def generate_benign_events(self, n_events: int = 600, n_users: int = 12) -> List[TelemetryEvent]:
        """Generate realistic business-hours DMS activity across multiple users."""
        users = [f"user_{i:02d}" for i in range(1, n_users + 1)]
        actions = ["login", "upload", "download", "search", "share"]
        weights = [0.16, 0.22, 0.34, 0.20, 0.08]
        events: List[TelemetryEvent] = []

        for _ in range(n_events):
            day = self.rng.randint(0, 29)
            # Normal business hours centered around 13:00 UTC (08:30 - 18:30)
            hour = float(np.clip(self.np_rng.normal(13.0, 2.2), 8.2, 18.8))
            ts = self._base_day_ts(day, hour) + self.rng.uniform(0, 300)
            actor = self.rng.choice(users)
            action = self.rng.choices(actions, weights=weights, k=1)[0]
            doc_id = self.rng.randint(1, 200) if action in ("upload", "download", "share") else None
            payload = int(self.np_rng.lognormal(mean=10.5, sigma=0.9)) if action in ("upload", "download") else 0
            events.append(
                TelemetryEvent(
                    timestamp=ts,
                    actor=actor,
                    action=action,
                    doc_id=doc_id,
                    payload_bytes=payload,
                    label=0,
                    attack_type="benign",
                )
            )

        events.sort(key=lambda e: e.timestamp)
        return events

    def generate_attack_events(self, n_campaigns_per_type: int = 4) -> List[TelemetryEvent]:
        """Generate labeled attack campaigns across 4 distinct insider/external threat classes."""
        attacks: List[TelemetryEvent] = []

        for c in range(n_campaigns_per_type):
            day = 31 + c * 2

            # 1. Insider Data Exfiltration: 12 distinct large downloads in 90s at 02:30 UTC
            t0 = self._base_day_ts(day, 2.5)
            for k in range(12):
                attacks.append(
                    TelemetryEvent(
                        timestamp=t0 + k * 7.0,
                        actor=f"insider_{c}",
                        action="download",
                        doc_id=500 + c * 20 + k,
                        payload_bytes=int(self.np_rng.lognormal(mean=14.5, sigma=0.4)),
                        label=1,
                        attack_type="insider_exfiltration",
                    )
                )

            # 2. Credential Stuffing: 10 failed logins in 60s at 04:00 UTC
            t1 = self._base_day_ts(day, 4.0)
            for k in range(10):
                attacks.append(
                    TelemetryEvent(
                        timestamp=t1 + k * 5.0,
                        actor=f"target_{c}",
                        action="failed_login",
                        doc_id=None,
                        payload_bytes=0,
                        label=1,
                        attack_type="credential_stuffing",
                    )
                )

            # 3. Unauthorized Sharing Fan-Out: 8 rapid shares in 80s at 22:30 UTC
            t2 = self._base_day_ts(day, 22.5)
            for k in range(8):
                attacks.append(
                    TelemetryEvent(
                        timestamp=t2 + k * 9.0,
                        actor=f"leaker_{c}",
                        action="share",
                        doc_id=700 + c * 10 + (k % 3),
                        payload_bytes=0,
                        label=1,
                        attack_type="sharing_fanout",
                    )
                )

            # 4. Destructive Privilege Abuse: 7 rapid deletions in 70s at 01:15 UTC
            t3 = self._base_day_ts(day, 1.25)
            for k in range(7):
                attacks.append(
                    TelemetryEvent(
                        timestamp=t3 + k * 9.0,
                        actor=f"rogue_admin_{c}",
                        action="delete",
                        doc_id=900 + c * 10 + k,
                        payload_bytes=0,
                        label=1,
                        attack_type="destructive_abuse",
                    )
                )

            # 5. CERT-Style Stealthy Low-and-Slow Exfiltration:
            #    Blends near end of workday (18:45-19:30 UTC), spaced 95s apart,
            #    mixing downloads with normal searches to evade naive rate limits.
            t4 = self._base_day_ts(day, 18.75)
            for k in range(8):
                is_dl = (k % 3 != 1)
                attacks.append(
                    TelemetryEvent(
                        timestamp=t4 + k * 95.0,
                        actor=f"stealth_insider_{c}",
                        action="download" if is_dl else "search",
                        doc_id=(1100 + c * 10 + k) if is_dl else None,
                        payload_bytes=int(self.np_rng.lognormal(mean=13.2, sigma=0.5)) if is_dl else 0,
                        label=1,
                        attack_type="stealth_low_and_slow",
                    )
                )

        attacks.sort(key=lambda e: e.timestamp)
        return attacks

    def evaluate_detector(self) -> Tuple[EnsembleAnomalyDetector, Dict]:
        """Train on benign logs and evaluate on held-out mixed benign + attack test set."""
        train_benign = self.generate_benign_events(n_events=800, n_users=15)
        test_benign = self.generate_benign_events(n_events=300, n_users=15)
        # Shift test_benign timestamps to days 31..40 so they interleave with attacks
        for ev in test_benign:
            ev.timestamp += 31 * 86400
        test_attacks = self.generate_attack_events(n_campaigns_per_type=4)

        detector = EnsembleAnomalyDetector(random_state=42, threshold=0.60)
        detector.fit_events(train_benign)

        test_all = sorted(test_benign + test_attacks, key=lambda e: e.timestamp)
        X_test = FeatureExtractor.extract_batch(test_all)
        y_true = np.array([e.label for e in test_all], dtype=int)

        scores, if_scores, ae_scores, _, _ = detector.score_matrix(X_test)
        y_pred = (scores >= detector.threshold).astype(int)

        # Baseline comparison: One-Class SVM (RBF kernel) trained on same benign matrix
        X_train = FeatureExtractor.extract_batch(train_benign)
        ocsvm = OneClassSVM(kernel="rbf", nu=0.02, gamma="scale")
        ocsvm.fit(detector.scaler.transform(X_train))
        ocsvm_scores = -ocsvm.decision_function(detector.scaler.transform(X_test))

        # Compute FPR at >=95% TPR
        fpr_arr, tpr_arr, _ = roc_curve(y_true, scores)
        idx_95 = int(np.searchsorted(tpr_arr, 0.95))
        fpr_at_95_tpr = float(fpr_arr[min(idx_95, len(fpr_arr) - 1)])

        # Per-attack-type recall across all 5 threat classes (including stealthy APT)
        per_attack: Dict[str, float] = {}
        for atype in (
            "insider_exfiltration",
            "credential_stuffing",
            "sharing_fanout",
            "destructive_abuse",
            "stealth_low_and_slow",
        ):
            mask = np.array([e.attack_type == atype for e in test_all])
            per_attack[atype] = round(float(np.mean(y_pred[mask] == 1)), 4)

        ablation = {
            "One-Class SVM (RBF)": {
                "roc_auc": round(float(roc_auc_score(y_true, ocsvm_scores)), 4),
                "pr_auc": round(float(average_precision_score(y_true, ocsvm_scores)), 4),
            },
            "Isolation Forest Only": {
                "roc_auc": round(float(roc_auc_score(y_true, if_scores)), 4),
                "pr_auc": round(float(average_precision_score(y_true, if_scores)), 4),
            },
            "Neural Autoencoder Only": {
                "roc_auc": round(float(roc_auc_score(y_true, ae_scores)), 4),
                "pr_auc": round(float(average_precision_score(y_true, ae_scores)), 4),
            },
            "Calibrated Ensemble (IF+AE)": {
                "roc_auc": round(float(roc_auc_score(y_true, scores)), 4),
                "pr_auc": round(float(average_precision_score(y_true, scores)), 4),
            },
        }

        adaptive_evasion = self.evaluate_adaptive_evasion(detector)

        metrics = {
            "train_benign_samples": len(train_benign),
            "test_benign_samples": len(test_benign),
            "test_attack_samples": len(test_attacks),
            "ensemble_roc_auc": round(float(roc_auc_score(y_true, scores)), 4),
            "ensemble_pr_auc": round(float(average_precision_score(y_true, scores)), 4),
            "iforest_roc_auc": round(float(roc_auc_score(y_true, if_scores)), 4),
            "autoencoder_roc_auc": round(float(roc_auc_score(y_true, ae_scores)), 4),
            "ocsvm_roc_auc": round(float(roc_auc_score(y_true, ocsvm_scores)), 4),
            "f1_score": round(float(f1_score(y_true, y_pred)), 4),
            "precision": round(float(precision_score(y_true, y_pred)), 4),
            "recall": round(float(recall_score(y_true, y_pred)), 4),
            "fpr_at_95_tpr": round(fpr_at_95_tpr, 4),
            "per_attack_recall": per_attack,
            "model_ablation": ablation,
            "adaptive_evasion_curve": adaptive_evasion,
            "roc_curve": {
                "fpr": [round(float(x), 4) for x in fpr_arr],
                "tpr": [round(float(x), 4) for x in tpr_arr],
            },
        }
        return detector, metrics

    def evaluate_adaptive_evasion(self, detector: EnsembleAnomalyDetector) -> List[Dict[str, float]]:
        """Adversarial Evasion Study: measure Detection Recall vs. Exfiltration Rate
        when a defense-aware insider mimics normal business hours (14:00 UTC) and
        throttles downloads to probe the blind spot of a 5-minute sliding window."""
        intervals_sec = [5, 15, 30, 60, 120, 240]
        curve: List[Dict[str, float]] = []

        for idx, gap_s in enumerate(intervals_sec):
            t0 = self._base_day_ts(45 + idx, 14.0)  # Mimics peak business hours
            campaign: List[TelemetryEvent] = []
            for k in range(12):
                campaign.append(
                    TelemetryEvent(
                        timestamp=t0 + k * gap_s,
                        actor=f"adaptive_eve_{idx}",
                        action="download",
                        doc_id=2000 + idx * 20 + k,
                        payload_bytes=int(self.np_rng.lognormal(mean=11.5, sigma=0.4)),
                        label=1,
                        attack_type="adaptive_evasion",
                    )
                )
            X_ev = FeatureExtractor.extract_batch(campaign)
            scores, _, _, _, _ = detector.score_matrix(X_ev)
            recall = float(np.mean(scores >= detector.threshold))
            peak_score = float(np.max(scores))
            curve.append({
                "interval_sec": float(gap_s),
                "docs_per_hour": round(3600.0 / gap_s, 1),
                "detection_recall": round(recall, 4),
                "peak_risk_score": round(peak_score, 4),
                "campaign_detected": bool(peak_score >= detector.threshold),
            })
        return curve
