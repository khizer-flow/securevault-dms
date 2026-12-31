"""Ensemble UEBA Anomaly Detector with Per-Feature Attribution.

Combines two complementary unsupervised anomaly detection paradigms trained
exclusively on benign operational telemetry (zero-day capable):
  1. Isolation Forest (tree-based isolation path anomaly score)
  2. Neural Bottleneck Autoencoder (MLPRegressor with bottleneck layer;
     high L2 reconstruction error signals out-of-distribution behavior)

Scores are calibrated via empirical quantiles on the benign training baseline
and fused into a unified risk score in [0, 1]. Each alert includes top-k
standardized feature attributions explaining *why* the event was flagged.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Sequence

import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.neural_network import MLPRegressor
from sklearn.preprocessing import StandardScaler

from securevault.ml.features import FEATURE_NAMES, FeatureExtractor, TelemetryEvent


@dataclass
class AnomalyAssessment:
    risk_score: float             # Unified calibrated score in [0, 1]
    is_anomaly: bool
    severity: str                 # LOW | MEDIUM | HIGH | CRITICAL
    recommended_action: str       # ALLOW | LOG_ALERT | STEP_UP_AUTH | QUARANTINE_SESSION
    iforest_component: float
    autoencoder_component: float
    top_contributors: List[Dict[str, float | str]]

    def to_dict(self) -> dict:
        return {
            "risk_score": round(self.risk_score, 4),
            "is_anomaly": self.is_anomaly,
            "severity": self.severity,
            "recommended_action": self.recommended_action,
            "components": {
                "isolation_forest": round(self.iforest_component, 4),
                "neural_autoencoder": round(self.autoencoder_component, 4),
            },
            "top_contributors": self.top_contributors,
        }


class EnsembleAnomalyDetector:
    """Unsupervised Isolation Forest + Neural Autoencoder UEBA engine."""

    def __init__(self, random_state: int = 42, threshold: float = 0.65):
        self.random_state = random_state
        self.threshold = threshold
        self.scaler = StandardScaler()
        self.iforest = IsolationForest(
            n_estimators=150,
            contamination=0.02,
            random_state=random_state,
        )
        # Compact bottleneck autoencoder: 10 -> 6 -> 3 -> 6 -> 10
        self.autoencoder = MLPRegressor(
            hidden_layer_sizes=(6, 3, 6),
            activation="relu",
            max_iter=800,
            tol=1e-3,
            random_state=random_state,
            early_stopping=False,
        )
        self._is_fitted = False
        self._if_p50 = 0.0
        self._if_p99 = 1.0
        self._ae_p50 = 0.0
        self._ae_p99 = 1.0

    @property
    def is_fitted(self) -> bool:
        return self._is_fitted

    def fit_matrix(self, X_benign: np.ndarray) -> "EnsembleAnomalyDetector":
        """Fit scaler, Isolation Forest, and Autoencoder on benign feature matrix."""
        if len(X_benign) < 20:
            raise ValueError("Need at least 20 benign telemetry samples to fit detector")

        Xs = self.scaler.fit_transform(X_benign)
        self.iforest.fit(Xs)
        self.autoencoder.fit(Xs, Xs)

        # Calibrate raw anomaly scores against benign baseline percentiles
        raw_if = -self.iforest.decision_function(Xs)  # higher = more anomalous
        recon = self.autoencoder.predict(Xs)
        raw_ae = np.mean((Xs - recon) ** 2, axis=1)   # MSE reconstruction error

        self._if_p50 = float(np.percentile(raw_if, 50))
        self._if_p99 = float(np.percentile(raw_if, 98)) + 1e-6
        self._ae_p50 = float(np.percentile(raw_ae, 50))
        self._ae_p99 = float(np.percentile(raw_ae, 98)) + 1e-6

        self._is_fitted = True
        return self

    def fit_events(self, benign_events: Sequence[TelemetryEvent]) -> "EnsembleAnomalyDetector":
        X = FeatureExtractor.extract_batch(benign_events)
        return self.fit_matrix(X)

    def _calibrate(self, val: np.ndarray, p50: float, p99: float) -> np.ndarray:
        """Map raw anomaly score smoothly to (0, 1) via shifted sigmoid calibrated on benign baseline."""
        scale = max(p99 - p50, 1e-4)
        z = (val - p99) / scale
        return 1.0 / (1.0 + np.exp(-1.5 * z))

    def score_matrix(self, X: np.ndarray) -> tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray, np.ndarray]:
        """Return (ensemble_scores, iforest_scores, ae_scores, z_standardized_X, ae_per_feature_mse)."""
        if not self._is_fitted:
            raise RuntimeError("Detector must be fitted before scoring")

        Xs = self.scaler.transform(X)
        raw_if = -self.iforest.decision_function(Xs)
        recon = self.autoencoder.predict(Xs)
        per_feat_mse = (Xs - recon) ** 2
        raw_ae = np.mean(per_feat_mse, axis=1)

        if_cal = self._calibrate(raw_if, self._if_p50, self._if_p99)
        ae_cal = self._calibrate(raw_ae, self._ae_p50, self._ae_p99)

        # Weighted ensemble: 55% Isolation Forest + 45% Neural Autoencoder
        ensemble = 0.55 * if_cal + 0.45 * ae_cal
        return ensemble, if_cal, ae_cal, Xs, per_feat_mse

    def assess_latest(self, events: Sequence[TelemetryEvent]) -> AnomalyAssessment:
        """Assess the most recent event in a chronological event window."""
        if not events:
            raise ValueError("Cannot assess empty event list")
        X = FeatureExtractor.extract_batch(events)
        ensemble, if_cal, ae_cal, Xs, per_feat_mse = self.score_matrix(X[-1:])
        score = float(ensemble[0])
        z_vec = Xs[0]
        feat_err = per_feat_mse[0]
        total_err = float(np.sum(feat_err)) + 1e-9

        # Model-faithful XAI attribution: rank features by their share of Autoencoder
        # reconstruction error (MSE contribution) rather than naive raw z-score alone.
        contrib_indices = np.argsort(-feat_err)[:3]
        contributors = [
            {
                "feature": FEATURE_NAMES[int(idx)],
                "recon_error_share": round(float(feat_err[idx] / total_err), 3),
                "z_score": round(float(z_vec[idx]), 2),
                "raw_value": round(float(X[-1, idx]), 3),
            }
            for idx in contrib_indices
        ]

        if score >= 0.85:
            severity, action = "CRITICAL", "QUARANTINE_SESSION"
        elif score >= self.threshold:
            severity, action = "HIGH", "STEP_UP_AUTH"
        elif score >= 0.45:
            severity, action = "MEDIUM", "LOG_ALERT"
        else:
            severity, action = "LOW", "ALLOW"

        return AnomalyAssessment(
            risk_score=score,
            is_anomaly=score >= self.threshold,
            severity=severity,
            recommended_action=action,
            iforest_component=float(if_cal[0]),
            autoencoder_component=float(ae_cal[0]),
            top_contributors=contributors,
        )
