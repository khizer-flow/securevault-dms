"""Tests for Explainable ML UEBA Anomaly Detector & Attack Simulator."""

import time
from securevault.ml.features import TelemetryEvent
from securevault.ml.simulator import AttackSimulator


def test_ueba_simulator_high_detection_accuracy():
    sim = AttackSimulator(seed=42)
    detector, metrics = sim.evaluate_detector()

    assert detector.is_fitted
    assert metrics["ensemble_roc_auc"] >= 0.92
    assert metrics["ensemble_pr_auc"] >= 0.85
    assert metrics["f1_score"] >= 0.80


def test_ueba_feature_attribution_explains_burst():
    sim = AttackSimulator(seed=42)
    detector = AttackSimulator(seed=42).evaluate_detector()[0]

    # Simulate sudden 03:00 AM rapid download exfiltration burst
    base_ts = 1772334000.0  # 2026-03-01 03:00:00 UTC
    burst = [
        TelemetryEvent(timestamp=base_ts + i * 5.0, actor="eve", action="download", doc_id=100 + i, payload_bytes=5_000_000)
        for i in range(10)
    ]
    assessment = detector.assess_latest(burst)
    assert assessment.is_anomaly is True
    assert assessment.severity in ("HIGH", "CRITICAL")
    assert len(assessment.top_contributors) == 3
    # Model-faithful Autoencoder reconstruction-error attribution must be present
    assert "recon_error_share" in assessment.top_contributors[0]
    assert 0.0 < assessment.top_contributors[0]["recon_error_share"] <= 1.0


def test_adaptive_evasion_curve_monotonic_trend():
    sim = AttackSimulator(seed=42)
    _, metrics = sim.evaluate_detector()
    curve = metrics["adaptive_evasion_curve"]
    assert len(curve) == 6
    # Fast exfiltration (720 docs/hr) must have higher or equal recall than slow evasion (15 docs/hr)
    assert curve[0]["detection_recall"] >= curve[-1]["detection_recall"]
