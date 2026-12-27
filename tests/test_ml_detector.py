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
