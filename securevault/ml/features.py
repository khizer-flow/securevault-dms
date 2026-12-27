"""Behavioral telemetry feature extraction for UEBA anomaly detection."""

from __future__ import annotations

import datetime
import math
from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence

import numpy as np

FEATURE_NAMES: List[str] = [
    "hour_sin",
    "hour_cos",
    "is_off_hours",
    "events_last_5m",
    "downloads_last_5m",
    "failed_auth_last_10m",
    "shares_last_10m",
    "unique_docs_last_5m",
    "log_payload_bytes",
    "action_risk_weight",
]

ACTION_RISK_WEIGHTS: Dict[str, float] = {
    "register": 0.10,
    "login": 0.10,
    "search": 0.15,
    "upload": 0.20,
    "download": 0.35,
    "share": 0.45,
    "revoke": 0.50,
    "delete": 0.65,
    "failed_login": 0.85,
    "key_recovery": 0.75,
}


@dataclass
class TelemetryEvent:
    """Minimal telemetry representation of a vault audit event."""
    timestamp: float
    actor: str
    action: str
    doc_id: Optional[int] = None
    payload_bytes: int = 0
    label: int = 0            # 0 = benign, 1 = attack (used only in offline evaluation)
    attack_type: str = "benign"


class FeatureExtractor:
    """Extracts 10-dimensional sliding-window behavioral features per actor."""

    @staticmethod
    def extract_batch(events: Sequence[TelemetryEvent]) -> np.ndarray:
        """Transform a chronologically ordered sequence of events into an (N, 10) feature matrix."""
        if not events:
            return np.empty((0, len(FEATURE_NAMES)), dtype=np.float64)

        history_by_actor: Dict[str, List[TelemetryEvent]] = {}
        rows: List[List[float]] = []

        for ev in events:
            hist = history_by_actor.setdefault(ev.actor, [])
            # Prune events older than 10 minutes (600s) for O(1) amortized sliding window
            cutoff_10m = ev.timestamp - 600.0
            cutoff_5m = ev.timestamp - 300.0
            while hist and hist[0].timestamp < cutoff_10m:
                hist.pop(0)

            events_5m = 1  # Include current event
            downloads_5m = 1 if ev.action == "download" else 0
            failed_10m = 1 if ev.action == "failed_login" else 0
            shares_10m = 1 if ev.action == "share" else 0
            unique_docs = {ev.doc_id} if ev.doc_id is not None else set()

            for past in hist:
                if past.action == "failed_login":
                    failed_10m += 1
                if past.action == "share":
                    shares_10m += 1
                if past.timestamp >= cutoff_5m:
                    events_5m += 1
                    if past.action == "download":
                        downloads_5m += 1
                    if past.doc_id is not None:
                        unique_docs.add(past.doc_id)

            dt = datetime.datetime.fromtimestamp(ev.timestamp, tz=datetime.timezone.utc)
            hour_frac = dt.hour + dt.minute / 60.0
            angle = 2.0 * math.pi * hour_frac / 24.0
            is_off_hours = 1.0 if (dt.hour < 8 or dt.hour >= 19) else 0.0

            row = [
                math.sin(angle),
                math.cos(angle),
                is_off_hours,
                float(events_5m),
                float(downloads_5m),
                float(failed_10m),
                float(shares_10m),
                float(len(unique_docs)),
                math.log1p(max(0, ev.payload_bytes)),
                ACTION_RISK_WEIGHTS.get(ev.action, 0.25),
            ]
            rows.append(row)
            hist.append(ev)

        return np.asarray(rows, dtype=np.float64)
