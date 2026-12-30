"""Loads trained models and scores one feature row (used by Phase 4)."""
from __future__ import annotations
from pathlib import Path


class Detector:
    def __init__(self, model_dir="models"):
        import joblib
        d = Path(model_dir)
        self.rf = joblib.load(d / "rf.joblib")
        self.iso = joblib.load(d / "iso.joblib")

    def _vec(self, row: dict, bundle):
        return [[float(row[c]) for c in bundle["features"]]]

    def attack_probability(self, row: dict) -> float:
        return float(self.rf["model"].predict_proba(self._vec(row, self.rf))[0][1])

    def is_anomaly(self, row: dict) -> bool:
        s = self.iso["model"].score_samples(self._vec(row, self.iso))[0]
        return bool(s < self.iso["threshold"])
