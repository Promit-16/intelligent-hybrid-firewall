"""Versioned, explainable alert-priority policy, not a calibrated risk model."""
from math import isfinite

POLICY_VERSION = "priority-v1"
HIGH_CUTOFF = 60
RULE_SCORES = {
    "slow_scan": 45,
    "udp_scan": 50,
    "syn_flood": 75,
}


def ml_priority(probability, iso_anomaly=False):
    p = float(probability)
    if not isfinite(p) or not 0 <= p <= 1:
        raise ValueError("Random Forest score must be within [0, 1]")
    return round(75 * p + 25 * bool(iso_anomaly))


def severity(score):
    if score is None:
        return "info"
    if not 0 <= score <= 100:
        raise ValueError("Priority score must be within [0, 100]")
    if score >= 80:
        return "critical"
    if score >= HIGH_CUTOFF:
        return "high"
    if score >= 30:
        return "medium"
    return "low"


def alert_priority(event, probability=None, iso_anomaly=None):
    """Scores new log events. Missing ML evidence is not fabricated."""
    if event == "ml_alert":
        if probability is None or iso_anomaly is None:
            return None
        return ml_priority(probability, iso_anomaly)
    return RULE_SCORES.get(event)
