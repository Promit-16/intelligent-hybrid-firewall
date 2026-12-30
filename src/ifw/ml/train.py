"""Phase 3: train + honestly evaluate ML models on the labeled window dataset.

Evaluation is leave-one-source-out: for each raw capture file, train on ALL OTHER
files and test on that one. This is much stricter than a random split (which would
leak near-identical windows from the same capture into both sets).
"""
from __future__ import annotations
import csv
from pathlib import Path
import numpy as np
from .features import FEATURE_COLUMNS


def load_dataset(path, features=None):
    features = features or FEATURE_COLUMNS
    with open(path) as f:
        rows = list(csv.DictReader(f))
    if not rows:
        raise ValueError("dataset is empty")
    X = np.array([[float(r[c]) for c in features] for r in rows])
    y = np.array([1 if r["label"] == "attack" else 0 for r in rows])
    src = np.array([r["source"] for r in rows])
    return X, y, src


def make_rf():
    from sklearn.ensemble import RandomForestClassifier
    return RandomForestClassifier(n_estimators=200, min_samples_leaf=2,
                                  class_weight="balanced", random_state=42, n_jobs=-1)


class IsoDetector:
    """IsolationForest trained on NORMAL windows only (anomaly detector).

    Known limitation: it cannot rate points far OUTSIDE the training range much
    worse than the most extreme training points, so it is weaker than the
    supervised RandomForest here. `percentile` = share of normal training windows
    allowed to be flagged (higher = catches more, but more false alarms)."""
    def __init__(self, percentile=5.0):
        self.percentile = percentile

    def fit(self, X, y):
        from sklearn.ensemble import IsolationForest
        Xn = X[y == 0]
        self.model = IsolationForest(n_estimators=200, random_state=42).fit(Xn)
        self.threshold = float(np.percentile(self.model.score_samples(Xn), self.percentile))
        return self

    def predict(self, X):
        return (self.model.score_samples(X) < self.threshold).astype(int)


class RFDetector:
    def fit(self, X, y):
        self.model = make_rf().fit(X, y)
        return self

    def predict(self, X):
        return self.model.predict(X)


def _counts(y, pred):
    return {
        "attack_windows": int((y == 1).sum()),
        "detected": int(((y == 1) & (pred == 1)).sum()),
        "normal_windows": int((y == 0).sum()),
        "false_alarms": int(((y == 0) & (pred == 1)).sum()),
    }


def leave_one_source_out(X, y, src, factory):
    results = {}
    for s in sorted(set(src)):
        test = src == s
        tr = ~test
        if len(set(y[tr])) < 2:
            results[s] = None
            continue
        det = factory().fit(X[tr], y[tr])
        results[s] = _counts(y[test], det.predict(X[test]))
    return results


def print_report(name, results):
    print(f"\n=== {name}: train on all other files, test on the held-out file ===")
    print(f"{'held-out file':<24}{'attacks':>8}{'caught':>8}{'normal':>8}{'false alarms':>14}")
    tot = {"attack_windows": 0, "detected": 0, "normal_windows": 0, "false_alarms": 0}
    for s, r in results.items():
        if r is None:
            print(f"{s:<24}  (skipped: training data had only one class)")
            continue
        print(f"{s:<24}{r['attack_windows']:>8}{r['detected']:>8}"
              f"{r['normal_windows']:>8}{r['false_alarms']:>14}")
        for k in tot:
            tot[k] += r[k]
    rec = tot["detected"] / tot["attack_windows"] if tot["attack_windows"] else float("nan")
    fpr = tot["false_alarms"] / tot["normal_windows"] if tot["normal_windows"] else float("nan")
    print(f"TOTAL: attack recall = {rec:.1%}, false-alarm rate = {fpr:.1%}")
    return rec, fpr


def train(data_path="data/processed/dataset.csv", out_dir="models", drop=None):
    import joblib
    drop = list(drop or [])
    unknown = [d for d in drop if d not in FEATURE_COLUMNS]
    if unknown:
        raise SystemExit(f"Unknown feature(s) to drop: {unknown}. Valid: {FEATURE_COLUMNS}")
    features = [c for c in FEATURE_COLUMNS if c not in drop]
    if drop:
        print(f"Dropping features: {drop}")
    X, y, src = load_dataset(data_path, features)
    print(f"Loaded {len(y)} windows: normal={(y == 0).sum()} attack={(y == 1).sum()} "
          f"from {len(set(src))} files")
    if len(set(y)) < 2:
        raise SystemExit("Need both normal and attack windows.")
    if len(set(src)) < 2:
        print("WARNING: only one source file; leave-one-source-out skipped.")
    else:
        print_report("RandomForest", leave_one_source_out(X, y, src, RFDetector))
        print_report("IsolationForest (normal-only)", leave_one_source_out(X, y, src, IsoDetector))

    rf = make_rf().fit(X, y)
    iso = IsoDetector().fit(X, y)
    Path(out_dir).mkdir(parents=True, exist_ok=True)
    joblib.dump({"model": rf, "features": features}, Path(out_dir) / "rf.joblib")
    joblib.dump({"model": iso.model, "threshold": iso.threshold,
                 "features": features}, Path(out_dir) / "iso.joblib")
    print("\nFeature importance (RandomForest, trained on everything):")
    for imp, name in sorted(zip(rf.feature_importances_, features), reverse=True)[:8]:
        print(f"  {name:<22}{imp:.3f}")
    print(f"\nSaved {out_dir}/rf.joblib and {out_dir}/iso.joblib")
