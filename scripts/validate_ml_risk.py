"""Offline source-grouped evaluation for IFW. Does not send packets,
alter firewall rules, modify existing ML bundles, or tune thresholds.
Only use model files you trained/trust (joblib deserializes Python objects).
"""
from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path

import joblib
import numpy as np
import yaml
from sklearn.metrics import roc_auc_score, average_precision_score

from ifw.ml.priority_score import POLICY_VERSION, HIGH_CUTOFF, ml_priority
from ifw.ml.train import make_rf, IsoDetector

ROOT = Path(__file__).resolve().parents[1]


def source_name(value):
    # Conservative grouping across relative/absolute Windows/Linux paths.
    # Equal basenames are treated as one capture group.
    return value.strip().replace("\\", "/").rsplit("/", 1)[-1].casefold()


def read_dataset(path, rf_features, iso_features):
    features = list(dict.fromkeys(rf_features + iso_features))
    with path.open(encoding="utf-8-sig", newline="") as file:
        reader = csv.DictReader(file)
        missing = set(features + ["label", "source"]) - set(reader.fieldnames or [])
        if missing:
            raise ValueError(f"{path.name}: missing columns: {sorted(missing)}")
        rows = list(reader)
    if not rows:
        raise ValueError(f"{path.name}: empty dataset")
    labels = []
    sources = []
    vectors = []

    for line, row in enumerate(rows, start=2):
        label = (row["label"] or "").strip().lower()
        source = source_name(row["source"] or "")
        if label not in ("normal", "attack") or not source:
            raise ValueError(f"{path.name}:{line}: invalid label or source")
        vector = [float(row[name]) for name in features]
        if not np.isfinite(vector).all():
            raise ValueError(f"{path.name}:{line}: non-finite feature")
        labels.append(int(label == "attack"))
        sources.append(source)
        vectors.append(vector)

    X = np.asarray(vectors, dtype=float)
    return {
        "rf_X": X[:, [features.index(c) for c in rf_features]],
        "iso_X": X[:, [features.index(c) for c in iso_features]],
        "all_X": X,
        "y": np.asarray(labels, dtype=int),
        "source": np.asarray(sources),
    }


def describe(data):
    return {
        "windows": int(len(data["y"])),
        "normal": int((data["y"] == 0).sum()),
        "attack": int((data["y"] == 1).sum()),
        "source_groups": int(len(set(data["source"]))),
    }


def ratio(a, b):
    return float(a / b) if b else None


def metrics(y, pred):
    y, pred = np.asarray(y), np.asarray(pred, dtype=bool)
    tp = int(((y == 1) & pred).sum())
    fp = int(((y == 0) & pred).sum())
    tn = int(((y == 0) & ~pred).sum())
    fn = int(((y == 1) & ~pred).sum())
    return {
        "TP": tp, "FP": fp, "TN": tn, "FN": fn,
        "accuracy": ratio(tp + tn, len(y)),
        "precision": ratio(tp, tp + fp),
        "recall": ratio(tp, tp + fn),
        "f1": ratio(2 * tp, 2 * tp + fp + fn),
        "false_positive_rate": ratio(fp, fp + tn),
    }


def attack_prob(model, X):
    idx = list(model.classes_).index(1)
    p = np.asarray(model.predict_proba(X)[:, idx], dtype=float)
    if not np.isfinite(p).all() or np.any((p < 0) | (p > 1)):
        raise ValueError("Invalid Random Forest scores")
    return p


def evaluate(y, p, anomaly, threshold):
    score = np.array([ml_priority(a, b) for a, b in zip(p, anomaly)])
    results = {
        "evaluated_windows": int(len(y)),
        "random_forest": metrics(y, p >= threshold),
        "isolation_forest": metrics(y, anomaly),
        "priority_high_or_critical": metrics(y, score >= HIGH_CUTOFF),
    }
    if len(set(y)) == 2:
        results["ranking"] = {
            "rf_roc_auc": float(roc_auc_score(y, p)),
            "rf_average_precision": float(average_precision_score(y, p)),
            "priority_roc_auc": float(roc_auc_score(y, score)),
            "priority_average_precision": float(average_precision_score(y, score)),
        }
    else:
        results["ranking"] = None
    return results


def pct(value):
    return "N/A" if value is None else f"{value:.1%}"


def print_metrics(title, result):
    print(f"\n=== {title} ===")
    print(f"Evaluated windows: {result['evaluated_windows']}")
    print(f"{'Detector':<26}{'TP':>5}{'FP':>5}{'TN':>5}{'FN':>5}"
          f"{'Acc':>9}{'Prec':>9}{'Recall':>9}{'F1':>9}{'FPR':>9}")
    for key, label in (
        ("random_forest", "Random Forest"),
        ("isolation_forest", "Isolation Forest"),
        ("priority_high_or_critical", "Priority >= 60"),
    ):
        m = result[key]
        print(f"{label:<26}{m['TP']:>5}{m['FP']:>5}{m['TN']:>5}{m['FN']:>5}"
              + "".join(f"{pct(m[k]):>9}" for k in (
                  "accuracy", "precision", "recall", "f1", "false_positive_rate"
              )))
    if result["ranking"]:
        for key, value in result["ranking"].items():
            print(f"  {key}: {value:.4f}")
    else:
        print("Ranking metrics N/A: requires both classes.")


def loso(data, threshold):
    y, src = data["y"], data["source"]
    all_y, all_p, all_a = [], [], []
    folds = []
    for source in sorted(set(src)):
        train = src != source
        test = ~train
        fold = {"source": str(source), "test_windows": int(test.sum())}
        if len(set(y[train])) != 2:
            fold["skipped"] = "training fold does not contain both classes"
            folds.append(fold)
            print(f"[SKIP] {source}: {fold['skipped']}")
            continue
        rf = make_rf()
        rf.n_jobs = 1
        rf.fit(data["rf_X"][train], y[train])
        iso = IsoDetector().fit(data["iso_X"][train], y[train])

        p = attack_prob(rf, data["rf_X"][test])
        a = iso.predict(data["iso_X"][test]).astype(bool)
        fold["results"] = evaluate(y[test], p, a, threshold)
        folds.append(fold)
        all_y.extend(y[test])
        all_p.extend(p)
        all_a.extend(a)
        print(f"[OK] Held out {source}: {int(test.sum())} windows")

    return {
        "folds": folds,
        "skipped_windows": int(len(y) - len(all_y)),
        "pooled": evaluate(np.asarray(all_y), np.asarray(all_p),
                           np.asarray(all_a), threshold) if all_y else None,
    }


def config_threshold():
    path = ROOT / "config" / "config.yaml"
    if not path.is_file():
        return 0.8
    with path.open(encoding="utf-8-sig") as f:
        config = yaml.safe_load(f) or {}
    return float((config.get("ml") or {}).get("threshold", 0.8))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--threshold", type=float, default=None)
    args = parser.parse_args()
    threshold = config_threshold() if args.threshold is None else args.threshold
    if not 0 <= threshold <= 1:
        parser.error("threshold must be within [0, 1]")

    rf_bundle = joblib.load(ROOT / "models" / "rf.joblib")
    iso_bundle = joblib.load(ROOT / "models" / "iso.joblib")
    rf_features = list(rf_bundle["features"])
    iso_features = list(iso_bundle["features"])
    train = read_dataset(ROOT / "data" / "processed" / "dataset.csv",
                         rf_features, iso_features)

    print("=== IFW OFFLINE VALIDATION ===")
    print("RF features:", ", ".join(rf_features))
    print("Isolation Forest features:", ", ".join(iso_features))
    print("Live RF threshold:", threshold)
    print("Training CSV:", describe(train))
    print("Priority policy (fixed before evaluation): round(75 * RF + 25 * anomaly)")
    print("High priority cutoff: 60; severity is heuristic, not a calibrated risk estimate.")
    print("\nRunning leave-one-capture-source-out evaluation...")

    report = {
        "policy_version": POLICY_VERSION,
        "priority_formula": "round(75 * rf_score + 25 * anomaly_flag)",
        "rf_threshold": threshold,
        "rf_features": rf_features,
        "iso_features": iso_features,
        "training_csv": describe(train),
        "severity_validated": False,
        "limitations": [
            "Binary labels validate attack detection/ranking, not severity or impact.",
            "Source-grouped evaluation can still share hosts or attack scenarios.",
            "Feature selection may have been based on this collection.",
            "Saved bundles contain no training provenance; test-source separation is only a screening check.",
            "Window-level metrics do not evaluate rule-based detection or blocking."
        ],
    }

    report["source_grouped"] = loso(train, threshold)
    pooled = report["source_grouped"]["pooled"]
    if pooled:
        print_metrics("Source-grouped held-out windows", pooled)
    else:
        print("No evaluable folds. Collect more separate normal and attack sources.")
    print("Skipped windows:", report["source_grouped"]["skipped_windows"])

    path = ROOT / "data" / "processed" / "test.csv"
    if not path.is_file():
        report["separate_test"] = {"status": "missing"}
        print("\nNo test.csv found.")
    else:
        test = read_dataset(path, rf_features, iso_features)
        overlap = sorted(set(train["source"]) & set(test["source"]))
        train_vectors = {tuple(row) for row in train["all_X"]}
        exact_overlap = sum(tuple(row) in train_vectors for row in test["all_X"])
        test_info = {
            **describe(test),
            "overlapping_source_names": [str(s) for s in overlap],
            "test_rows_with_matching_feature_vectors": int(exact_overlap),
            "independence_confirmed": False,
        }
        print("\nSeparate CSV:", describe(test))
        print("Overlapping source names:", overlap)
        print("Test feature vectors also in training:", exact_overlap)
        if overlap:
            test_info["status"] = "skipped_source_overlap"
            print("[SKIP] Source overlap: not reporting as a separate holdout.")
        else:
            # Distinct source names are not proof of independence. We cannot
            # verify what files/data went into the existing joblib bundles.
            rf = rf_bundle["model"]
            iso = iso_bundle["model"]
            if hasattr(rf, "n_jobs"):
                rf.n_jobs = 1
            if hasattr(iso, "n_jobs"):
                iso.n_jobs = 1
            p = attack_prob(rf, test["rf_X"])
            a = iso.score_samples(test["iso_X"]) < float(iso_bundle["threshold"])
            test_info["status"] = "candidate_holdout_provenance_unverified"
            test_info["results"] = evaluate(test["y"], p, a, threshold)
            print_metrics("Separate test.csv (provenance unverified)", test_info["results"])
            if exact_overlap:
                print("Note: matching features can arise naturally; inspect capture provenance.")
        report["separate_test"] = test_info

    out = ROOT / "reports" / "ml_risk_validation.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2, allow_nan=False), encoding="utf-8")
    print("\nReport saved: reports/ml_risk_validation.json")
    print("Existing model files and firewall settings were not modified.")
    print("Priority score is for triage only. Actual severity validation: NOT PERFORMED.")


if __name__ == "__main__":
    main()
