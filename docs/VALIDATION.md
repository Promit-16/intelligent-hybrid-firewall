# ML evaluation and alert prioritization

## Evaluation protocol

The locally executed evaluation used leave-one-capture-source-out cross-validation. Each fold trained a new model on the other capture files and evaluated the held-out source. All 14 source groups were evaluated; zero windows were skipped.

- Total: **259 windows**
- Normal: **171**
- Attack: **88**
- Capture-source groups: **14**
- Random Forest alert threshold: **0.80**
- Trained feature set: 15 window features (excluding inbound ratio)
- Isolation Forest was fitted on normal windows only.

The numbers below are observed local evaluation results, not a production benchmark, not independent external test performance, and not results of the saved model scored against its own training set.

| Metric | Random Forest | Isolation Forest | Heuristic priority >= 60 |
|---|---:|---:|---:|
| True positives | 86 | 82 | 86 |
| False positives | 0 | 29 | 0 |
| True negatives | 171 | 142 | 171 |
| False negatives | 2 | 6 | 2 |
| Accuracy | 99.2% | 86.5% | 99.2% |
| Precision | 100.0% | 73.9% | 100.0% |
| Attack recall | 97.7% | 93.2% | 97.7% |
| F1-score | 98.9% | 82.4% | 98.9% |
| False-positive rate | 0.0% | 17.0% | 0.0% |
| ROC AUC | 0.9838 | — | 0.9961 |
| Average precision | 0.9868 | — | 0.9944 |

### Confusion matrix — Random Forest

| Actual / predicted | Normal | Attack |
|---|---:|---:|
| Normal | 171 | 0 |
| Attack | 2 | 86 |

No false positives were observed for Random Forest in these 171 normal held-out windows. This does not imply a zero false-positive rate on other networks.

## Separate test leakage check

The local `test.csv` contained 38 attack windows from `scan_02.jsonl`; all 38 feature vectors were also present in the training dataset. The script correctly skipped it as an independent holdout. It must not be used as evidence of independent test accuracy.

The capture-group split reduces same-file leakage; it does not establish independence across devices, repeated lab scenarios or feature selection. A larger, separately collected, mixed normal/attack dataset would be needed before stronger generalization claims.

## Heuristic alert prioritization

For ML events with both scores available:

```text
priority = round(75 * RF_attack_score + 25 * isolation_anomaly_flag)
```

The RF score is in [0,1]; the anomaly flag is 0 or 1. This is an alert-triage heuristic, **not a calibrated attack probability or an independently validated impact/severity estimate**.

| Priority range | Label |
|---:|---|
| 0–29 | Low |
| 30–59 | Medium |
| 60–79 | High |
| 80–100 | Critical |

Rule-based alert priorities: TCP slow scan 45, UDP scan 50, SYN flood 75. A test notification has no threat priority. Historical notifications and ML events with missing required evidence do not acquire a fabricated risk score.

The high/critical cutoff gave the same binary window-level detection counts as Random Forest at the live threshold on this dataset. The composite score ranked attack windows higher in this evaluation (ROC AUC 0.9961 versus 0.9838); that is not proof of improved live blocking or validated severity. No severity ground-truth labels were available. Risk scoring does not change the automatic blocking threshold.

## Reproduce locally

From the project root with its Python environment activated, the owner-provided labeled dataset and trusted locally trained model bundles in place:

```powershell
$env:PYTHONPATH = "$PWD\src"
python scripts\validate_ml_risk.py
```

Output: `reports/ml_risk_validation.json`. The validator does not overwrite saved models or change firewall settings. Local datasets, models and generated reports are not included in a public repository by default.

## Integration evidence and limits

The local prototype demonstrated dashboard API responses, persistent notification records, live SSE messages, Windows desktop popups, and matching priority display (a synthetic 92% model score with anomaly flag true produced 94/100, Critical). A manual block rule for a documentation IP was also observed in Windows Firewall. Synthetic notification tests are **not** proof of real attack inference or traffic prevention. No independent severity or production stress benchmark has been performed.
