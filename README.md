# Intelligent Firewall System

**Hybrid network security monitoring and firewall management — Windows local prototype**

Intelligent Firewall combines configurable rule-based packet decisions, stateful traffic anomaly rules and machine-learning classifiers with an authenticated React/FastAPI security dashboard. It is intended for educational, authorized lab use and portfolio demonstrations. The launcher defaults to monitor/dry-run, binds locally, and never automatically starts the monitoring engine or enables actual IP blocking.

## Features

- Scapy-based live packet capture and YAML rule engine.
- Stateful TCP slow-scan, SYN-flood and UDP-scan detection.
- Random Forest attack classification and normal-only Isolation Forest anomaly detection using short per-remote-IP traffic windows.
- Configurable thresholds, protected IP safeguards and timed automatic-response support.
- Manual IP-block registry with simulation mode and explicitly confirmed, restricted documentation-IP lab enforcement.
- Authenticated FastAPI backend and responsive React/Vite dashboard with overview, live traffic, threats, blocked IPs, ML analytics, logs and settings.
- Managed engine start, stop and restart; guarded settings/rule editing with configuration backups.
- Persistent SQLite notification history, read/unread state, authenticated server-sent events and Windows desktop notifications.
- Explainable heuristic alert prioritization and a single-click local launcher.

## Architecture

```mermaid
flowchart LR
    A["Authorized traffic"] --> B["Scapy + rule detectors"]
    A --> C["Window features"]
    C --> D["Random Forest + Isolation Forest"]
    B --> E["IFW decision engine"]
    D --> E
    E --> F["Packet / alert logs"]
    E --> G["Priority + SQLite notifications"]
    E -.-> H["Optional host firewall response"]
    F --> I["FastAPI"]
    G --> I
    G --> J["Desktop notifier"]
    I <-->|"Authenticated API / SSE"| K["React dashboard"]
```

Detailed component and deployment diagrams: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Evaluation results

Leave-one-capture-source-out cross-validation on **259 labeled traffic windows (171 normal, 88 attack)** from 14 capture sources, with no skipped windows.

| Model / policy | Accuracy | Precision | Recall | F1 | False-positive rate |
|---|---:|---:|---:|---:|---:|
| Random Forest (threshold 0.80) | **99.2%** | **100.0%** | **97.7%** | **98.9%** | 0.0% |
| Isolation Forest | 86.5% | 73.9% | 93.2% | 82.4% | 17.0% |
| Heuristic alert priority >= 60 | 99.2% | 100.0% | 97.7% | 98.9% | 0.0% |

The Random Forest detected 86 of 88 labeled attack windows, with zero observed false alarms in the 171 normal windows of this evaluation. This is not an independent external test result or a guarantee of real-world performance. The separate test CSV overlapped with the training dataset and was deliberately excluded as an independent holdout.

The priority score is a versioned triage heuristic and does not establish actual threat severity. See [docs/VALIDATION.md](docs/VALIDATION.md) for the confusion matrix, protocol, limitations and reproduction commands.

## Technology stack

| Layer | Tools |
|---|---|
| Packet processing | Python, Scapy, PyYAML, psutil |
| ML | NumPy, scikit-learn, joblib |
| Backend | FastAPI, Uvicorn |
| Frontend | React, JavaScript, Vite, Tailwind CSS, Recharts, Lucide |
| Persistence | SQLite, JSON Lines |
| Local integration | Windows Firewall via host commands, PowerShell, Windows notification API |
| Testing | pytest, offline model validation, local integration checks |

## Project layout

```text
intelligent-firewall/
├── backend/                   # API, auth, engine control and IP registry
├── config/                    # Reviewed examples / local runtime YAML
├── frontend/                  # React + Vite dashboard
├── scripts/                   # Launcher, notifier, validation and setup
├── src/ifw/                   # Core firewall and ML modules
│   └── ml/
├── tests/                     # Existing test suite
├── docs/                      # Architecture, validation and user guide
├── Start_IFW.cmd
├── pyproject.toml
└── requirements.txt
```

Runtime-only directories such as `data/`, `logs/`, `models/`, `reports/` and `backups/` are intentionally excluded from a public source-first repository.

## Windows setup

**Prerequisites:** Windows 10/11 interactive user session, a supported Python version (project declares Python 3.10+), Node.js and npm, Git, and Npcap for Windows packet capture. Use a Python and scikit-learn combination compatible with your own locally trained models. Install dependencies in an isolated virtual environment.

From the project root in PowerShell:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pip install -e .

cd frontend
npm ci
cd ..
```

If the frontend lockfile is not available, use `npm install` instead. The dependency manifest contains minimum versions for the core/ML packages and includes FastAPI and Uvicorn, but is not a fully pinned lockfile.

### Local configuration, account and models

1. For a **new** local installation, copy the supplied generic YAML examples if the runtime files do not already exist. Review the capture interface and protected networks for your own authorized lab; keep `mode: monitor` and `dry_run: true`.

   ```powershell
   if (!(Test-Path config\config.yaml)) { Copy-Item config\config.example.yaml config\config.yaml }
   if (!(Test-Path config\rules.yaml)) { Copy-Item config\rules.example.yaml config\rules.yaml }
   ```

   Existing local users should preserve their working runtime configuration.
2. Provision your own local administrator account using the project's supported authentication setup procedure. **The exact fresh-account command is not yet verified in this documentation revision.** Do not copy another user's authentication database or publish a password.
3. Prepare your own labeled dataset from authorized captures, or obtain reviewed, trusted model artifacts from the project maintainer. The launcher requires `models/rf.joblib` and `models/iso.joblib`.

The current source-only release excludes private capture data and trained model files. A clean clone cannot run the ML-enabled launcher until the configuration, account and models are prepared. Do not load untrusted joblib or pickle objects.

### Train and evaluate locally

The CLI provides capture, dataset construction, training and monitoring commands. Use `ifw --help` to see the exact commands. With an authorized labeled training CSV at `data/processed/dataset.csv`, train the same feature set as the reported validation:

```powershell
$env:PYTHONPATH = "$PWD\src"
.\.venv\Scripts\python.exe -m ifw.cli train --data data/processed/dataset.csv --out-dir models --drop inbound_ratio
.\.venv\Scripts\python.exe scripts\validate_ml_risk.py
```

The recorded scores apply to the owner's specific dataset and source grouping; a new dataset will produce different metrics. The validator does not replace existing saved model files.

## Run the local application

Double-click `Start_IFW.cmd` from the project root. Approve the UAC prompt for the backend if requested. The launcher starts:

- FastAPI backend: http://127.0.0.1:8000
- Vite frontend: http://localhost:5173
- Windows desktop notifier (normal interactive user session)

The engine remains stopped until the administrator explicitly starts it in the dashboard. See [docs/USER_GUIDE.md](docs/USER_GUIDE.md) for dashboard controls, a harmless synthetic notification demonstration and normal shutdown.

## Security and scope

The application is a Windows-first educational host-monitoring prototype, **not a production firewall appliance or internet-facing service**. Use it only on systems and networks you own or have authorization to monitor.

The launcher safeguards are not a substitute for production hardening. Do not expose the API or Vite dev server to an untrusted network. Keep default dry-run unless explicitly testing authorized lab enforcement. Do not disable the operating system's own firewall. Windows desktop alerts require an interactive user session; they can be suppressed by OS settings. The measured ML metrics come from a small lab dataset and do not establish generalization, zero false positives, or independent severity validation.

See [docs/PUBLISHING.md](docs/PUBLISHING.md) for safe source publication and [docs/RESUME.md](docs/RESUME.md) for accurate portfolio wording.
