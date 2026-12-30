# Intelligent Firewall System

**Hybrid network security monitoring and firewall management - Windows local prototype**

Intelligent Firewall combines configurable rule-based packet decisions, stateful traffic detection and machine-learning classifiers with an authenticated React/FastAPI security dashboard. It is intended for educational, authorized lab use and portfolio demonstrations.

The local launcher defaults to monitor/dry-run, binds services to the local machine, and does not automatically start the monitoring engine or enable actual IP blocking.

## Features

- Scapy-based live packet capture and YAML rule engine.
- Stateful TCP slow-scan, SYN-flood and UDP-scan detection.
- Random Forest attack classification and normal-only Isolation Forest anomaly detection using short per-remote-IP traffic windows.
- Configurable thresholds, protected IP safeguards and timed automatic-response support.
- Manual IP-block registry with simulation mode and explicitly confirmed, restricted documentation-IP lab enforcement.
- Authenticated FastAPI backend and React/Vite dashboard with overview, live traffic, threats, blocked IPs, ML analytics, logs and settings.
- First-time administrator registration using a one-time setup code, and subsequent administrator registration requiring existing administrator approval.
- Password hashing using PBKDF2-HMAC-SHA256, expiring bearer sessions and shared login/approval attempt limiting.
- Protected dashboard routes, browser Back/Forward navigation, account switching, and explicit session logout.
- Managed engine start, stop and restart; guarded settings/rule editing with configuration backups.
- Persistent SQLite notification history, read/unread state, authenticated server-sent events (SSE) and Windows desktop notifications.
- Heuristic alert prioritization and a single-click local launcher.

## Dashboard Gallery

### Administrator Authentication
![Administrator Login](docs/screenshots/login.png)

### Admin-Approved Registration
![Administrator Registration](docs/screenshots/registration.png)

### Firewall Control Center
![Firewall Overview](docs/screenshots/overview.png)

### Network Statistics
![Dashboard Statistics](docs/screenshots/overview%20stats.png)

### Live Network Traffic
![Live Traffic](docs/screenshots/live%20traffic.png)

### Threat Detection
![Threat Detection](docs/screenshots/threat%20detection.png)

### Machine Learning Analytics
![ML Analytics](docs/screenshots/ml-analytics.png)

![Detailed ML Analytics](docs/screenshots/ml-analytics%202.png)

### Real-Time Threat Notifications
![Notifications - Synthetic Demonstration](docs/screenshots/notifications.png)


## Architecture

```mermaid
flowchart LR
    A["Authorized traffic"] --> B["Scapy packet capture"]
    B --> C["YAML rules + stateful detectors"]
    B --> D["Window features"]
    D --> E["Random Forest + Isolation Forest"]
    C --> F["IFW decisions and alerts"]
    E --> F
    F --> G["Packet / alert logs"]
    F --> H["Priority + SQLite notifications"]
    F -.-> I["Optional host firewall response"]
    G --> J["FastAPI"]
    H --> J
    H --> K["Desktop notifier"]
    J <-->|"Authenticated API / SSE"| L["React dashboard"]
```

Detailed component and deployment diagrams: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Evaluation results

Leave-one-capture-source-out cross-validation on **259 labeled traffic windows (171 normal, 88 attack)** from 14 capture sources, with no skipped windows.

| Model / policy | Accuracy | Precision | Recall | F1 | False-positive rate |
|---|---:|---:|---:|---:|---:|
| Random Forest (threshold 0.80) | **99.2%** | **100.0%** | **97.7%** | **98.9%** | **0.0%** |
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
| Frontend | React, JavaScript, React Router, Vite, Tailwind CSS, Recharts, Lucide |
| Authentication | PBKDF2-HMAC-SHA256, SQLite, bearer sessions |
| Persistence | SQLite, JSON Lines |
| Local integration | Windows Firewall via host commands, PowerShell, Windows notification API |
| Testing | pytest, unittest, offline model validation, local integration checks |

## Project layout

```text
intelligent-hybrid-firewall/
|-- backend/                   # API, auth, engine control and IP registry
|-- config/                    # Reviewed examples; local runtime YAML is ignored
|-- frontend/                  # React + Vite dashboard
|-- scripts/                   # Launcher, notifier, validation and setup
|-- src/ifw/                   # Core firewall and ML modules
|   `-- ml/
|-- tests/                     # Rule, feature, model, rate and registration tests
|-- docs/                      # Architecture, validation, publishing and user guide
|-- Start_IFW.cmd
|-- pyproject.toml
`-- requirements.txt
```

Runtime-only directories such as `data/`, `logs/`, `models/`, `reports/` and `backups/` are intentionally excluded from the source-first repository.

## Windows setup

**Prerequisites:** Windows 10/11 interactive user session, a supported Python version (project declares Python 3.10+), Node.js and npm, Git, and Npcap for Windows packet capture. Use a Python and scikit-learn combination compatible with your own locally trained models. Install dependencies in an isolated virtual environment.

Clone the repository (access is required if the repository is private):

```powershell
git clone https://github.com/Promit-16/intelligent-hybrid-firewall.git
cd intelligent-hybrid-firewall
```

From the project root in PowerShell:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pip install -e .

cd frontend
npm ci
cd ..
```

If the frontend lockfile is not available, use `npm install` instead. The dependency manifest contains minimum versions for the core/ML packages and includes FastAPI and Uvicorn, but is not a fully pinned Python lockfile.

### Local configuration, account and models

1. For a **new** local installation, copy the supplied generic YAML examples if the runtime files do not already exist. Review the capture interface and protected networks for your own authorized lab; keep `mode: monitor` and `dry_run: true`.

   ```powershell
   if (!(Test-Path config\config.yaml)) { Copy-Item config\config.example.yaml config\config.yaml }
   if (!(Test-Path config\rules.yaml)) { Copy-Item config\rules.example.yaml config\rules.yaml }
   ```

   Existing local users should preserve their working runtime configuration.

2. Prepare your own labeled dataset from authorized captures, or obtain reviewed, trusted model artifacts from the project maintainer. The launcher requires `models/rf.joblib` and `models/iso.joblib`. See the training instructions below.

3. Create your first local administrator using either of the following supported methods:

   - **Browser setup:** Start the backend and frontend (for example, through the launcher after preparing the configuration and models). When no administrator exists, the backend console prints a temporary first-administrator setup code. Open the login page, select **Register**, enter a new username, a password of at least 12 characters, its confirmation, and the setup code. After successful registration, sign in with the new account.
   - **Local command-line setup:** From the project root, run the following interactive administrator provisioning command. This is also available before starting the launcher.

     ```powershell
     .\.venv\Scripts\python.exe -m backend.auth
     ```

   Do not share the setup code, publish a password, or copy another user's authentication database. Preserve an existing working administrator database; there is no need to delete it.

The current source-only release excludes private capture data and trained model files. A clean clone cannot run the ML-enabled launcher until the required configuration and models are prepared. An administrator account must be provisioned before accessing the dashboard. Do not load untrusted joblib or pickle objects.

### Train and evaluate locally

The CLI provides capture, dataset construction, training and monitoring commands. Use `ifw --help` to see the available commands. With an authorized labeled training CSV at `data/processed/dataset.csv`, train the same feature set as the reported validation:

```powershell
$env:PYTHONPATH = "$PWD\src"
.\.venv\Scripts\python.exe -m ifw.cli train --data data/processed/dataset.csv --out-dir models --drop inbound_ratio
.\.venv\Scripts\python.exe scripts\validate_ml_risk.py
```

The recorded scores apply to the owner's specific dataset and source grouping; a new dataset will produce different metrics. The validator does not replace existing saved model files.

## Run the local application

Once configuration and model files are ready, double-click `Start_IFW.cmd` from the project root. Approve the UAC prompt for the backend if requested. The launcher starts:

- FastAPI backend: http://127.0.0.1:8000
- Vite frontend: http://localhost:5173
- Windows desktop notifier (normal interactive user session)

The engine remains stopped until the administrator explicitly starts it in the dashboard. Start with monitor/dry-run, and check the selected capture interface before capture.

### Login, registration and navigation

| Route / action | Behavior |
|---|---|
| `/login` | Sign In and Register |
| First registration | Requires the one-time setup code from the local backend console |
| Later registrations | Require an existing administrator to personally authorize the new account using their own credentials |
| `/dashboard` | Requires a valid administrator session |
| Browser Back / Back to Login | Returns to the login page without revoking the current session |
| Return to Dashboard / browser Forward | Requires a valid session; dashboard access is revalidated |
| Sign in with another account | Replaces the active session after revoking the previous session (or confirming it is no longer valid) |
| Logout | Attempts server-side session revocation, clears the local session and returns to the login page |

All accounts created by this registration flow receive administrator privileges. It is an immediate credential-based approval mechanism for a trusted local dashboard, not open public signup, a separate approval queue, or role-based access control (RBAC). The approving administrator should enter their own credentials directly on the trusted machine, not share them with the applicant.

See [docs/USER_GUIDE.md](docs/USER_GUIDE.md) for dashboard controls, a harmless synthetic notification demonstration and normal shutdown.

## Testing

From the project root, with the virtual environment dependencies installed:

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

The authentication-specific tests can also be run separately:

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -p test_first_admin.py -v
```

The registration suite covers first-account setup, existing-admin approval, rejected credentials, duplicate usernames, shared attempt limiting, local-origin checks and concurrent first registration. Its 12 tests use temporary databases rather than the live authentication database.

Verify the frontend production build independently:

```powershell
cd frontend
npm ci
npm run build
cd ..
```

ML validation methodology and limitations are documented separately in [docs/VALIDATION.md](docs/VALIDATION.md).

## Security and scope

The application is a Windows-first educational host-monitoring prototype, **not a production firewall appliance or internet-facing service**. Use it only on systems and networks you own or have authorization to monitor.

- The launcher safeguards and application authentication are not a substitute for production hardening. Do not expose the API or Vite dev server to an untrusted network.
- Keep default monitor/dry-run unless explicitly testing authorized lab enforcement. Do not disable the operating system's own firewall.
- Manual actual lab enforcement is intentionally restricted to documentation IP addresses. Review protected IPs and the separate automated-response settings before any authorized enforcement test.
- Back-to-Login navigation is not logout. Log out explicitly before leaving a shared workstation.
- Windows desktop alerts require an interactive user session and can be suppressed by OS settings.
- The measured ML metrics come from a small lab dataset and do not establish generalization, zero false positives, or independent severity validation.
- Local databases, raw captures, logs, model binaries, backups, credentials and runtime YAML files must not be published.

See [docs/PUBLISHING.md](docs/PUBLISHING.md) for source publication guidance and [docs/RESUME.md](docs/RESUME.md) for accurate portfolio wording.
