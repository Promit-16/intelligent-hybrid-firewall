# System architecture

Intelligent Firewall is a Windows-first, host-level **local monitoring prototype**, not an inline network appliance or a production IDS/IPS. Its optional operating-system enforcement creates inbound IP block rules; normal dashboard operation is monitor/dry-run.

## Components and data flow

```mermaid
flowchart LR
    NET["Authorized lab or host traffic"] --> CAP["Scapy packet capture"]
    CAP --> RULES["YAML rule engine"]
    CAP --> RATE["Stateful TCP/UDP detectors"]
    CAP --> WINDOW["Per-remote-IP traffic windows"]
    WINDOW --> FEATURES["15 trained-model features"]
    FEATURES --> RF["Random Forest"]
    FEATURES --> ISO["Isolation Forest"]
    RULES --> ENGINE["Decision and response"]
    RATE --> ENGINE
    RF --> ENGINE
    ISO --> ENGINE
    ENGINE -->|"Monitor / dry-run by default"| LOG["JSONL packet and alert logs"]
    ENGINE -.->|"Explicit authorized enforcement only"| OS["Host firewall rules"]
    LOG --> API["Local FastAPI backend"]
    ENGINE --> PRIORITY["Heuristic alert priority"]
    PRIORITY --> DB[("SQLite notification history")]
    DB --> API
    DB --> DESK["Windows desktop notification agent"]
    API <-->|"Authenticated API and SSE"| UI["React / Vite dashboard"]
    UI -->|"Engine start / stop, rule settings"| API
    API --> CTRL["Managed engine subprocess"]
    CTRL --> CAP
    API --> MANUAL["Manual IP block registry"]
    MANUAL -.->|"Explicit lab-only actual mode"| OS
```

## Deployment layout

```mermaid
flowchart TB
    USER["Signed-in Windows user"]
    LAUNCH["Start_IFW.cmd / launch_ifw.py"]
    USER --> LAUNCH
    LAUNCH -->|"Local UAC consent"| BACK["FastAPI backend<br/>127.0.0.1:8000"]
    LAUNCH --> FRONT["Vite dev frontend<br/>127.0.0.1:5173"]
    LAUNCH --> NOTIFY["Desktop notifier<br/>normal user session"]
    FRONT <-->|"Local Vite API proxy"| BACK
    BACK -->|"User explicitly starts engine"| ENGINE["IFW CLI managed process"]
    ENGINE --> LOGS[("JSONL logs")]
    ENGINE --> NOTIF[("notifications.db")]
    NOTIF --> NOTIFY
    NOTIF --> BACK
    LOGS --> BACK
    USER -->|"Browser login"| FRONT
```

## Main modules

| Component | Responsibility |
|---|---|
| `src/ifw/cli.py` | CLI entry point, config loading, engine lifecycle |
| `src/ifw/rules.py`, `engine.py`, `enforcer.py` | Rule evaluation, decisions, host-firewall integration |
| `src/ifw/ml/features.py` | Time-window feature extraction |
| `src/ifw/ml/train.py`, `detector.py`, `live.py` | Offline training and live inference |
| `src/ifw/ml/rate.py`, `responder.py` | Stateful rule-based detection and timed response |
| `src/ifw/ml/priority_score.py` | Versioned heuristic alert-priority policy |
| `src/ifw/ml/alertlog.py`, `notification_store.py` | Event logging and SQLite persistence |
| `backend/main.py`, `auth.py`, `management.py` | API, local authentication and configuration management |
| `backend/engine_controller.py` | Managed engine process control |
| `backend/manual_block.py`, `manual_enforcer.py` | Persistent manual block registry and restricted lab enforcement |
| `backend/notifications.py` | Authenticated notification API and SSE snapshots |
| `frontend/src/` | Overview, traffic, threats, blocked IPs, analytics, logs, settings |
| `scripts/desktop_notifier.py` | Read-only database observer and user-session Windows notifications |
| `scripts/validate_ml_risk.py` | Source-grouped offline evaluation |
| `scripts/launch_ifw.py`, `Start_IFW.cmd` | Local startup checks and application launcher |

## Safety and operational boundaries

- Both dashboard servers listen on loopback by default.
- The launcher requires monitor mode and dry-run, disables opt-in actual enforcement and does not start the capture engine automatically.
- Actual manual enforcement in the lab is explicitly confirmed and restricted to documentation address ranges. Real network prevention was not established merely by observing an added host firewall rule.
- Protected endpoints and network ranges must be reviewed for each lab installation. Do not deploy on third-party production systems.
- SSE notification delivery uses short-lived authenticated streams and a local SQLite check; the other dashboard panels can still poll.
- A desktop agent requires an interactive Windows user session and running notification-producing processes. Native popups may be suppressed by operating-system settings.
- The public repository must exclude live logs, database files, captures, credentials, local configuration and unreviewed model bundles.
