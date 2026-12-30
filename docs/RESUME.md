# Resume and interview description

## Project entry

**Intelligent Hybrid Firewall System | Personal Cybersecurity & ML Project**

- Built a Windows-first hybrid firewall prototype for lab network monitoring, combining configurable YAML traffic rules, stateful scan/flood detection, Random Forest classification and Isolation Forest anomaly detection.
- Achieved **99.2% window-level accuracy, 97.7% attack recall and 98.9% F1** in leave-one-capture-source-out cross-validation across 259 labeled traffic windows from 14 capture sources.
- Developed an authenticated React/FastAPI dashboard with engine control, manual and timed IP-block management, SQLite notification persistence, real-time SSE alerts, heuristic threat prioritization and Windows desktop notifications.

**Tools:** Python, Scapy, scikit-learn, FastAPI, React, Vite, Tailwind CSS, SQLite, PowerShell, Windows Firewall, VirtualBox.

## 30-second explanation

I built a local hybrid firewall and security-monitoring prototype. It captures packets with Scapy, evaluates configured rules and aggregates remote-host traffic into short windows for machine-learning inference. Random Forest classifies suspicious windows, and Isolation Forest supplies an anomaly signal. I built a FastAPI and React dashboard for traffic monitoring, engine controls, rules, IP-block management and persistent alerts. Windows desktop notifications work independently of the browser. I evaluated the models by holding out entire capture files rather than randomly splitting closely related windows. The system is a lab prototype that defaults to monitor and dry-run mode.

## Claims to avoid

- "99.2% accuracy on an independent external test set."
- "Zero false positives on every network."
- "Real-time production IDS/IPS" or "blocks all attacks."
- "Independently validated criticality/severity model."
- "Proven live traffic prevention" based only on successful firewall rule creation.

The local evaluation was source-grouped cross-validation; the separate test CSV overlapped with the dataset. The alert-priority policy is an explainable heuristic.
