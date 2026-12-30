# Windows local demo guide

## Start the application

After the project dependencies, local configuration, models and administrator account have been prepared, double-click `Start_IFW.cmd` in the project root. Run it normally, not as Administrator. Approve the Windows UAC request for the backend if prompted. The launcher checks that the expected files and ports are available, starts local API, frontend and notification processes, and opens the dashboard.

Open http://localhost:5173 if the browser does not open automatically. Sign in using your locally provisioned administrator account. Do not publish the account password or authentication database.

## Dashboard

| Page | Purpose |
|---|---|
| Overview | Local engine status and start/stop/restart controls |
| Live Traffic | Observed packet/decision records |
| Threats | Rule-based and ML alerts |
| Blocked IPs | Manual registry and blocking records |
| ML Analytics | Analysis of model alerts |
| Logs | Packet and alert log views |
| Settings | Read-only or safely editable local configuration and rules |

Select an available capture interface in the Overview control center and click **Start Firewall** only in an authorized lab. Keep the default monitor/dry-run configuration for demonstrations. The host Windows Firewall is separate from the IFW engine; stopping IFW must not be confused with disabling the operating system's firewall.

Use the notification bell to see new and persistent notifications. **Mark all as read** persists read state. **Clear** hides entries from the dashboard while preserving stored records.

## Safe notification demonstration

From a separate PowerShell window at the project root, while the dashboard is signed in and the desktop agent is running:

```powershell
$env:PYTHONPATH = "$PWD\src"
.\.venv\Scripts\python.exe -c "from ifw.ml.notification_store import record_notification; record_notification({'event':'ml_alert','remote_ip':'192.0.2.10','prob':0.92,'iso_anomaly':True,'synthetic':True})"
```

Expected: **TEST: ML Threat Detected**, priority **94/100**, severity **Critical**. The dashboard should update through SSE; the Windows notifier may show a native popup subject to notification settings. The test writes a notification record only: it does not send packets, run ML inference, or create a firewall rule.

## Shutdown

1. In the dashboard, stop the managed engine and confirm its status is stopped.
2. Use Ctrl+C in the frontend, desktop notifier and backend consoles.
3. Wait for normal backend shutdown before restarting the launcher.

Do not kill every Python or Node process. If a port is busy, identify the listener first:

```powershell
Get-NetTCPConnection -LocalPort 8000,5173 -State Listen -ErrorAction SilentlyContinue |
    Select-Object LocalPort, OwningProcess
```

If a service does not quit immediately, wait for active connections to close. Do not disable the host Windows Firewall. The launcher does not remove existing OS firewall rules.

## Known limitations

The project is a localhost Windows lab prototype. The UI dev server is not production hosting. A Windows notification agent is a user-session process, not a system service. No new notifications can be detected while the engine is stopped. Priority scores aid triage; they are not calibrated security guarantees.
