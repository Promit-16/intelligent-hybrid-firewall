"""IFW Windows desktop notifier (read-only, no firewall or network changes).

Install as scripts/desktop_notifier.py and run in a normal Windows
PowerShell session. This is a user-session background agent, not an
installed Windows Service.
"""
import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import time

ROOT = Path(__file__).resolve().parents[1]
DB_PATH = ROOT / "data" / "notifications.db"

# Static PowerShell/WinForms bridge. Alert data travels through standard
# input as JSON; it is never interpolated into a PowerShell command.
BRIDGE = r"""
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

$encoding = [System.Text.UTF8Encoding]::new($false)
$reader = [System.IO.StreamReader]::new(
    [Console]::OpenStandardInput(), $encoding
)
$tray = New-Object System.Windows.Forms.NotifyIcon
$tray.Icon = [System.Drawing.SystemIcons]::Information
$tray.Text = 'Intelligent Firewall Notifications'
$tray.Visible = $true

try {
    [Console]::WriteLine('READY')
    [Console]::Out.Flush()
    $task = $reader.ReadLineAsync()

    while ($true) {
        [System.Windows.Forms.Application]::DoEvents()

        if ($task.IsCompleted) {
            $line = $task.GetAwaiter().GetResult()
            if ($null -eq $line) { break }

            $alert = ConvertFrom-Json -InputObject $line
            $kind = [System.Windows.Forms.ToolTipIcon]::Info
            if ($alert.severity -in @('high', 'critical')) {
                $kind = [System.Windows.Forms.ToolTipIcon]::Warning
            }

            $tray.ShowBalloonTip(
                8000, [string]$alert.title,
                [string]$alert.message, $kind
            )
            $task = $reader.ReadLineAsync()
        }

        Start-Sleep -Milliseconds 100
    }
}
finally {
    $tray.Visible = $false
    $tray.Dispose()
    $reader.Dispose()
}
"""


def latest_id(path):
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro",
                                uri=True, timeout=2)) as db:
        return db.execute(
            "SELECT COALESCE(MAX(id), 0) FROM notifications"
        ).fetchone()[0]


def new_records(path, cursor):
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro",
                                uri=True, timeout=2)) as db:
        db.row_factory = sqlite3.Row
        columns = {row["name"] for row in db.execute("PRAGMA table_info(notifications)")}
        score_column = "risk_score" if "risk_score" in columns else "NULL AS risk_score"
        return [dict(row) for row in db.execute(f"""
            SELECT id, title, ip, severity, probability, {score_column}
            FROM notifications
            WHERE id > ?
            ORDER BY id ASC
            LIMIT 200
        """, (cursor,))]


def make_message(record, count, show_ip=False):
    title = str(record["title"])[:60]
    severity = record["severity"]
    message = "Severity: " + str(severity).upper()
    if show_ip:
        message += " | IP: " + str(record["ip"])[:64]
    if record.get("risk_score") is not None:
        message += f" | Priority: {record['risk_score']}/100"
    probability = record["probability"]
    if probability is not None:
        message += f" | Model score: {probability:.1%}"
    if count > 1:
        title = f"IFW: {count} new alerts"
        message = str(record["title"])[:60] + " | " + message
    return {"title": title, "message": message[:240], "severity": severity}


def start_bridge():
    powershell = Path(os.environ["SystemRoot"]) / (
        "System32/WindowsPowerShell/v1.0/powershell.exe"
    )
    process = subprocess.Popen(
        [str(powershell), "-NoProfile", "-NonInteractive",
         "-STA", "-Command", BRIDGE],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        encoding="utf-8",
        errors="replace",
        bufsize=1,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
    try:
        if process.stdout.readline().strip() != "READY":
            raise RuntimeError("Windows notification bridge failed to initialize.")
    except BaseException:
        stop_bridge(process)
        raise
    return process


def stop_bridge(process):
    if process.stdin and not process.stdin.closed:
        try:
            process.stdin.close()
        except OSError:
            pass
    try:
        process.wait(timeout=4)
    except subprocess.TimeoutExpired:
        process.terminate()
        process.wait(timeout=4)
    if process.stdout:
        process.stdout.close()


def main():
    parser = argparse.ArgumentParser(description="IFW desktop notification agent")
    parser.add_argument("--show-ip", action="store_true",
                        help="Include remote IP addresses in desktop banners")
    args = parser.parse_args()

    if os.name != "nt":
        parser.exit(1, "This desktop agent requires Windows.\n")
    try:
        cursor = latest_id(DB_PATH)
    except sqlite3.Error as exc:
        parser.exit(1, f"Cannot read {DB_PATH}: {exc}\n"
                       "Start the V2 backend first to initialize the database.\n")

    process = None
    count = 0
    representative = None
    next_display = 0.0
    severity_rank = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
    last_db_error = None

    try:
        process = start_bridge()
        print(f"[DESKTOP] Ready. Watching new events after ID {cursor}.", flush=True)
        print("[DESKTOP] Press Ctrl+C to stop. Only run one instance.", flush=True)

        while True:
            if process.poll() is not None:
                raise RuntimeError("Windows notification bridge exited.")
            try:
                rows = new_records(DB_PATH, cursor)
                last_db_error = None
            except sqlite3.Error as exc:
                if str(exc) != last_db_error:
                    print(f"[DESKTOP] Database temporarily unavailable: {exc}", flush=True)
                    last_db_error = str(exc)
                rows = []

            for row in rows:
                count += 1
                cursor = row["id"]
                if (
                    representative is None or
                    severity_rank.get(row["severity"], 0) >=
                    severity_rank.get(representative["severity"], 0)
                ):
                    representative = row

            # Windows displays one balloon at a time. Group bursts instead
            # of replacing every alert with the next one immediately.
            if count and time.monotonic() >= next_display:
                payload = make_message(representative, count, args.show_ip)
                process.stdin.write(json.dumps(payload, ensure_ascii=True) + "\n")
                process.stdin.flush()
                print(f"[DESKTOP] Submitted {count} new alert(s) to Windows.", flush=True)
                count = 0
                representative = None
                next_display = time.monotonic() + 8.0

            time.sleep(1.0)

    except KeyboardInterrupt:
        print("\n[DESKTOP] Stopping...", flush=True)
    except (OSError, RuntimeError) as exc:
        parser.exit(1, f"[DESKTOP] Error: {exc}\n")
    finally:
        if process is not None:
            stop_bridge(process)


if __name__ == "__main__":
    main()
