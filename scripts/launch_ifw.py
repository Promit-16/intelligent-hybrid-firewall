"""Start the existing Windows IFW local prototype in monitor/dry-run mode.

No firewall engine is started automatically. Only the backend is elevated
after explicit Windows UAC consent. No services or scheduled tasks installed.
"""
from __future__ import annotations

import ctypes
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import time
import urllib.request
import webbrowser

ROOT = Path(__file__).resolve().parents[1]
PYTHON = ROOT / ".venv" / "Scripts" / "python.exe"
FRONTEND = ROOT / "frontend"
VITE = FRONTEND / "node_modules" / "vite" / "bin" / "vite.js"
HOST = "127.0.0.1"
BACKEND_PORT = 8000
FRONTEND_PORT = 5173


def safe_config(root=ROOT):
    import yaml
    path = root / "config" / "config.yaml"
    with path.open(encoding="utf-8-sig") as f:
        cfg = yaml.safe_load(f)
    if (not isinstance(cfg, dict) or cfg.get("mode") != "monitor"
            or cfg.get("dry_run") is not True):
        raise RuntimeError(
            "Launcher requires mode: monitor and dry_run: true in config/config.yaml. "
            "It will not change your configuration automatically."
        )


def safe_environment():
    env = os.environ.copy()
    env["PYTHONPATH"] = str(ROOT / "src")
    # Explicit opt-out for both automatic and manual real enforcement.
    env["IFW_LIVE_BLOCK"] = "0"
    env["IFW_MANUAL_LIVE"] = "0"
    return env


def is_admin():
    return bool(ctypes.windll.shell32.IsUserAnAdmin())


def check_port(port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        if os.name == "nt":
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        try:
            sock.bind((HOST, port))
        except OSError as exc:
            raise RuntimeError(
                f"Port {port} is unavailable. Stop the previous IFW instance "
                "or the other application using that port, then retry."
            ) from exc


def preflight():
    files = [
        PYTHON, ROOT / "backend" / "main.py",
        ROOT / "config" / "config.yaml",
        ROOT / "models" / "rf.joblib", ROOT / "models" / "iso.joblib",
        ROOT / "scripts" / "desktop_notifier.py",
        FRONTEND / "package.json", VITE,
    ]
    missing = [str(p.relative_to(ROOT)) for p in files if not p.is_file()]
    if missing:
        raise RuntimeError("Missing required files: " + ", ".join(missing))
    node = shutil.which("node.exe") or shutil.which("node")
    if not node:
        raise RuntimeError("Node.js is not available on PATH.")
    safe_config()
    check_port(BACKEND_PORT)
    check_port(FRONTEND_PORT)
    return node


def http_ready(url, expect_backend=False, timeout=45, process=None):
    # Direct local requests; don't send health checks through a system proxy.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if process is not None and process.poll() is not None:
            raise RuntimeError(f"Startup process exited: {url}")
        try:
            with opener.open(url, timeout=1.5) as r:
                if r.status == 200:
                    if not expect_backend:
                        return
                    body = json.loads(r.read(65536))
                    if body.get("api") == "online":
                        return
        except (OSError, ValueError, AttributeError):
            pass
        time.sleep(0.5)
    raise RuntimeError(f"Timed out waiting for {url}. Check the service console.")


def start_backend_elevated():
    # No shell interpolation. Run the exact project venv interpreter, and
    # provide a quoted argument list for Windows command-line parsing.
    shell_execute = ctypes.windll.shell32.ShellExecuteW
    shell_execute.argtypes = [
        ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_wchar_p,
        ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_int,
    ]
    shell_execute.restype = ctypes.c_void_p
    params = subprocess.list2cmdline(["-I", str(Path(__file__).resolve()), "--backend"])
    print("[1/3] Starting backend. Approve the Windows UAC prompt if shown.", flush=True)
    result = shell_execute(None, "runas", str(PYTHON), params, str(ROOT), 1)
    if result is None or result <= 32:
        raise RuntimeError(
            "The elevated backend did not start (UAC canceled or launch failed)."
        )


def backend_worker():
    if not is_admin():
        raise RuntimeError("Backend worker requires explicit administrator consent.")
    ctypes.windll.kernel32.SetConsoleTitleW("IFW Backend (Monitor / Dry Run)")
    os.chdir(ROOT)
    safe_config(ROOT)
    os.environ.update({
        "PYTHONPATH": str(ROOT / "src"),
        "IFW_LIVE_BLOCK": "0",
        "IFW_MANUAL_LIVE": "0",
    })
    sys.path.insert(0, str(ROOT / "src"))
    sys.path.insert(0, str(ROOT))

    from ifw.ml.notification_store import initialize
    import uvicorn

    initialize()
    print("[IFW Backend] Automatic/manual actual blocking opt-in is disabled.", flush=True)
    print("[IFW Backend] Stop the firewall engine via Dashboard before Ctrl+C.", flush=True)
    # Run uvicorn in this process so its normal Ctrl+C shutdown hooks work.
    uvicorn.run("backend.main:app", host=HOST, port=BACKEND_PORT,
                reload=False, workers=1)


def launch():
    if os.name != "nt":
        raise RuntimeError("This launcher is for Windows.")
    if is_admin():
        raise RuntimeError(
            "Please double-click Start_IFW.cmd normally, not 'Run as administrator'. "
            "Only the backend should be elevated."
        )

    os.chdir(ROOT)
    node = preflight()
    env = safe_environment()
    print("Intelligent Firewall | Local prototype | Monitor / Dry Run", flush=True)

    start_backend_elevated()
    http_ready(f"http://{HOST}:{BACKEND_PORT}/api/health", expect_backend=True)
    print("[OK] Backend API online.", flush=True)

    print("[2/3] Starting Vite frontend...", flush=True)
    frontend_process = subprocess.Popen(
        [node, str(VITE), "--host", HOST, "--port", str(FRONTEND_PORT), "--strictPort"],
        cwd=FRONTEND, env=env, creationflags=subprocess.CREATE_NEW_CONSOLE,
    )
    http_ready(f"http://{HOST}:{FRONTEND_PORT}/", process=frontend_process)
    print("[OK] Frontend is responding.", flush=True)

    print("[3/3] Starting desktop notification agent...", flush=True)
    notifier = subprocess.Popen(
        [str(PYTHON), str(ROOT / "scripts" / "desktop_notifier.py")],
        cwd=ROOT, env=env, creationflags=subprocess.CREATE_NEW_CONSOLE,
    )
    # Only an early process-health check. Native popup delivery is verified
    # separately by the user and is not implied by a running process.
    time.sleep(2.0)
    if notifier.poll() is not None:
        raise RuntimeError("Desktop notification agent exited during startup.")
    print("[OK] Desktop agent process started.", flush=True)

    # Use the same browser origin as the existing dashboard.
    url = f"http://localhost:{FRONTEND_PORT}"
    print(f"\nDashboard: {url}", flush=True)
    try:
        if not webbrowser.open(url):
            print("Open the dashboard URL manually.", flush=True)
    except Exception:
        print("Open the dashboard URL manually.", flush=True)
    print("Engine is not auto-started. Use Start Firewall in the dashboard.")
    print("Keep the three service consoles open. Stop engine first, then Ctrl+C in each.")
    print("No actual firewall blocking is enabled by this launcher.")
    return 0


def main():
    worker = sys.argv[1:] == ["--backend"]
    try:
        if worker:
            if os.name != "nt":
                raise RuntimeError("Windows is required.")
            backend_worker()
            return 0
        if sys.argv[1:]:
            raise RuntimeError("Unknown launcher argument.")
        return launch()
    except KeyboardInterrupt:
        print("\nStartup interrupted. Stop any already-started service consoles.")
        return 1
    except (Exception, SystemExit) as exc:
        print(f"\n[IFW] Startup failed: {exc}", file=sys.stderr, flush=True)
        if worker:
            try:
                input("Press Enter to close the backend console...")
            except (EOFError, KeyboardInterrupt):
                pass
        else:
            print("If any services started, stop them normally before retrying.")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
