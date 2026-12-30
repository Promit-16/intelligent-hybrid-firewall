
import os
import sys
import signal
import subprocess
import threading
from pathlib import Path

import yaml

BASE_DIR = Path(__file__).resolve().parent.parent
CONFIG_FILE = BASE_DIR / "config" / "config.yaml"
ENGINE_LOG = BASE_DIR / "logs" / "engine_console.log"

_lock = threading.RLock()
_process = None
_interface = None


def status():
    with _lock:
        running = (
            _process is not None
            and _process.poll() is None
        )

        return {
            "running": running,
            "status": "running" if running else "stopped",
            "pid": _process.pid if running else None,
            "interface": _interface if running else None,
            "mode": "monitor",
            "dry_run": True
        }


def start(interface=None):
    global _process, _interface

    with _lock:
        if status()["running"]:
            return status()

        with CONFIG_FILE.open(
            "r", encoding="utf-8"
        ) as file:
            config = yaml.safe_load(file) or {}

        if (
            config.get("mode") != "monitor"
            or config.get("dry_run") is not True
        ):
            raise RuntimeError(
                "Dashboard startup requires monitor "
                "mode and dry_run: true"
            )

        env = os.environ.copy()
        env["PYTHONPATH"] = str(BASE_DIR / "src")
        env["PYTHONUNBUFFERED"] = "1"
        env["IFW_LIVE_BLOCK"] = "0"

        cmd = [
            sys.executable,
            "-m",
            "ifw.cli",
            "--config",
            str(CONFIG_FILE),
            "run",
            "--ml"
        ]

        if interface:
            cmd.extend(["--iface", interface])

        ENGINE_LOG.parent.mkdir(
            parents=True, exist_ok=True
        )

        with ENGINE_LOG.open(
            "a", encoding="utf-8"
        ) as output:
            _process = subprocess.Popen(
                cmd,
                cwd=str(BASE_DIR),
                env=env,
                stdout=output,
                stderr=subprocess.STDOUT,
                creationflags=subprocess.CREATE_NEW_PROCESS_GROUP
            )

        _interface = interface or config.get("interface")

        return status()


def stop():
    global _process, _interface

    with _lock:
        if not status()["running"]:
            return status()

        try:
            _process.send_signal(
                signal.CTRL_BREAK_EVENT
            )

            _process.wait(timeout=10)

        except (subprocess.TimeoutExpired, OSError):
            _process.terminate()
            _process.wait(timeout=5)

        _process = None
        _interface = None

        return status()


def restart(interface=None):
    with _lock:
        selected = interface or _interface
        stop()
        return start(selected)


def interfaces():
    env = os.environ.copy()
    env["PYTHONPATH"] = str(BASE_DIR / "src")

    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "ifw.cli",
            "interfaces"
        ],
        cwd=str(BASE_DIR),
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
        check=True
    )

    return {
        "interfaces": result.stdout.strip()
    }
