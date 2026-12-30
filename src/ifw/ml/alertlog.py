"""Append-only JSON-lines events and persistent threat notifications."""
import json
import pathlib
import threading
import time

from .notification_store import record_notification

LOG_PATH = pathlib.Path("logs/alerts.jsonl")
_lock = threading.Lock()


def log_event(event, **fields):
    rec = {"time": time.strftime("%Y-%m-%d %H:%M:%S"), "event": event}
    rec.update(fields)
    with _lock:
        try:
            LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
            with LOG_PATH.open("a", encoding="utf-8") as f:
                f.write(json.dumps(rec) + "\n")
        except Exception as e:
            print(f"[alertlog] write failed: {e}")

        # Separate failure handling: neither storage failure stops detection.
        try:
            record_notification(rec)
        except Exception as e:
            print(f"[notifications] write failed: {e}")
