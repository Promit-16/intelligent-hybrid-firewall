"""Persistent notification store shared by the engine and local API.

Start both processes from the project root (as for logs/alerts.jsonl).
The severity labels are heuristic, not calibrated risk scores.
"""
from contextlib import contextmanager
from functools import lru_cache
from pathlib import Path
import sqlite3
import time

from .priority_score import POLICY_VERSION, alert_priority, severity

DB_PATH = Path("data/notifications.db").resolve()

EVENT_NAMES = {
    "syn_flood": "SYN Flood Detected",
    "udp_scan": "UDP Scan Detected",
    "slow_scan": "TCP Port Scan Detected",
    "ml_alert": "ML Threat Detected",
    "notification_test": "Test Notification",
}


@contextmanager
def connection():
    db = sqlite3.connect(DB_PATH, timeout=5)
    db.row_factory = sqlite3.Row
    try:
        with db:
            yield db
    finally:
        db.close()


@lru_cache(maxsize=1)
def initialize():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    with connection() as db:
        db.execute("PRAGMA journal_mode=WAL")
        # Serialize the additive migration across backend and engine processes.
        db.execute("BEGIN IMMEDIATE")
        db.execute("""
            CREATE TABLE IF NOT EXISTS notifications (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event TEXT NOT NULL,
                title TEXT NOT NULL,
                ip TEXT NOT NULL,
                time TEXT NOT NULL,
                severity TEXT NOT NULL,
                probability REAL,
                is_read INTEGER NOT NULL DEFAULT 0,
                dismissed INTEGER NOT NULL DEFAULT 0,
                risk_score INTEGER,
                risk_policy TEXT,
                iso_anomaly INTEGER
            )
        """)
        columns = {row["name"] for row in db.execute("PRAGMA table_info(notifications)")}
        # Literal, known identifiers. Preserve existing rows and read/dismissed state.
        for name, definition in (
            ("risk_score", "INTEGER"),
            ("risk_policy", "TEXT"),
            ("iso_anomaly", "INTEGER"),
        ):
            if name not in columns:
                db.execute(f"ALTER TABLE notifications ADD COLUMN {name} {definition}")
        db.execute("""
            CREATE INDEX IF NOT EXISTS ix_notifications_visible
            ON notifications(dismissed, id)
        """)
        db.execute("""
            CREATE INDEX IF NOT EXISTS ix_notifications_unread
            ON notifications(dismissed, is_read)
        """)


def severity_of(event, probability):
    if event == "notification_test":
        return "info"
    if event == "syn_flood" or (
        event == "ml_alert" and probability is not None
        and probability >= 0.95
    ):
        return "high"
    return "medium"


def record_notification(record):
    event = record.get("event")
    if event not in EVENT_NAMES:
        return None
    try:
        probability = float(record.get("prob"))
        if not 0 <= probability <= 1:
            probability = None
    except (TypeError, ValueError, OverflowError):
        probability = None

    raw_anomaly = record.get("iso_anomaly")
    anomaly = raw_anomaly if isinstance(raw_anomaly, bool) else None
    score = alert_priority(event, probability, anomaly)
    label = severity(score) if score is not None else severity_of(event, probability)
    policy = POLICY_VERSION if score is not None else None
    title = EVENT_NAMES[event]
    if record.get("synthetic") is True and event != "notification_test":
        title = "TEST: " + title

    initialize()
    with connection() as db:
        cursor = db.execute("""
            INSERT INTO notifications
            (event, title, ip, time, severity, probability, risk_score, risk_policy, iso_anomaly)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            event, title,
            str(record.get("remote_ip") or "Unknown"),
            str(record.get("time") or time.strftime("%Y-%m-%d %H:%M:%S")),
            label, probability, score, policy, anomaly,
        ))
        return cursor.lastrowid


def snapshot():
    """Consistent snapshot. Only the newest 100 visible entries are returned."""
    initialize()
    with connection() as db:
        db.execute("BEGIN")
        latest_id = db.execute(
            "SELECT COALESCE(MAX(id), 0) FROM notifications"
        ).fetchone()[0]
        unread = db.execute("""
            SELECT COUNT(*) FROM notifications
            WHERE dismissed=0 AND is_read=0
        """).fetchone()[0]
        rows = db.execute("""
            SELECT id, event, title, ip, time, severity, probability, is_read,
                   risk_score, risk_policy, iso_anomaly
            FROM notifications WHERE dismissed=0
            ORDER BY id DESC LIMIT 100
        """).fetchall()
        notifications = []
        for row in rows:
            item = dict(row)
            item["read"] = bool(item.pop("is_read"))
            if item["iso_anomaly"] is not None:
                item["iso_anomaly"] = bool(item["iso_anomaly"])
            notifications.append(item)
        return {
            "latest_id": latest_id,
            "unread": unread,
            "notifications": notifications,
        }


def mark_read(through_id):
    initialize()
    with connection() as db:
        db.execute("""
            UPDATE notifications SET is_read=1
            WHERE dismissed=0 AND id<=?
        """, (through_id,))


def dismiss(through_id):
    """Hide from the dashboard; retain rows as history."""
    initialize()
    with connection() as db:
        db.execute("""
            UPDATE notifications SET dismissed=1, is_read=1
            WHERE dismissed=0 AND id<=?
        """, (through_id,))
