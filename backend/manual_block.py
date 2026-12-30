
import os
import ipaddress
import sqlite3
import time
import threading
import yaml

from pathlib import Path
from contextlib import contextmanager

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from typing import Literal

from backend.auth import require_admin
from backend import manual_enforcer as enforcer


BASE_DIR = Path(__file__).resolve().parent.parent
DB_FILE = BASE_DIR / "data" / "blocks.db"
CONFIG_FILE = BASE_DIR / "config" / "config.yaml"

router = APIRouter(
    prefix="/api/manual-blocks",
    tags=["Manual IP Management"],
    dependencies=[Depends(require_admin)]
)

_lock = threading.RLock()
_stop = threading.Event()
_worker = None

LAB_NETWORKS = [
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
]


@contextmanager
def database():
    DB_FILE.parent.mkdir(parents=True, exist_ok=True)

    conn = sqlite3.connect(DB_FILE, timeout=10)
    conn.row_factory = sqlite3.Row

    try:
        with conn:
            yield conn
    finally:
        conn.close()


def initialize():
    with database() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS manual_blocks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip TEXT NOT NULL,
                reason TEXT NOT NULL,
                created_at REAL NOT NULL,
                expires_at REAL,
                status TEXT NOT NULL,
                created_by TEXT NOT NULL,
                ended_at REAL,
                ended_by TEXT
            )
        """)

        columns = {
            row["name"]
            for row in conn.execute(
                "PRAGMA table_info(manual_blocks)"
            )
        }

        migrations = {
            "mode": "TEXT NOT NULL DEFAULT 'simulation'",
            "rule_name": "TEXT",
            "last_error": "TEXT",
        }

        for name, definition in migrations.items():
            if name not in columns:
                conn.execute(
                    f"ALTER TABLE manual_blocks "
                    f"ADD COLUMN {name} {definition}"
                )

        conn.execute("""
            CREATE UNIQUE INDEX IF NOT EXISTS
            unique_active_block
            ON manual_blocks(ip)
            WHERE status = 'active'
        """)


def actual_enabled():
    return (
        os.environ.get("IFW_MANUAL_LIVE") == "1"
        and enforcer.is_admin()
    )


def validate_ip(value, mode):
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError:
        raise HTTPException(400, "Invalid IP address")

    if address.version == 6 and address.ipv4_mapped:
        address = address.ipv4_mapped

    in_lab = any(
        address in network
        for network in LAB_NETWORKS
    )

    if (
        address.is_loopback
        or address.is_multicast
        or address.is_unspecified
        or address.is_link_local
        or (not address.is_global and not in_lab)
    ):
        raise HTTPException(
            400, "Protected or unsupported IP address"
        )

    with CONFIG_FILE.open("r", encoding="utf-8") as file:
        config = yaml.safe_load(file) or {}

    protected = config.get("never_block", []) + [
        "8.8.8.8/32",
        "1.1.1.1/32"
    ]

    for network in protected:
        if address in ipaddress.ip_network(
            network, strict=False
        ):
            raise HTTPException(
                400, "This IP address is protected"
            )

    if mode == "actual":
        if not actual_enabled():
            raise HTTPException(
                403,
                "Actual lab enforcement is not enabled"
            )

        if not in_lab:
            raise HTTPException(
                400,
                "Actual blocking is restricted to lab IP addresses"
            )

    return str(address)


def finish(block_id, status, user):
    with database() as conn:
        conn.execute("""
            UPDATE manual_blocks
            SET status = ?,
                ended_at = ?,
                ended_by = ?,
                last_error = NULL
            WHERE id = ?
        """, (status, time.time(), user, block_id))


def save_error(block_id, error):
    with database() as conn:
        conn.execute("""
            UPDATE manual_blocks
            SET last_error = ?
            WHERE id = ?
        """, (str(error), block_id))


def expire_simulations():
    with database() as conn:
        conn.execute("""
            UPDATE manual_blocks
            SET status = 'expired',
                ended_at = ?,
                ended_by = 'system'
            WHERE status = 'active'
              AND mode = 'simulation'
              AND expires_at IS NOT NULL
              AND expires_at <= ?
        """, (time.time(), time.time()))


def reconcile():
    with _lock:
        expire_simulations()

        with database() as conn:
            records = conn.execute("""
                SELECT * FROM manual_blocks
                WHERE mode = 'actual'
                AND status IN (
                    'active',
                    'pending',
                    'expiring',
                    'unblocking'
                )
            """).fetchall()

        for row in records:
            try:
                name = row["rule_name"]

                # Recover interrupted creation.
                if row["status"] == "pending":
                    enforcer.remove_block(
                        name, dry_run=False
                    )

                    finish(row["id"], "failed", "system")
                    continue

                expired = (
                    row["expires_at"] is not None
                    and row["expires_at"] <= time.time()
                )

                if (
                    expired
                    or row["status"] in (
                        "expiring", "unblocking"
                    )
                ):
                    enforcer.remove_block(
                        name, dry_run=False
                    )

                    manual = row["status"] == "unblocking"

                    finish(
                        row["id"],
                        "unblocked" if manual else "expired",
                        row["ended_by"] if manual else "system"
                    )

                elif not enforcer.rule_exists(name):
                    finish(
                        row["id"], "missing", "system"
                    )

                else:
                    with database() as conn:
                        conn.execute("""
                            UPDATE manual_blocks
                            SET last_error = NULL
                            WHERE id = ?
                        """, (row["id"],))

            except Exception as error:
                save_error(row["id"], error)


def background_worker():
    while not _stop.is_set():
        try:
            reconcile()
        except Exception as error:
            print("[MANUAL-BLOCK]", error)

        _stop.wait(5)


@router.on_event("startup")
def start_worker():
    global _worker

    _stop.clear()

    _worker = threading.Thread(
        target=background_worker,
        daemon=True
    )

    _worker.start()


@router.on_event("shutdown")
def stop_worker():
    _stop.set()

    if _worker is not None:
        _worker.join(timeout=5)


class BlockRequest(BaseModel):
    ip: str = Field(min_length=1, max_length=64)

    reason: str = Field(
        default="Manual security response",
        max_length=250
    )

    duration: int = Field(
        default=600, ge=0, le=86400
    )

    mode: Literal["simulation", "actual"] = "simulation"

    confirm: bool = False


@router.get("")
def list_blocks():
    with _lock:
        expire_simulations()

        with database() as conn:
            records = conn.execute("""
                SELECT * FROM manual_blocks
                ORDER BY id DESC
                LIMIT 1000
            """).fetchall()

            simulated = conn.execute("""
                SELECT COUNT(*) FROM manual_blocks
                WHERE status = 'active'
                AND mode = 'simulation'
            """).fetchone()[0]

            actual = conn.execute("""
                SELECT COUNT(*) FROM manual_blocks
                WHERE status = 'active'
                AND mode = 'actual'
                AND last_error IS NULL
            """).fetchone()[0]

    return {
        "actual_enabled": actual_enabled(),
        "simulated_count": simulated,
        "actual_count": actual,
        "active_count": simulated + actual,
        "blocks": [dict(row) for row in records]
    }


@router.post("/block")
def block_ip(
    data: BlockRequest,
    admin=Depends(require_admin)
):
    ip = validate_ip(data.ip, data.mode)

    if data.mode == "actual" and not data.confirm:
        raise HTTPException(
            400, "Actual blocking confirmation required"
        )

    with _lock:
        expire_simulations()

        now = time.time()

        expires = (
            now + data.duration
            if data.duration > 0
            else None
        )

        rule_name = (
            enforcer.new_rule_name()
            if data.mode == "actual"
            else None
        )

        initial_status = (
            "pending"
            if data.mode == "actual"
            else "active"
        )

        with database() as conn:
            existing = conn.execute("""
                SELECT id FROM manual_blocks
                WHERE ip = ?
                AND status IN (
                    'active',
                    'pending',
                    'expiring',
                    'unblocking'
                )
            """, (ip,)).fetchone()

            if existing:
                raise HTTPException(
                    409, "IP already has an active or pending block"
                )

            result = conn.execute("""
                INSERT INTO manual_blocks (
                    ip, reason, created_at,
                    expires_at, status, created_by,
                    mode, rule_name
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                ip,
                data.reason.strip(),
                now,
                expires,
                initial_status,
                admin["username"],
                data.mode,
                rule_name
            ))

            block_id = result.lastrowid

        if data.mode == "actual":
            try:
                enforcer.add_block(
                    ip,
                    rule_name,
                    dry_run=False
                )

                with database() as conn:
                    conn.execute("""
                        UPDATE manual_blocks
                        SET status = 'active'
                        WHERE id = ?
                    """, (block_id,))

            except Exception as error:
                save_error(block_id, error)

                raise HTTPException(
                    500,
                    "Actual block failed. Recovery will be attempted."
                )

        return {
            "message": (
                f"Actual lab block created for {ip}"
                if data.mode == "actual"
                else f"Simulated block created for {ip}"
            ),
            "mode": data.mode,
            "id": block_id
        }


@router.post("/{block_id}/unblock")
def unblock_ip(
    block_id: int,
    admin=Depends(require_admin)
):
    with _lock:
        expire_simulations()

        with database() as conn:
            row = conn.execute("""
                SELECT * FROM manual_blocks
                WHERE id = ?
                AND status IN (
                    'active',
                    'pending',
                    'expiring',
                    'unblocking'
                )
            """, (block_id,)).fetchone()

            if row is None:
                raise HTTPException(
                    404, "Active block not found"
                )

            if row["mode"] == "actual":
                conn.execute("""
                    UPDATE manual_blocks
                    SET status = 'unblocking',
                        ended_by = ?
                    WHERE id = ?
                """, (admin["username"], block_id))

        if row["mode"] == "actual":
            try:
                enforcer.remove_block(
                    row["rule_name"],
                    dry_run=False
                )
            except Exception as error:
                save_error(block_id, error)

                raise HTTPException(
                    500,
                    "Unblock failed. Recovery will be attempted."
                )

        finish(
            block_id,
            "unblocked",
            admin["username"]
        )

    return {
        "message": "IP block removed successfully"
    }


initialize()
