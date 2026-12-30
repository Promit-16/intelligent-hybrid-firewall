import hashlib
import hmac
import secrets
import re
import sqlite3
import time
import threading

from pathlib import Path
from getpass import getpass
from typing import Literal
from contextlib import contextmanager

from fastapi import APIRouter, HTTPException, Depends, Request
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel, Field


BASE_DIR = Path(__file__).resolve().parent.parent
DB_FILE = BASE_DIR / "data" / "auth.db"

ITERATIONS = 600_000
SESSION_SECONDS = 8 * 60 * 60

router = APIRouter(prefix="/api/auth", tags=["Authentication"])
security = HTTPBearer(auto_error=False)

_lock = threading.RLock()
_attempts = {}
_setup_code = None

# The web bootstrap is only for the single-host local prototype.
_SETUP_ORIGINS = {
    "http://localhost:5173",
    "http://127.0.0.1:5173",
}
_SETUP_HOSTS = {
    "localhost:8000", "127.0.0.1:8000",
    "localhost:5173", "127.0.0.1:5173",
}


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
            CREATE TABLE IF NOT EXISTS admins (
                username TEXT PRIMARY KEY,
                password_hash TEXT NOT NULL,
                salt TEXT NOT NULL
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS sessions (
                token_hash TEXT PRIMARY KEY,
                username TEXT NOT NULL,
                expires_at REAL NOT NULL
            )
        """)


def hash_password(password, salt):
    return hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        bytes.fromhex(salt),
        ITERATIONS
    ).hex()


def hash_token(token):
    return hashlib.sha256(
        token.encode("utf-8")
    ).hexdigest()


def create_admin():
    initialize()

    username = input("Admin username: ").strip().lower()

    if not username or len(username) > 64:
        raise ValueError("Invalid username")

    password = getpass("Admin password: ")
    confirm = getpass("Confirm password: ")

    if len(password) < 12:
        raise ValueError(
            "Password must contain at least 12 characters"
        )

    if password != confirm:
        raise ValueError("Passwords do not match")

    salt = secrets.token_hex(32)
    password_hash = hash_password(password, salt)

    with database() as conn:
        existing = conn.execute(
            "SELECT username FROM admins WHERE username = ?",
            (username,)
        ).fetchone()

        if existing:
            raise ValueError("Admin already exists")

        conn.execute(
            """
            INSERT INTO admins
            (username, password_hash, salt)
            VALUES (?, ?, ?)
            """,
            (username, password_hash, salt)
        )

    print("Admin account created successfully.")


def _has_admin(conn):
    return conn.execute("SELECT 1 FROM admins LIMIT 1").fetchone() is not None


def _require_local_setup(request: Request, *, write=False):
    origin = request.headers.get("origin")
    host = request.headers.get("host", "").lower()
    if (
        request.client is None
        or request.client.host not in ("127.0.0.1", "::1")
        or host not in _SETUP_HOSTS
        or (write and origin not in _SETUP_ORIGINS)
        or (origin is not None and origin not in _SETUP_ORIGINS)
    ):
        raise HTTPException(
            status_code=403,
            detail="Administrator setup is only available from the local dashboard."
        )


@router.on_event("startup")
def prepare_browser_setup():
    """Create a one-time setup code only when no administrator exists."""
    global _setup_code
    with _lock:
        with database() as conn:
            has_admin = _has_admin(conn)
        _setup_code = None if has_admin else secrets.token_urlsafe(18)
        if _setup_code:
            print(
                "[IFW Setup] First administrator setup code: " + _setup_code,
                flush=True
            )
            print(
                "[IFW Setup] Enter this code in the local dashboard Register form.",
                flush=True
            )


@router.get("/setup-status")
def setup_status(request: Request):
    _require_local_setup(request)
    with database() as conn:
        has_admin = _has_admin(conn)
    mode = "admin_approval" if has_admin else (
        "first_admin" if _setup_code is not None else "unavailable"
    )
    return {"registration_available": mode != "unavailable", "mode": mode}


class RegisterRequest(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=12, max_length=256)
    confirm_password: str = Field(min_length=12, max_length=256)
    mode: Literal["first_admin", "admin_approval"] = "first_admin"
    setup_code: str | None = Field(default=None, max_length=128)
    approver_username: str | None = Field(default=None, max_length=64)
    approver_password: str | None = Field(default=None, max_length=256)


def _reserve_auth_attempt(now):
    # Shared with login: a second endpoint must not bypass the login limit.
    with _lock:
        attempts = [t for t in _attempts.get("local", []) if now - t < 300]
        _attempts["local"] = attempts
        if len(attempts) >= 5:
            raise HTTPException(429, "Too many attempts. Try again in 5 minutes.")
        attempts.append(now)


def _clear_auth_attempts():
    with _lock:
        _attempts.pop("local", None)


def _check_password(conn, username, password):
    admin = conn.execute(
        "SELECT * FROM admins WHERE username = ?", (username,)
    ).fetchone()
    salt = admin["salt"] if admin else "00" * 32
    calculated = hash_password(password, salt)
    valid = admin is not None and hmac.compare_digest(
        calculated, admin["password_hash"]
    )
    return admin if valid else None


@router.post("/register", status_code=201)
def register(data: RegisterRequest, request: Request):
    global _setup_code
    _require_local_setup(request, write=True)

    username = data.username.strip().lower()
    if not re.fullmatch(r"[a-z0-9_.-]{1,64}", username):
        raise HTTPException(
            400, "Use only letters, numbers, underscores, dots or hyphens in the username."
        )
    if data.password != data.confirm_password:
        raise HTTPException(400, "Passwords do not match.")

    with database() as conn:
        has_admin = _has_admin(conn)

    if has_admin != (data.mode == "admin_approval"):
        raise HTTPException(409, "Registration mode changed. Refresh and try again.")

    approver = None
    if has_admin:
        approver_name = (data.approver_username or "").strip().lower()
        if not approver_name or not data.approver_password:
            raise HTTPException(403, "Existing administrator approval is required.")
        _reserve_auth_attempt(time.time())
        with database() as conn:
            approver = _check_password(conn, approver_name, data.approver_password)
        if approver is None:
            raise HTTPException(403, "Administrator approval failed.")
        _clear_auth_attempts()
    else:
        code = _setup_code
        if code is None:
            raise HTTPException(409, "Setup is unavailable. Restart the backend.")
        if not hmac.compare_digest(
            code.encode("utf-8"), (data.setup_code or "").strip().encode("utf-8")
        ):
            raise HTTPException(403, "Invalid setup code. Check the backend console.")

    salt = secrets.token_hex(32)
    password_hash = hash_password(data.password, salt)

    # Serialize authorization recheck, uniqueness check and insertion.
    with database() as conn:
        conn.execute("BEGIN IMMEDIATE")
        if _has_admin(conn) != has_admin:
            raise HTTPException(409, "Registration mode changed. Refresh and try again.")
        if approver is not None:
            current = conn.execute(
                "SELECT password_hash, salt FROM admins WHERE username = ?",
                (approver["username"],)
            ).fetchone()
            if (
                current is None
                or not hmac.compare_digest(current["password_hash"], approver["password_hash"])
                or current["salt"] != approver["salt"]
            ):
                raise HTTPException(403, "Administrator approval expired. Try again.")
        if conn.execute(
            "SELECT 1 FROM admins WHERE username = ?", (username,)
        ).fetchone():
            raise HTTPException(409, "Username already exists.")
        conn.execute(
            """INSERT INTO admins (username, password_hash, salt)
               VALUES (?, ?, ?)""",
            (username, password_hash, salt)
        )

    with _lock:
        _setup_code = None

    # Registration never issues a session. The new user must sign in.
    return {"username": username, "message": "Administrator created. Please sign in."}


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


@router.post("/login")
def login(data: LoginRequest):
    username = data.username.strip().lower()
    now = time.time()

    _reserve_auth_attempt(now)

    with database() as conn:
        admin = _check_password(conn, username, data.password)
        if admin is None:
            raise HTTPException(
                status_code=401,
                detail="Invalid username or password"
            )

        token = secrets.token_urlsafe(48)
        expires = now + SESSION_SECONDS

        conn.execute(
            "DELETE FROM sessions WHERE expires_at <= ?",
            (now,)
        )

        conn.execute(
            """
            INSERT INTO sessions
            (token_hash, username, expires_at)
            VALUES (?, ?, ?)
            """,
            (hash_token(token), username, expires)
        )

    _clear_auth_attempts()

    return {
        "access_token": token,
        "token_type": "bearer",
        "username": username,
        "expires_in": SESSION_SECONDS
    }


def require_admin(
    credentials: HTTPAuthorizationCredentials = Depends(security)
):
    if credentials is None:
        raise HTTPException(
            status_code=401,
            detail="Authentication required"
        )

    token_hash = hash_token(credentials.credentials)

    with database() as conn:
        session = conn.execute(
            """
            SELECT sessions.username
            FROM sessions
            JOIN admins
            ON admins.username = sessions.username
            WHERE token_hash = ?
            AND expires_at > ?
            """,
            (token_hash, time.time())
        ).fetchone()

    if session is None:
        raise HTTPException(
            status_code=401,
            detail="Invalid or expired session"
        )

    return {
        "username": session["username"],
        "token_hash": token_hash
    }


@router.get("/me")
def current_admin(admin=Depends(require_admin)):
    return {
        "authenticated": True,
        "username": admin["username"]
    }


@router.post("/logout")
def logout(admin=Depends(require_admin)):
    with database() as conn:
        conn.execute(
            "DELETE FROM sessions WHERE token_hash = ?",
            (admin["token_hash"],)
        )

    return {"message": "Logged out successfully"}


initialize()


if __name__ == "__main__":
    create_admin()
