from pathlib import Path
import json
import yaml
from fastapi import HTTPException, Request
from pydantic import BaseModel
from typing import Optional
from backend import engine_controller
from fastapi import Depends
from backend.auth import router as auth_router, require_admin

from fastapi import FastAPI, Query
from fastapi.middleware.cors import CORSMiddleware

BASE_DIR = Path(__file__).resolve().parent.parent

LOG_DIR = BASE_DIR / "logs"
CONFIG_FILE = BASE_DIR / "config" / "config.yaml"

app = FastAPI(
    title="Intelligent Firewall API",
    description="Network Security Monitoring API",
    version="1.0.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173"
    ],
    allow_methods=["GET", "POST"],
    allow_headers=["*"]
)


def read_jsonl(filename, limit=100):
    path = LOG_DIR / filename

    if not path.exists():
        return []

    from collections import deque

    records = deque(maxlen=limit)

    with path.open("r", encoding="utf-8") as file:
        for line in file:
            try:
                record = json.loads(line)

                if isinstance(record, dict):
                    records.append(record)

            except json.JSONDecodeError:
                continue

    return list(reversed(records))


@app.get("/")
def root():
    return {
        "project": "Intelligent Firewall System",
        "status": "running",
        "version": "1.0.0"
    }


@app.get("/api/health")
def health():
    return {
        "api": "online",
        "firewall_logs": (
            LOG_DIR / "firewall.jsonl"
        ).exists(),
        "alert_logs": (
            LOG_DIR / "alerts.jsonl"
        ).exists(),
        "config_available": CONFIG_FILE.exists()
    }


@app.get("/api/packets", dependencies=[Depends(require_admin)])
def packets(
    limit: int = Query(100, ge=1, le=1000)
):
    records = read_jsonl(
        "firewall.jsonl", limit
    )

    return {
        "count": len(records),
        "packets": records
    }


@app.get("/api/alerts", dependencies=[Depends(require_admin)])
def alerts(
    limit: int = Query(100, ge=1, le=1000)
):
    records = read_jsonl(
        "alerts.jsonl", limit
    )

    return {
        "count": len(records),
        "alerts": records
    }


@app.get("/api/config", dependencies=[Depends(require_admin)])
def configuration():
    if not CONFIG_FILE.exists():
        return {"error": "Config file not found"}

    with CONFIG_FILE.open(
        "r", encoding="utf-8"
    ) as file:
        config = yaml.safe_load(file) or {}

    return {
        "mode": config.get("mode"),
        "dry_run": config.get("dry_run"),
        "default_policy": config.get(
            "default_policy"
        ),
        "ml": config.get("ml", {})
    }

class EngineRequest(BaseModel):
    interface: Optional[str] = None


def validate_control_request(request: Request):
    allowed_origins = {
        "http://localhost:5173",
        "http://127.0.0.1:5173"
    }

    if (
        request.client is None
        or request.client.host not in {
            "127.0.0.1", "::1"
        }
        or request.headers.get("origin") not in allowed_origins
    ):
        raise HTTPException(
            status_code=403,
            detail="Local dashboard access required"
        )


@app.get("/api/engine/status", dependencies=[Depends(require_admin)])
def engine_status():
    return engine_controller.status()


@app.get("/api/engine/interfaces", dependencies=[Depends(require_admin)])
def engine_interfaces():
    try:
        return engine_controller.interfaces()
    except Exception as e:
        raise HTTPException(500, detail=str(e))


@app.post("/api/engine/start",dependencies=[Depends(require_admin)])
def engine_start(data: EngineRequest, request: Request):
    validate_control_request(request)

    try:
        return engine_controller.start(data.interface)
    except Exception as e:
        raise HTTPException(500, detail=str(e))


@app.post("/api/engine/stop",dependencies=[Depends(require_admin)])
def engine_stop(request: Request):
    validate_control_request(request)

    try:
        return engine_controller.stop()
    except Exception as e:
        raise HTTPException(500, detail=str(e))


@app.post("/api/engine/restart",dependencies=[Depends(require_admin)])
def engine_restart(data: EngineRequest, request: Request):
    validate_control_request(request)

    try:
        return engine_controller.restart(data.interface)
    except Exception as e:
        raise HTTPException(500, detail=str(e))


@app.on_event("shutdown")
def shutdown_engine():
    engine_controller.stop()
app.include_router(auth_router)
from backend.manual_block import router as manual_block_router
app.include_router(manual_block_router)
from backend.management import router as management_router
app.include_router(management_router)

from backend.notifications import router as notification_router
app.include_router(notification_router)
