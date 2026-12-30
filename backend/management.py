
import os
import hashlib
import tempfile
from datetime import datetime
from pathlib import Path
from typing import Literal

import yaml

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from backend.auth import require_admin
from backend import engine_controller
from ifw.rules import Rule


BASE_DIR = Path(__file__).resolve().parent.parent

CONFIG_FILE = BASE_DIR / "config" / "config.yaml"
RULES_FILE = BASE_DIR / "config" / "rules.yaml"
BACKUP_DIR = BASE_DIR / "config" / "backups"

router = APIRouter(
    prefix="/api/manage",
    tags=["Firewall Management"],
    dependencies=[Depends(require_admin)]
)


def read_yaml(path):
    try:
        raw = path.read_bytes()
        data = yaml.safe_load(raw) or {}

        if not isinstance(data, dict):
            raise ValueError("Expected a YAML mapping")

        revision = hashlib.sha256(raw).hexdigest()

        return data, revision

    except Exception as error:
        raise HTTPException(
            500, f"Configuration read failed: {error}"
        )


def write_yaml(path, data, expected_revision):
    _, current_revision = read_yaml(path)

    if current_revision != expected_revision:
        raise HTTPException(
            409,
            "File has changed. Reload settings before saving."
        )

    BACKUP_DIR.mkdir(parents=True, exist_ok=True)

    stamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")

    backup = BACKUP_DIR / f"{path.stem}_{stamp}.yaml"

    backup.write_bytes(path.read_bytes())

    temp_path = None

    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=path.parent,
            delete=False
        ) as temp:

            temp_path = Path(temp.name)

            yaml.safe_dump(
                data,
                temp,
                sort_keys=False,
                allow_unicode=False
            )

        os.replace(temp_path, path)

    finally:
        if temp_path and temp_path.exists():
            temp_path.unlink()

    return backup.name


def ensure_editable():
    config, _ = read_yaml(CONFIG_FILE)

    if (
        config.get("mode") != "monitor"
        or config.get("dry_run") is not True
    ):
        raise HTTPException(
            403,
            "Editing requires monitor mode and dry-run enabled."
        )

    if engine_controller.status()["running"]:
        raise HTTPException(
            409,
            "Stop the firewall engine before saving changes."
        )

    rules_path = (
        BASE_DIR / config.get("rules_file", "config/rules.yaml")
    ).resolve()

    if rules_path != RULES_FILE.resolve():
        raise HTTPException(
            409,
            "Unexpected firewall rules file configuration."
        )


# ---------- Firewall rule schema ----------

class RuleInput(BaseModel):
    name: str = Field(
        min_length=1,
        max_length=64,
        pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]*$"
    )

    priority: int = Field(
        default=100,
        ge=1,
        le=10000
    )

    action: Literal["allow", "block", "log"]

    direction: Literal["any", "in", "out"] = "any"

    protocol: Literal[
        "any", "tcp", "udp", "icmp"
    ] = "any"

    src_ip: str | list[str] | None = None
    dst_ip: str | list[str] | None = None

    src_port: int | str | list[int | str] | None = None
    dst_port: int | str | list[int | str] | None = None


class RulesRequest(BaseModel):
    revision: str

    rules: list[RuleInput] = Field(
        max_length=200
    )


@router.get("/rules")
def get_rules():
    with engine_controller._lock:
        data, revision = read_yaml(RULES_FILE)

        return {
            "revision": revision,
            "rules": data.get("rules", [])
        }


@router.post("/rules")
def save_rules(data: RulesRequest):

    with engine_controller._lock:
        ensure_editable()

        old_data, _ = read_yaml(RULES_FILE)

        rules = [
            rule.model_dump(exclude_none=True)
            for rule in data.rules
        ]

        names = [
            rule["name"].lower()
            for rule in rules
        ]

        if len(names) != len(set(names)):
            raise HTTPException(
                400, "Duplicate rule names are not allowed."
            )

        try:
            for rule in rules:
                Rule.from_dict(rule)

        except Exception as error:
            raise HTTPException(
                400, f"Invalid firewall rule: {error}"
            )

        # Preserve the existing loopback safeguard.
        for old_rule in old_data.get("rules", []):

            if old_rule.get("name") == "allow-loopback":

                previous = RuleInput(
                    **old_rule
                ).model_dump(exclude_none=True)

                current = next(
                    (
                        rule for rule in rules
                        if rule["name"] == "allow-loopback"
                    ),
                    None
                )

                if current != previous:
                    raise HTTPException(
                        400,
                        "The allow-loopback rule is protected."
                    )

        old_data["rules"] = rules

        backup = write_yaml(
            RULES_FILE,
            old_data,
            data.revision
        )

        _, revision = read_yaml(RULES_FILE)

        return {
            "message": "Firewall rules saved successfully.",
            "revision": revision,
            "backup": backup,
            "rules": rules
        }


# ---------- Editable ML settings ----------

class SettingsValues(BaseModel):

    threshold: float = Field(
        ge=0.5, le=1.0
    )

    min_packets: int = Field(
        ge=1, le=1000
    )

    slow_window: float = Field(
        ge=10, le=3600
    )

    slow_ports: int = Field(
        ge=2, le=65536
    )

    block_seconds: int = Field(
        ge=10, le=86400
    )

    cooldown: float = Field(
        ge=1, le=3600
    )

    syn_window: float = Field(
        ge=1, le=60
    )

    syn_threshold: int = Field(
        ge=5, le=100000
    )

    syn_ratio: float = Field(
        ge=0.1, le=1.0
    )

    udp_window: float = Field(
        ge=1, le=3600
    )

    udp_ports: int = Field(
        ge=2, le=65536
    )

    udp_solicit_ttl: float = Field(
        ge=1, le=3600
    )

    rate_cooldown: float = Field(
        ge=1, le=3600
    )


class SettingsRequest(BaseModel):
    revision: str
    values: SettingsValues


def settings_response(config, revision):

    ml = config.get("ml", {})
    rate = ml.get("rate", {})

    return {
        "revision": revision,

        "mode": config.get("mode"),
        "dry_run": config.get("dry_run"),
        "default_policy": config.get("default_policy"),
        "never_block": config.get("never_block", []),
        "window": ml.get("window", 5),

        "values": {
            "threshold": ml.get("threshold", 0.8),
            "min_packets": ml.get("min_packets", 3),
            "slow_window": ml.get("slow_window", 600),
            "slow_ports": ml.get("slow_ports", 8),
            "block_seconds": ml.get("block_seconds", 600),
            "cooldown": ml.get("cooldown", 30),
            "syn_window": rate.get("syn_window", 5),
            "syn_threshold": rate.get("syn_threshold", 50),
            "syn_ratio": rate.get("syn_ratio", 0.8),
            "udp_window": rate.get("udp_window", 60),
            "udp_ports": rate.get("udp_ports", 10),
            "udp_solicit_ttl": rate.get("udp_solicit_ttl", 120),
            "rate_cooldown": rate.get("cooldown", 60)
        }
    }


@router.get("/settings")
def get_settings():

    with engine_controller._lock:
        config, revision = read_yaml(CONFIG_FILE)

        return settings_response(
            config,
            revision
        )


@router.post("/settings")
def save_settings(data: SettingsRequest):

    with engine_controller._lock:
        ensure_editable()

        config, _ = read_yaml(CONFIG_FILE)

        ml = config.setdefault("ml", {})
        rate = ml.setdefault("rate", {})

        values = data.values.model_dump()

        for key in [
            "threshold",
            "min_packets",
            "slow_window",
            "slow_ports",
            "block_seconds",
            "cooldown"
        ]:
            ml[key] = values[key]

        for key in [
            "syn_window",
            "syn_threshold",
            "syn_ratio",
            "udp_window",
            "udp_ports",
            "udp_solicit_ttl"
        ]:
            rate[key] = values[key]

        rate["cooldown"] = values["rate_cooldown"]

        backup = write_yaml(
            CONFIG_FILE,
            config,
            data.revision
        )

        _, revision = read_yaml(CONFIG_FILE)

        response = settings_response(
            config,
            revision
        )

        response["message"] = "Settings saved successfully."
        response["backup"] = backup

        return response
