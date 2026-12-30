
import ctypes
import ipaddress
import platform
import subprocess
import uuid
import yaml

from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent.parent
CONFIG_FILE = BASE_DIR / "config" / "config.yaml"

PREFIX = "IFW_MANUAL_"

# Actual enforcement restricted to documentation IPs
# during local prototype testing.
LAB_NETWORKS = [
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
]


def is_admin():
    if platform.system() != "Windows":
        return False

    return bool(ctypes.windll.shell32.IsUserAnAdmin())


def run_powershell(script):
    result = subprocess.run(
        [
            "powershell.exe",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "$ErrorActionPreference = 'Stop'; " + script
        ],
        capture_output=True,
        text=True,
        timeout=30
    )

    if result.returncode != 0:
        raise RuntimeError(
            result.stderr.strip()
            or "Windows Firewall command failed"
        )

    return result.stdout.strip()


def validate_lab_ip(ip):
    address = ipaddress.ip_address(ip)

    if not any(address in net for net in LAB_NETWORKS):
        raise ValueError(
            "Actual blocking is restricted to lab IP addresses"
        )

    with CONFIG_FILE.open("r", encoding="utf-8") as file:
        config = yaml.safe_load(file) or {}

    for network in config.get("never_block", []):
        if address in ipaddress.ip_network(
            network, strict=False
        ):
            raise ValueError("Protected IP address")

    return str(address)


def validate_rule_name(name):
    if not name.startswith(PREFIX):
        raise ValueError("Invalid manual rule name")

    identifier = name[len(PREFIX):]

    if uuid.UUID(identifier).hex != identifier:
        raise ValueError("Invalid rule identifier")

    return name


def new_rule_name():
    return PREFIX + uuid.uuid4().hex


def rule_exists(name):
    name = validate_rule_name(name)

    output = run_powershell(
        f"$rule = Get-NetFirewallRule "
        f"-Name '{name}' "
        f"-ErrorAction SilentlyContinue; "
        f"if ($rule) {{ 'EXISTS' }} "
        f"else {{ 'ABSENT' }}"
    )

    return output == "EXISTS"


def add_block(ip, name, dry_run=True):
    ip = validate_lab_ip(ip)
    name = validate_rule_name(name)

    if dry_run:
        return {
            "success": True,
            "simulated": True,
            "rule_name": name,
            "ip": ip
        }

    if not is_admin():
        raise PermissionError(
            "Administrator privileges required"
        )

    if rule_exists(name):
        raise RuntimeError("Firewall rule already exists")

    run_powershell(
        f"New-NetFirewallRule "
        f"-Name '{name}' "
        f"-DisplayName '{name}' "
        f"-Direction Inbound "
        f"-Action Block "
        f"-RemoteAddress '{ip}' "
        f"-Profile Any "
        f"-Enabled True | Out-Null"
    )

    if not rule_exists(name):
        raise RuntimeError(
            "Firewall rule verification failed"
        )

    return {
        "success": True,
        "simulated": False,
        "rule_name": name,
        "ip": ip
    }


def remove_block(name, dry_run=True):
    name = validate_rule_name(name)

    if dry_run:
        return {
            "success": True,
            "simulated": True
        }

    if not is_admin():
        raise PermissionError(
            "Administrator privileges required"
        )

    if rule_exists(name):
        run_powershell(
            f"Remove-NetFirewallRule -Name '{name}'"
        )

    if rule_exists(name):
        raise RuntimeError(
            "Firewall rule removal verification failed"
        )

    return {
        "success": True,
        "simulated": False
    }
