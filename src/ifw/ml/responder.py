
"""ML auto-responder with safe dry-run and timed unblocking."""

import ipaddress
import subprocess
import atexit
import threading
import os

from .alertlog import log_event


NEVER_BLOCK = [
    "127.0.0.0/8",
    "192.168.56.0/24",
    "192.168.29.0/24",
    "8.8.8.8/32",
    "1.1.1.1/32",
    "::1/128",
]

DRY_RUN = os.environ.get("IFW_LIVE_BLOCK") != "1"

BLOCK_SECONDS = 600

_blocked = set()
_timers = {}
_lock = threading.RLock()


def _run(cmd):
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=30
        )

        if result.returncode != 0:
            print(
                f"[ML-BLOCK] command failed: "
                f"{result.stdout} {result.stderr}"
            )
            return False

        return True

    except (OSError, subprocess.TimeoutExpired) as e:
        print(f"[ML-BLOCK] command error: {e}")
        return False


def _protected(ip):
    try:
        address = ipaddress.ip_address(ip)

        if (
            address.is_loopback
            or address.is_multicast
            or address.is_unspecified
            or address.is_link_local
        ):
            return True

        return any(
            address in ipaddress.ip_network(
                network, strict=False
            )
            for network in NEVER_BLOCK
        )

    except ValueError:
        return True


def configure(ml=None, never_block=None):
    global BLOCK_SECONDS

    with _lock:
        if ml and "block_seconds" in ml:
            seconds = int(ml["block_seconds"])

            if seconds <= 0:
                raise ValueError(
                    "block_seconds must be positive"
                )

            BLOCK_SECONDS = seconds

        for network in never_block or []:
            ipaddress.ip_network(network, strict=False)

            if network not in NEVER_BLOCK:
                NEVER_BLOCK.append(network)

    print(
        f"[ML-BLOCK] configured: "
        f"dry_run={DRY_RUN}, "
        f"block_seconds={BLOCK_SECONDS}"
    )


def _delete_rule(ip):
    return _run([
        "netsh",
        "advfirewall",
        "firewall",
        "delete",
        "rule",
        f"name=IFW_ML_{ip}"
    ])


def _expire(ip):
    with _lock:
        if ip not in _blocked:
            return

        if _delete_rule(ip):
            _blocked.discard(ip)
            _timers.pop(ip, None)

            print(f"[ML-BLOCK] auto-unblocked {ip}")

            log_event(
                "auto_unblocked",
                remote_ip=ip
            )

        else:
            log_event(
                "unblock_failed",
                remote_ip=ip
            )

            print(
                f"[ML-BLOCK] unblock failed for {ip}; "
                "retrying in 30 seconds"
            )

            timer = threading.Timer(
                30,
                _expire,
                args=(ip,)
            )

            timer.daemon = True
            _timers[ip] = timer
            timer.start()


def respond(ip, prob):
    try:
        ip = str(ipaddress.ip_address(ip))

    except ValueError:
        log_event(
            "block_skipped_invalid",
            remote_ip=str(ip)
        )
        return

    with _lock:
        if _protected(ip):
            print(
                f"[ML-BLOCK] {ip} protected, "
                f"skip (prob={prob:.2f})"
            )

            log_event(
                "block_skipped_protected",
                remote_ip=ip,
                prob=round(prob, 3)
            )

            return

        if DRY_RUN:
            print(
                f"[ML-BLOCK][DRY-RUN] "
                f"would block {ip} "
                f"(prob={prob:.2f})"
            )

            log_event(
                "would_block_dry_run",
                remote_ip=ip,
                prob=round(prob, 3)
            )

            return

        if ip in _blocked:
            return

        cmd = [
            "netsh",
            "advfirewall",
            "firewall",
            "add",
            "rule",
            f"name=IFW_ML_{ip}",
            "dir=in",
            "action=block",
            f"remoteip={ip}"
        ]

        if not _run(cmd):
            log_event(
                "block_failed",
                remote_ip=ip,
                prob=round(prob, 3)
            )
            return

        _blocked.add(ip)

        timer = threading.Timer(
            BLOCK_SECONDS,
            _expire,
            args=(ip,)
        )

        timer.daemon = True
        _timers[ip] = timer
        timer.start()

        print(
            f"[ML-BLOCK] blocked {ip} "
            f"for {BLOCK_SECONDS}s"
        )

        log_event(
            "blocked",
            remote_ip=ip,
            prob=round(prob, 3),
            seconds=BLOCK_SECONDS
        )


def cleanup_all():
    removed = 0

    with _lock:
        for timer in _timers.values():
            timer.cancel()

        _timers.clear()

        for ip in list(_blocked):
            if _delete_rule(ip):
                _blocked.discard(ip)
                removed += 1

            else:
                log_event(
                    "cleanup_failed",
                    remote_ip=ip
                )

    if removed:
        print(
            f"[ML-BLOCK] cleanup: "
            f"removed {removed} rule(s)"
        )

        log_event(
            "cleanup_unblocked",
            count=removed
        )

    return removed


atexit.register(cleanup_all)
