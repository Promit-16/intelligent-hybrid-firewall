
"""Applies BLOCK decisions through the host OS firewall.

Linux -> iptables/ip6tables
Windows -> netsh advfirewall

dry_run=True never modifies firewall rules.
"""

from __future__ import annotations

import ipaddress
import platform
import subprocess
import threading


TAG = "IFW"


class Enforcer:

    def __init__(
        self,
        dry_run: bool = True,
        logger=None
    ):
        self.dry_run = dry_run
        self.log = logger
        self.os = platform.system()
        self.blocked: set[str] = set()
        self._lock = threading.RLock()

    def _run(self, cmd: list[str]) -> bool:

        if self.log:
            prefix = "[DRY-RUN] " if self.dry_run else ""

            self.log.info(
                f"{prefix}exec: {' '.join(cmd)}"
            )

        if self.dry_run:
            return True

        try:
            subprocess.run(
                cmd,
                check=True,
                capture_output=True,
                text=True,
                timeout=30
            )

            return True

        except (
            subprocess.CalledProcessError,
            subprocess.TimeoutExpired,
            OSError
        ) as e:

            if self.log:
                self.log.error(
                    f"command failed: {e}"
                )

            return False

    def _cmds(
        self,
        ip: str,
        add: bool
    ) -> list[list[str]]:

        address = ipaddress.ip_address(ip)

        if self.os == "Linux":

            tool = (
                "ip6tables"
                if address.version == 6
                else "iptables"
            )

            flag = "-I" if add else "-D"

            return [[
                tool,
                flag,
                "INPUT",
                "-s",
                ip,
                "-m",
                "comment",
                "--comment",
                TAG,
                "-j",
                "DROP"
            ]]

        if self.os == "Windows":

            name = f"{TAG}-block-{ip}"

            if add:
                return [[
                    "netsh",
                    "advfirewall",
                    "firewall",
                    "add",
                    "rule",
                    f"name={name}",
                    "dir=in",
                    "action=block",
                    f"remoteip={ip}"
                ]]

            return [[
                "netsh",
                "advfirewall",
                "firewall",
                "delete",
                "rule",
                f"name={name}"
            ]]

        raise RuntimeError(
            f"unsupported OS: {self.os}"
        )

    def block(self, ip: str) -> bool:

        address = ipaddress.ip_address(ip)
        ip = str(address)

        if (
            address.is_loopback
            or address.is_multicast
            or address.is_unspecified
            or address.is_link_local
        ):
            return False

        with self._lock:

            if ip in self.blocked:
                return False

            ok = all(
                self._run(cmd)
                for cmd in self._cmds(ip, add=True)
            )

            if ok and not self.dry_run:
                self.blocked.add(ip)

            return ok

    def unblock(self, ip: str) -> bool:

        ip = str(ipaddress.ip_address(ip))

        with self._lock:

            if ip not in self.blocked:
                return False

            ok = all(
                self._run(cmd)
                for cmd in self._cmds(ip, add=False)
            )

            if ok:
                self.blocked.discard(ip)

            return ok

    def cleanup(self) -> None:

        with self._lock:

            for ip in list(self.blocked):
                self.unblock(ip)
