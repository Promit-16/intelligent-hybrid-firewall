"""Pipeline: Packet -> RuleEngine -> (Phase 2: ML) -> Decision -> Enforcer + log."""
from __future__ import annotations
import ipaddress
from collections import Counter
from .models import Packet, Decision
from .logger import event


class FirewallEngine:
    def __init__(self, rules, enforcer, log, mode="monitor", never_block=None):
        self.rules, self.enforcer, self.log, self.mode = rules, enforcer, log, mode
        self.never_block = [ipaddress.ip_network(n, strict=False) for n in (never_block or [])]
        self.stats = Counter()

    def _protected(self, ip: str) -> bool:
        a = ipaddress.ip_address(ip)
        return a.is_loopback or a.is_multicast or any(a in n for n in self.never_block)

    def handle(self, p: Packet) -> Decision:
        d = self.rules.evaluate(p)          # Phase 2 hook: combine with ML score here
        self.stats[d.action] += 1
        event(self.log, ts=p.timestamp, src=p.src_ip, dst=p.dst_ip, proto=p.protocol,
              sport=p.src_port, dport=p.dst_port, len=p.length, flags=p.tcp_flags,
              dir=p.direction, action=d.action, rule=d.rule)
        if d.action == "block":
            remote = p.src_ip if p.direction == "in" else p.dst_ip
            if self._protected(remote):
                self.log.warning(f"not blocking protected address {remote} (rule {d.rule})")
            elif self.mode == "enforce":
                self.enforcer.block(remote)
        return d
