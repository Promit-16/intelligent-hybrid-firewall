"""Rule-based detection engine (first-match-wins, priority ordered)."""
from __future__ import annotations
import ipaddress
from dataclasses import dataclass, field
from pathlib import Path
import yaml
from .models import Packet, Decision

ACTIONS = {"allow", "block", "log"}
PROTOCOLS = {"any", "tcp", "udp", "icmp"}
DIRECTIONS = {"any", "in", "out"}


def parse_ports(spec) -> list[tuple[int, int]] | None:
    if spec is None or spec == "any":
        return None
    if isinstance(spec, (int, str)):
        spec = [p.strip() for p in str(spec).split(",")]
    out = []
    for item in spec:
        s = str(item)
        lo, hi = (s.split("-", 1) if "-" in s else (s, s))
        lo, hi = int(lo), int(hi)
        if not 0 <= lo <= hi <= 65535:
            raise ValueError(f"invalid port spec: {item}")
        out.append((lo, hi))
    return out


def parse_nets(spec):
    if spec is None or spec == "any":
        return None
    if isinstance(spec, str):
        spec = [spec]
    return [ipaddress.ip_network(s, strict=False) for s in spec]


def _in_ports(port, ranges) -> bool:
    return ranges is None or (port is not None and any(lo <= port <= hi for lo, hi in ranges))


def _in_nets(ip, nets) -> bool:
    if nets is None:
        return True
    addr = ipaddress.ip_address(ip)
    return any(addr in n for n in nets)


@dataclass
class Rule:
    name: str
    action: str
    priority: int = 100
    direction: str = "any"
    protocol: str = "any"
    src_ip: list = field(default=None)
    dst_ip: list = field(default=None)
    src_port: list = field(default=None)
    dst_port: list = field(default=None)

    @classmethod
    def from_dict(cls, d: dict) -> "Rule":
        action = d.get("action")
        if action not in ACTIONS:
            raise ValueError(f"rule '{d.get('name')}': action must be one of {ACTIONS}")
        proto = d.get("protocol", "any")
        direction = d.get("direction", "any")
        if proto not in PROTOCOLS:
            raise ValueError(f"rule '{d.get('name')}': bad protocol {proto}")
        if direction not in DIRECTIONS:
            raise ValueError(f"rule '{d.get('name')}': bad direction {direction}")
        return cls(
            name=d["name"], action=action, priority=int(d.get("priority", 100)),
            direction=direction, protocol=proto,
            src_ip=parse_nets(d.get("src_ip")), dst_ip=parse_nets(d.get("dst_ip")),
            src_port=parse_ports(d.get("src_port")), dst_port=parse_ports(d.get("dst_port")),
        )

    def matches(self, p: Packet) -> bool:
        return (
            (self.direction == "any" or self.direction == p.direction)
            and (self.protocol == "any" or self.protocol == p.protocol)
            and _in_nets(p.src_ip, self.src_ip)
            and _in_nets(p.dst_ip, self.dst_ip)
            and _in_ports(p.src_port, self.src_port)
            and _in_ports(p.dst_port, self.dst_port)
        )


class RuleEngine:
    def __init__(self, rules: list[Rule], default_policy: str = "allow"):
        self.rules = sorted(rules, key=lambda r: r.priority)
        self.default_policy = default_policy

    @classmethod
    def from_file(cls, path, default_policy="allow") -> "RuleEngine":
        data = yaml.safe_load(Path(path).read_text()) or {}
        rules = [Rule.from_dict(r) for r in data.get("rules", [])]
        names = [r.name for r in rules]
        if len(names) != len(set(names)):
            raise ValueError("duplicate rule names found")
        return cls(rules, default_policy)

    def evaluate(self, p: Packet) -> Decision:
        for r in self.rules:
            if r.matches(p):
                return Decision(r.action, r.name, "rule match")
        return Decision(self.default_policy, "default-policy", "no rule matched")
