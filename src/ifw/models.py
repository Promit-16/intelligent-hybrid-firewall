from dataclasses import dataclass


@dataclass(frozen=True)
class Packet:
    timestamp: float
    src_ip: str
    dst_ip: str
    protocol: str            # tcp | udp | icmp | other
    length: int
    src_port: int | None = None
    dst_port: int | None = None
    tcp_flags: str = ""
    direction: str = "unknown"   # in | out | unknown


@dataclass(frozen=True)
class Decision:
    action: str              # allow | block | log
    rule: str                # rule name or "default-policy"
    reason: str = ""
