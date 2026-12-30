"""Rule-based detectors for two gaps the ML model misses:

  * syn_flood : many inbound SYN-only packets from ONE source (any port, even a single port)
  * udp_scan  : many distinct local UDP ports hit by UNSOLICITED inbound UDP from one source

Stateful and replay-safe (uses packet timestamps, not wall-clock). Alerts are
rate-limited by `cooldown` seconds per (kind, ip) instead of "once per run".

Usage:  rd = RateDetector();  for ev in rd.observe(pkt): ...  (ev.kind, ev.ip, ev.detail)
"""
from __future__ import annotations
import ipaddress
from collections import defaultdict, deque
from dataclasses import dataclass, field

DEFAULTS = {
    "syn_window": 5.0,        # seconds
    "syn_threshold": 150,     # inbound SYN-only packets from one IP inside syn_window
    "syn_ratio": 0.8,         # SYN-only share of that IP's inbound TCP packets (floods never complete)
    "udp_window": 60.0,       # seconds
    "udp_ports": 10,          # distinct unsolicited local UDP ports inside udp_window
    "udp_solicit_ttl": 120.0, # an inbound UDP reply counts as solicited if we sent to that peer this recently
    "cooldown": 60.0,         # min seconds between two alerts of the same kind for the same IP
    "trusted_ips": (),        # IPs never counted as scanners (e.g. the LAN gateway/router)
}


@dataclass
class Event:
    kind: str
    ip: str
    detail: dict = field(default_factory=dict)


def _syn_only(p) -> bool:
    f = getattr(p, "tcp_flags", "") or ""
    return "S" in f and "A" not in f


def _is_bcast_or_mcast(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return True
    if a.is_multicast:
        return True
    return a.version == 4 and (ip == "255.255.255.255" or ip.endswith(".255"))


class RateDetector:
    def __init__(self, **cfg):
        unknown = set(cfg) - set(DEFAULTS)
        if unknown:
            raise ValueError(f"unknown rate settings: {sorted(unknown)}")
        c = {**DEFAULTS, **cfg}
        self.syn_window = float(c["syn_window"])
        self.syn_threshold = int(c["syn_threshold"])
        self.syn_ratio = float(c["syn_ratio"])
        self.udp_window = float(c["udp_window"])
        self.udp_ports = int(c["udp_ports"])
        self.udp_ttl = float(c["udp_solicit_ttl"])
        self.cooldown = float(c["cooldown"])
        self.trusted_ips = set(c["trusted_ips"])
        self._syn = defaultdict(deque)      # ip -> deque[(ts, was_syn_only)]
        self._syn_cnt = defaultdict(int)    # ip -> number of SYN-only entries in deque
        self._udp = defaultdict(dict)       # ip -> {local_port: last_ts}
        self._sent = {}                     # (local_port, remote_ip) -> ts of our outbound UDP
        self._last = {}                     # (kind, ip) -> ts of last alert
        self._n = 0

    @classmethod
    def from_dict(cls, d: dict | None):
        return cls(**(d or {}))

    def _fire(self, kind, ip, now, **detail):
        if now - self._last.get((kind, ip), float("-inf")) < self.cooldown:
            return []
        self._last[(kind, ip)] = now
        return [Event(kind, ip, detail)]

    def observe(self, p) -> list[Event]:
        now = p.timestamp
        self._n += 1
        if self._n % 2000 == 0:
            self._prune(now)
        if p.protocol == "tcp" and p.direction == "in":
            return self._tcp(p, now)
        if p.protocol == "udp":
            return self._udp_pkt(p, now)
        return []

    def _tcp(self, p, now):
        ip = p.src_ip
        dq = self._syn[ip]
        s = _syn_only(p)
        dq.append((now, s))
        self._syn_cnt[ip] += s
        while dq and now - dq[0][0] > self.syn_window:
            self._syn_cnt[ip] -= dq.popleft()[1]
        syn = self._syn_cnt[ip]
        if syn >= self.syn_threshold and syn / len(dq) >= self.syn_ratio:
            return self._fire("syn_flood", ip, now, syn_in_window=syn,
                              window_s=self.syn_window, syn_share=round(syn / len(dq), 3))
        return []

    def _udp_pkt(self, p, now):
        if p.direction == "out":
            if p.src_port is not None:
                self._sent[(p.src_port, p.dst_ip)] = now
            return []
        if (p.direction != "in" or p.dst_port is None or _is_bcast_or_mcast(p.dst_ip)
                or p.src_ip in self.trusted_ips):
            return []
        if now - self._sent.get((p.dst_port, p.src_ip), float("-inf")) <= self.udp_ttl:
            return []                        # reply to something we sent: not a scan
        ip = p.src_ip
        d = self._udp[ip]
        d[p.dst_port] = now
        for port in [k for k, t in d.items() if now - t > self.udp_window]:
            del d[port]
        if len(d) >= self.udp_ports:
            return self._fire("udp_scan", ip, now, unique_udp_ports=len(d),
                              window_s=self.udp_window)
        return []

    def _prune(self, now):
        self._sent = {k: t for k, t in self._sent.items() if now - t <= self.udp_ttl}
        for ip in [i for i, dq in self._syn.items() if not dq or now - dq[-1][0] > self.syn_window]:
            self._syn.pop(ip, None)
            self._syn_cnt.pop(ip, None)
        for ip in [i for i, d in self._udp.items() if not d]:
            self._udp.pop(ip, None)