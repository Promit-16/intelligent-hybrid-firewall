"""Turns raw packets into per-(remote IP, time window) feature rows.

A port scan or flood is only visible across MANY packets, so ML works on
windows (default 5 s) of traffic from one remote host, not on single packets.
"""
from __future__ import annotations
import statistics
from collections import defaultdict
from ..models import Packet

FEATURE_COLUMNS = [
    "pkt_count", "pkts_per_sec", "bytes_total", "avg_len", "std_len",
    "unique_local_ports", "syn_unique_ports", "ports_per_pkt",
    "syn_ratio", "rst_ratio", "fin_ratio",
    "tcp_ratio", "udp_ratio", "icmp_ratio",
    "inbound_ratio", "mean_iat",
]


def _local_port(p: Packet):
    """The port on OUR machine involved in this packet."""
    return p.dst_port if p.direction == "in" else p.src_port


def _syn_only(p: Packet) -> bool:
    return p.protocol == "tcp" and "S" in p.tcp_flags and "A" not in p.tcp_flags


def window_features(pkts: list[Packet], window: float) -> dict:
    n = len(pkts)
    lens = [p.length for p in pkts]
    tcp = [p for p in pkts if p.protocol == "tcp"]
    ports = {_local_port(p) for p in pkts if _local_port(p) is not None}
    syn_ports = {_local_port(p) for p in pkts if _syn_only(p) and p.direction == "in"
                 and _local_port(p) is not None}
    ts = sorted(p.timestamp for p in pkts)
    iats = [b - a for a, b in zip(ts, ts[1:])]
    nt = len(tcp) or 1
    f = {
        "pkt_count": n,
        "pkts_per_sec": n / window,
        "bytes_total": sum(lens),
        "avg_len": sum(lens) / n,
        "std_len": statistics.pstdev(lens) if n > 1 else 0.0,
        "unique_local_ports": len(ports),
        "syn_unique_ports": len(syn_ports),
        "ports_per_pkt": len(ports) / n,
        "syn_ratio": sum(_syn_only(p) for p in tcp) / nt if tcp else 0.0,
        "rst_ratio": sum("R" in p.tcp_flags for p in tcp) / nt if tcp else 0.0,
        "fin_ratio": sum("F" in p.tcp_flags for p in tcp) / nt if tcp else 0.0,
        "tcp_ratio": len(tcp) / n,
        "udp_ratio": sum(p.protocol == "udp" for p in pkts) / n,
        "icmp_ratio": sum(p.protocol == "icmp" for p in pkts) / n,
        "inbound_ratio": sum(p.direction == "in" for p in pkts) / n,
        "mean_iat": sum(iats) / len(iats) if iats else window,
    }
    return {k: round(float(v), 6) for k, v in f.items()}


def extract_windows(packets, window: float = 5.0, min_packets: int = 3) -> list[dict]:
    """Group packets by (remote_ip, window) and compute features for each group."""
    groups: dict[tuple[str, int], list[Packet]] = defaultdict(list)
    for p in packets:
        if p.direction == "unknown":
            continue
        remote = p.src_ip if p.direction == "in" else p.dst_ip
        groups[(remote, int(p.timestamp // window))].append(p)
    rows = []
    for (remote, w), pkts in sorted(groups.items(), key=lambda kv: kv[0][1]):
        if len(pkts) < min_packets:
            continue
        row = {"remote_ip": remote, "window_start": w * window}
        row.update(window_features(pkts, window))
        rows.append(row)
    return rows
