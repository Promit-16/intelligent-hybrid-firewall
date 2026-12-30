"""Packet capture (scapy) -> normalized Packet objects."""
from __future__ import annotations
import psutil
from .models import Packet


def local_ips() -> set[str]:
    ips = set()
    for addrs in psutil.net_if_addrs().values():
        for a in addrs:
            if a.family.name in ("AF_INET", "AF_INET6"):
                ips.add(a.address.split("%")[0])
    return ips


def parse_packet(pkt, locals_: set[str]) -> Packet | None:
    from scapy.layers.inet import IP, TCP, UDP, ICMP
    if IP not in pkt:
        return None
    ip = pkt[IP]
    proto, sport, dport, flags = "other", None, None, ""
    if TCP in pkt:
        proto, sport, dport, flags = "tcp", pkt[TCP].sport, pkt[TCP].dport, str(pkt[TCP].flags)
    elif UDP in pkt:
        proto, sport, dport = "udp", pkt[UDP].sport, pkt[UDP].dport
    elif ICMP in pkt:
        proto = "icmp"
    direction = "in" if ip.dst in locals_ else "out" if ip.src in locals_ else "unknown"
    return Packet(float(pkt.time), ip.src, ip.dst, proto, len(pkt), sport, dport, flags, direction)


def sniff_packets(callback, iface=None, count=0, timeout=None, bpf=None):
    """Needs root (Linux) / Administrator + Npcap (Windows)."""
    from scapy.all import sniff
    locals_ = local_ips()

    def _on(pkt):
        p = parse_packet(pkt, locals_)
        if p:
            callback(p)

    sniff(iface=iface, prn=_on, store=False, count=count, timeout=timeout, filter=bpf)


def list_interfaces() -> str:
    from scapy.all import conf
    return str(conf.ifaces)
