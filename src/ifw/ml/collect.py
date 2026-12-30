"""Capture packets to a raw .jsonl file for later labeling."""
from __future__ import annotations
from pathlib import Path
from ..capture import sniff_packets
from .dataset import write_packet


def collect(out: str, duration: int, iface=None, bpf=None) -> int:
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    n = 0
    with open(out, "w") as fh:
        def cb(p):
            nonlocal n
            write_packet(fh, p)
            n += 1
            if n % 200 == 0:
                fh.flush()
                print(f"\r{n} packets...", end="", flush=True)
        try:
            sniff_packets(cb, iface=iface, timeout=duration, bpf=bpf)
        except KeyboardInterrupt:
            pass
    print(f"\nSaved {n} packets -> {out}")
    return n
