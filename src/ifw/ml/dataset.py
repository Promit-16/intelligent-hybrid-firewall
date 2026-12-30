"""Raw packet files (.jsonl) -> labeled CSV for training."""
from __future__ import annotations
import csv
import json
from dataclasses import asdict
from pathlib import Path
from ..models import Packet
from .features import FEATURE_COLUMNS, extract_windows


def write_packet(fh, p: Packet) -> None:
    fh.write(json.dumps(asdict(p)) + "\n")


def read_packets(path) -> list[Packet]:
    out = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if line:
                out.append(Packet(**json.loads(line)))
    return out


def build_dataset(normal_files, attack_specs, out_csv, window=5.0, min_packets=3) -> dict:
    """normal_files: list of paths, everything inside is labeled 'normal'.
    attack_specs: list of 'file=attacker_ip'. Windows FROM attacker_ip -> 'attack',
    any other IP in that file -> 'normal'."""
    rows = []
    for path in normal_files:
        for r in extract_windows(read_packets(path), window, min_packets):
            r["label"] = "normal"
            r["source"] = Path(path).name
            rows.append(r)
    for spec in attack_specs:
        path, _, attacker = spec.rpartition("=")
        if not path or not attacker:
            raise ValueError(f"bad --attack '{spec}', expected file=attacker_ip")
        for r in extract_windows(read_packets(path), window, min_packets):
            r["label"] = "attack" if r["remote_ip"] == attacker else "normal"
            r["source"] = Path(path).name
            rows.append(r)
    Path(out_csv).parent.mkdir(parents=True, exist_ok=True)
    cols = ["remote_ip", "window_start"] + FEATURE_COLUMNS + ["label", "source"]
    with open(out_csv, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        w.writerows(rows)
    counts = {"normal": 0, "attack": 0}
    for r in rows:
        counts[r["label"]] += 1
    return counts
