import csv
from ifw.models import Packet
from ifw.ml.features import extract_windows, FEATURE_COLUMNS
from ifw.ml.dataset import write_packet, build_dataset

ME = "192.168.56.1"


def scan(ip, t0=1000.0):
    """100 SYNs to 100 different ports in 2 s, we answer RST."""
    out = []
    for i in range(100):
        t = t0 + i * 0.02
        out.append(Packet(t, ip, ME, "tcp", 60, 40000, 1 + i, "S", "in"))
        out.append(Packet(t + 0.001, ME, ip, "tcp", 54, 1 + i, 40000, "RA", "out"))
    return out


def web(ip, t0=1000.0):
    """One HTTPS session: same ports, SYN/ACK handshake, data."""
    out = []
    for i in range(30):
        t = t0 + i * 0.1
        out.append(Packet(t, ip, ME, "tcp", 1400, 443, 50000, "PA", "in"))
        out.append(Packet(t + 0.01, ME, ip, "tcp", 66, 50000, 443, "A", "out"))
    return out


def test_scan_features():
    row = extract_windows(scan("203.0.113.9"), window=5.0)[0]
    assert row["remote_ip"] == "203.0.113.9"
    assert row["syn_unique_ports"] == 100
    assert row["unique_local_ports"] == 100
    assert row["syn_ratio"] == 0.5          # 100 SYN-only of 200 tcp packets
    assert row["rst_ratio"] == 0.5


def test_normal_features():
    row = extract_windows(web("93.184.216.34"), window=5.0)[0]
    assert row["syn_unique_ports"] == 0
    assert row["unique_local_ports"] == 1
    assert row["syn_ratio"] == 0.0


def test_unknown_direction_and_small_windows_skipped():
    p = Packet(1.0, "1.1.1.1", "2.2.2.2", "tcp", 60, 1, 2, "S", "unknown")
    assert extract_windows([p]) == []
    q = Packet(1.0, "1.1.1.1", ME, "tcp", 60, 1, 2, "S", "in")
    assert extract_windows([q, q], min_packets=3) == []


def test_build_dataset_labels(tmp_path):
    normal = tmp_path / "normal.jsonl"
    attack = tmp_path / "attack.jsonl"
    with open(normal, "w") as f:
        for p in web("93.184.216.34"):
            write_packet(f, p)
    with open(attack, "w") as f:
        for p in scan("192.168.56.101") + web("93.184.216.34"):
            write_packet(f, p)
    out = tmp_path / "ds.csv"
    counts = build_dataset([str(normal)], [f"{attack}=192.168.56.101"], str(out))
    assert counts == {"normal": 2, "attack": 1}
    rows = list(csv.DictReader(open(out)))
    assert set(FEATURE_COLUMNS) <= set(rows[0])
    assert {r["label"] for r in rows if r["remote_ip"] == "192.168.56.101"} == {"attack"}
