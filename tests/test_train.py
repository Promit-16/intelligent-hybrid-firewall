import pytest
pytest.importorskip("sklearn")
from ifw.models import Packet
from ifw.ml.dataset import write_packet, build_dataset
from ifw.ml.train import load_dataset, leave_one_source_out, RFDetector, IsoDetector, train
from ifw.ml.detector import Detector
from ifw.ml.features import extract_windows

ME = "10.9.9.1"


def scan(ip, t0, ports=80):
    out = []
    for i in range(ports):
        t = t0 + i * 0.03
        out.append(Packet(t, ip, ME, "tcp", 60, 40000, 1 + i, "S", "in"))
        out.append(Packet(t + 0.001, ME, ip, "tcp", 54, 1 + i, 40000, "RA", "out"))
    return out


def web(ip, t0, n=40, size=1400, ports=1):
    out = []
    for i in range(n):
        t = t0 + i * 0.1
        lp = 50000 + (i % ports)
        out.append(Packet(t, ip, ME, "tcp", size, 443, lp, "PA", "in"))
        out.append(Packet(t + 0.01, ME, ip, "tcp", 66, lp, 443, "A", "out"))
    return out


def write(path, pkts):
    with open(path, "w") as f:
        for p in pkts:
            write_packet(f, p)


@pytest.fixture
def dataset(tmp_path):
    files = {}
    for name, gen in [("n1", web), ("n2", web)]:
        pk = []
        for w in range(12):
            pk += gen(f"93.0.0.{w + 1}", 1000 + w * 10, n=20 + (w * 7) % 40,
                      size=500 + (w * 131) % 900, ports=1 + w % 4)
        write(tmp_path / f"{name}.jsonl", pk)
        files[name] = str(tmp_path / f"{name}.jsonl")
    for name in ("a1", "a2"):
        pk = []
        for w in range(12):
            pk += scan("10.9.9.50", 1000 + w * 10)
        write(tmp_path / f"{name}.jsonl", pk)
        files[name] = str(tmp_path / f"{name}.jsonl")
    out = tmp_path / "ds.csv"
    build_dataset([files["n1"], files["n2"]],
                  [f"{files['a1']}=10.9.9.50", f"{files['a2']}=10.9.9.50"], str(out))
    return out


def test_loso_detects_scans(dataset):
    X, y, src = load_dataset(dataset)
    res = leave_one_source_out(X, y, src, RFDetector)
    caught = sum(r["detected"] for r in res.values())
    attacks = sum(r["attack_windows"] for r in res.values())
    false_alarms = sum(r["false_alarms"] for r in res.values())
    assert caught == attacks and false_alarms == 0
    iso = leave_one_source_out(X, y, src, lambda: IsoDetector(percentile=15))
    assert sum(r["detected"] for r in iso.values()) > 0


def test_train_saves_and_detector_scores(dataset, tmp_path):
    train(str(dataset), str(tmp_path / "models"))
    d = Detector(str(tmp_path / "models"))
    row = extract_windows(scan("10.9.9.77", 5000))[0]
    assert d.attack_probability(row) > 0.5
    assert isinstance(d.is_anomaly(row), bool)
    row = extract_windows(web("93.0.0.9", 5000))[0]
    assert d.attack_probability(row) < 0.5


def test_train_with_dropped_feature(dataset, tmp_path):
    train(str(dataset), str(tmp_path / "m2"), drop=["inbound_ratio"])
    import joblib
    assert "inbound_ratio" not in joblib.load(tmp_path / "m2" / "rf.joblib")["features"]
    with pytest.raises(SystemExit):
        train(str(dataset), str(tmp_path / "m3"), drop=["nope"])
