
import argparse
import sys
import time
from .config import load_config
from .engine import FirewallEngine
from .enforcer import Enforcer
from .logger import get_logger
from .models import Packet
from .rules import RuleEngine


def build(cfg):
    log = get_logger(cfg["log_file"])
    rules = RuleEngine.from_file(
        cfg["rules_file"], cfg["default_policy"]
    )
    enf = Enforcer(
        dry_run=cfg["dry_run"],
        logger=log
    )
    eng = FirewallEngine(
        rules,
        enf,
        log,
        cfg["mode"],
        cfg["never_block"]
    )
    return rules, enf, eng


def sample_packets():
    t = time.time()
    return [
        Packet(t, "8.8.8.8", "192.168.1.5", "udp", 80, 53, 40000, direction="in"),
        Packet(t, "203.0.113.9", "192.168.1.5", "tcp", 60, 51000, 23, "S", "in"),
        Packet(t, "198.51.100.7", "192.168.1.5", "tcp", 60, 51001, 445, "S", "in"),
        Packet(t, "198.51.100.8", "192.168.1.5", "tcp", 60, 51002, 22, "S", "in"),
        Packet(t, "192.168.1.5", "93.184.216.34", "tcp", 70, 50000, 443, "PA", "out"),
        Packet(t, "192.168.1.77", "192.168.1.5", "tcp", 60, 51003, 3389, "S", "in"),
    ]


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="ifw",
        description="Intelligent Firewall"
    )

    ap.add_argument(
        "--config",
        default="config/config.yaml"
    )

    sub = ap.add_subparsers(
        dest="cmd",
        required=True
    )

    sub.add_parser(
        "check-rules",
        help="validate rules file"
    )

    sub.add_parser(
        "simulate",
        help="run sample packets through the engine (no root needed)"
    )

    sub.add_parser(
        "interfaces",
        help="list network interfaces (to pick --iface)"
    )

    run = sub.add_parser(
        "run",
        help="live capture (needs admin/root)"
    )

    run.add_argument("--iface")

    run.add_argument(
        "--count",
        type=int,
        default=0,
        help="0 = run until Ctrl+C"
    )

    run.add_argument(
        "--ml",
        action="store_true",
        help="enable ML detector with configured response mode"
    )

    run.add_argument(
        "--bpf",
        help="capture filter"
    )

    col = sub.add_parser(
        "collect",
        help="Phase 2: capture raw packets to a file"
    )

    col.add_argument(
        "--out",
        required=True,
        help="e.g. data/raw/normal_01.jsonl"
    )

    col.add_argument(
        "--duration",
        type=int,
        default=120,
        help="seconds"
    )

    col.add_argument("--iface")

    col.add_argument(
        "--bpf",
        help='capture filter, e.g. "host 192.168.56.101"'
    )

    ds = sub.add_parser(
        "dataset",
        help="Phase 2: build labeled CSV from raw captures"
    )

    ds.add_argument(
        "--normal",
        nargs="*",
        default=[],
        help="raw files, all labeled normal"
    )

    ds.add_argument(
        "--attack",
        nargs="*",
        default=[],
        help="file=attacker_ip pairs"
    )

    ds.add_argument(
        "--window",
        type=float,
        default=5.0
    )

    ds.add_argument(
        "--min-packets",
        type=int,
        default=3
    )

    ds.add_argument(
        "--out",
        default="data/processed/dataset.csv"
    )

    tr = sub.add_parser(
        "train",
        help="Phase 3: train + evaluate ML models"
    )

    tr.add_argument(
        "--data",
        default="data/processed/dataset.csv"
    )

    tr.add_argument(
        "--out-dir",
        default="models"
    )

    tr.add_argument(
        "--drop",
        nargs="*",
        default=[],
        help="feature names to exclude"
    )

    a = ap.parse_args(argv)

    if a.cmd == "train":
        from .ml.train import train

        train(a.data, a.out_dir, a.drop)
        return

    if a.cmd == "dataset":
        from .ml.dataset import build_dataset

        c = build_dataset(
            a.normal,
            a.attack,
            a.out,
            a.window,
            a.min_packets
        )

        print(
            f"Wrote {a.out}: normal={c['normal']} "
            f"attack={c['attack']} windows"
        )

        if c["attack"] == 0 or c["normal"] == 0:
            print("WARNING: need BOTH classes to train a model.")

        return

    if a.cmd == "collect":
        from .ml.collect import collect

        try:
            collect(
                a.out,
                a.duration,
                a.iface,
                a.bpf
            )

        except PermissionError:
            sys.exit(
                "Permission denied: run as root (Linux) "
                "or Administrator (Windows)."
            )

        return

    if a.cmd == "interfaces":
        from .capture import list_interfaces

        print(list_interfaces())
        return

    cfg = load_config(a.config)
    rules, enf, eng = build(cfg)

    if a.cmd == "check-rules":

        print(f"OK: {len(rules.rules)} rules loaded")

        for r in rules.rules:
            print(
                f"  [{r.priority:>3}] "
                f"{r.name:<35} -> {r.action}"
            )

    elif a.cmd == "simulate":

        for p in sample_packets():
            d = eng.handle(p)

            print(
                f"{p.direction:>3} {p.protocol:<4} "
                f"{p.src_ip}:{p.src_port} -> "
                f"{p.dst_ip}:{p.dst_port} "
                f" => {d.action.upper()} ({d.rule})"
            )

        print("stats:", dict(eng.stats))

    elif a.cmd == "run":

        from .capture import sniff_packets

        print(
            f"mode={cfg['mode']} "
            f"dry_run={cfg['dry_run']} "
            "- Ctrl+C to stop"
        )

        try:
            cb = eng.handle

            if a.ml:
                from .ml.live import LiveDetector
                from .ml import responder

                responder.DRY_RUN = (
                    cfg["dry_run"]
                    or cfg["mode"] != "enforce"
                )

                responder.configure(
                    cfg.get("ml"),
                    cfg.get("never_block")
                )

                cb = LiveDetector(
                    eng.handle,
                    on_attack=responder.respond,
                    ml=cfg.get("ml")
                )

                response_mode = (
                    "DRY-RUN"
                    if responder.DRY_RUN
                    else "ENFORCE"
                )

                print(
                    f"ML detector ON ({response_mode})"
                )

            sniff_packets(
                cb,
                a.iface or cfg["interface"],
                a.count,
                bpf=a.bpf
            )

        except KeyboardInterrupt:
            pass

        except PermissionError:
            sys.exit(
                "Permission denied: run as root (Linux) "
                "or Administrator (Windows)."
            )

        finally:
            print("stats:", dict(eng.stats))
            enf.cleanup()


if __name__ == "__main__":
    main()
