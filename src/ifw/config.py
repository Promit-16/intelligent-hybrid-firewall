from pathlib import Path
import yaml

DEFAULTS = {
    "mode": "monitor",
    "dry_run": True,
    "default_policy": "allow",
    "interface": None,
    "log_file": "logs/firewall.jsonl",
    "rules_file": "config/rules.yaml",
    "never_block": ["127.0.0.0/8"],
    "ml": {
        "threshold": 0.8,
        "window": 5.0,
        "min_packets": 3,
        "slow_window": 600.0,
        "slow_ports": 8,
        "block_seconds": 600,
    },
}


def load_config(path: str | Path = "config/config.yaml") -> dict:
    cfg = dict(DEFAULTS)
    p = Path(path)
    if p.exists():
        with p.open() as f:
            cfg.update(yaml.safe_load(f) or {})
    if cfg["mode"] not in ("monitor", "enforce"):
        raise ValueError("mode must be 'monitor' or 'enforce'")
    if cfg["default_policy"] not in ("allow", "block"):
        raise ValueError("default_policy must be 'allow' or 'block'")
    return cfg
