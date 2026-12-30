
"""Live ML layer: buffers packets per remote IP, scores each window.

Rule-based detection:
  - slow_scan: TCP SYN scan across multiple ports
  - syn_flood: excessive inbound SYN packets
  - udp_scan: unsolicited inbound UDP across multiple ports

SYN flood and UDP scan detection are handled by RateDetector.
"""

from __future__ import annotations

import time
import threading
import warnings
from collections import defaultdict

from ..models import Packet
from .features import window_features
from .alertlog import log_event
from .rate import RateDetector

warnings.filterwarnings("ignore")


class LiveDetector:

    def __init__(
        self,
        handler,
        model_dir="models",
        window=5.0,
        min_packets=3,
        threshold=0.8,
        logger=None,
        on_attack=None,
        ml=None
    ):
        from .detector import Detector

        # Existing firewall rule engine
        self.handler = handler

        # Initialize ML detector
        self.det = Detector(model_dir)
        self.det.rf["model"].n_jobs = 1

        # Load configuration
        ml = ml or {}

        # Initialize stateful rate detector
        self.rate_detector = RateDetector.from_dict(
            ml.get("rate")
        )

        # ML configuration
        self.window = float(
            ml.get("window", window)
        )

        self.min_packets = int(
            ml.get("min_packets", min_packets)
        )

        self.threshold = float(
            ml.get("threshold", threshold)
        )

        self.log = logger
        self.on_attack = on_attack

        # ML packet buffer
        self.buf = defaultdict(list)
        self.window_start = time.time()

        # ML response cooldown tracking
        # remote IP -> last response timestamp
        self.alerted = {}

        # Slow TCP scan detection
        self.slow = {}

        self.slow_window = float(
            ml.get("slow_window", 600.0)
        )

        self.slow_ports = int(
            ml.get("slow_ports", 8)
        )

        # Alert cooldown
        self.cooldown = float(
            ml.get("cooldown", 30.0)
        )

        self.last_alert = {}

        # Thread synchronization
        self.lock = threading.Lock()

        # Background ML processing
        t = threading.Thread(
            target=self._timer,
            daemon=True
        )

        t.start()

    # ---------- Remote IP identification ----------

    def _remote(self, p: Packet):

        if p.direction == "in":
            return p.src_ip

        if p.direction == "out":
            return p.dst_ip

        return None

    # ---------- Main packet processing ----------

    def __call__(self, p: Packet):

        # 1. Rule-based detection
        try:

            # Slow TCP scan detection
            self._track_slow(p)

            # Stateful SYN flood and UDP scan detection
            with self.lock:
                events = self.rate_detector.observe(p)

            # Process generated security events
            for event in events:

                self._fire(
                    event.kind,
                    event.ip,
                    time.time(),
                    **event.detail
                )

        except Exception as e:

            # Detector errors must not stop the firewall
            if self.log:

                self.log.error(
                    f"rule detector error: {e!r}"
                )

            else:

                print(
                    f"[DETECTOR-ERROR] {e!r}"
                )

        # 2. Existing firewall rule engine
        decision = self.handler(p)

        # 3. Buffer packets for ML analysis
        remote = self._remote(p)

        if remote:

            with self.lock:
                self.buf[remote].append(p)

        return decision

    # ---------- Shared alert helper ----------

    def _fire(self, kind, ip, now, **fields):

        """Apply cooldown, log event and invoke callback."""

        with self.lock:

            last = self.last_alert.get(
                (kind, ip),
                float("-inf")
            )

            if now - last < self.cooldown:
                return

            self.last_alert[(kind, ip)] = now

        detail = " ".join(
            f"{k}={v}" for k, v in fields.items()
        )

        msg = (
            f"[RULE-ALERT] "
            f"{kind.upper()} from {ip} {detail}"
        )

        print(msg)

        if self.log:
            self.log.warning(msg)

        log_event(
            kind,
            remote_ip=ip,
            **fields
        )

        if self.on_attack:
            self.on_attack(ip, 1.0)

    # ---------- TCP SYN identification ----------

    @staticmethod
    def _pure_syn(p: Packet):

        flags = p.tcp_flags or ""

        return (
            p.direction == "in"
            and p.protocol == "tcp"
            and "S" in flags
            and "A" not in flags
        )

    # ---------- Slow TCP scan detection ----------

    def _track_slow(self, p: Packet):

        if not self._pure_syn(p):
            return

        if p.dst_port is None:
            return

        now = time.time()

        with self.lock:

            d = self.slow.setdefault(
                p.src_ip,
                {}
            )

            d[p.dst_port] = now

            expired_ports = [
                port
                for port, timestamp in d.items()
                if now - timestamp > self.slow_window
            ]

            for port in expired_ports:
                del d[port]

            n = len(d)

        if n >= self.slow_ports:

            self._fire(
                "slow_scan",
                p.src_ip,
                now,
                unique_ports=n,
                window_s=self.slow_window
            )

    # ---------- Background ML timer ----------

    def _timer(self):

        while True:

            time.sleep(self.window)

            try:

                with self.lock:

                    self._flush()
                    self._gc()

            except Exception as e:

                if self.log:

                    self.log.error(
                        f"ML timer error: {e!r}"
                    )

                else:

                    print(
                        f"[ML-ERROR] {e!r}"
                    )

    # ---------- Garbage collection ----------

    def _gc(self):

        """Remove expired slow-scan and alert state."""

        now = time.time()

        # Remove inactive slow-scan IP addresses
        expired_ips = [
            ip
            for ip, ports in self.slow.items()
            if all(
                now - timestamp > self.slow_window
                for timestamp in ports.values()
            )
        ]

        for ip in expired_ips:
            del self.slow[ip]

        # Remove expired rule alert cooldown entries
        expired_alerts = [
            key
            for key, timestamp in self.last_alert.items()
            if now - timestamp >= self.cooldown
        ]

        for key in expired_alerts:
            del self.last_alert[key]

        # Remove expired ML response cooldown entries
        expired_ml = [
            ip
            for ip, timestamp in self.alerted.items()
            if now - timestamp >= self.cooldown
        ]

        for ip in expired_ml:
            del self.alerted[ip]

    # ---------- ML window processing ----------

    def _flush(self):

        for remote, pkts in self.buf.items():

            if len(pkts) < self.min_packets:
                continue

            # Extract packet-window features
            row = window_features(
                pkts,
                self.window
            )

            # Random Forest attack probability
            prob = self.det.attack_probability(row)

            # Isolation Forest anomaly detection
            anomaly = self.det.is_anomaly(row)

            # Generate ML alert
            if prob >= self.threshold:

                self._alert(
                    "ATTACK",
                    remote,
                    prob,
                    anomaly,
                    row
                )

                # ML response cooldown mechanism
                now = time.time()

                last = self.alerted.get(
                    remote,
                    float("-inf")
                )

                # Allow repeated response after cooldown
                if (
                    self.on_attack
                    and now - last >= self.cooldown
                ):

                    self.on_attack(
                        remote,
                        prob
                    )

                    self.alerted[remote] = now

        # Reset packet buffer
        self.buf.clear()
        self.window_start = time.time()

    # ---------- ML alert logging ----------

    def _alert(
        self,
        kind,
        remote,
        prob,
        anomaly,
        row
    ):

        msg = (
            f"[ML-ALERT] {kind} "
            f"from {remote} "
            f"prob={prob:.2f} "
            f"iso_anomaly={anomaly} "
            f"pkts={int(row['pkt_count'])} "
            f"syn_unique_ports="
            f"{int(row['syn_unique_ports'])}"
        )

        print(msg)

        log_event(
            "ml_alert",
            remote_ip=remote,
            prob=round(prob, 3),
            iso_anomaly=bool(anomaly),
            pkts=int(row["pkt_count"]),
            syn_unique_ports=int(
                row["syn_unique_ports"]
            )
        )

        if self.log:
            self.log.warning(msg)
