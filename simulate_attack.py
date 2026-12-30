"""Simulate a scan + normal traffic through LiveDetector (no real network)."""
import time

from ifw.config import load_config
from ifw.models import Packet
from ifw.ml.live import LiveDetector
from ifw.ml.responder import respond, configure
import ifw.ml.responder as responder

ATTACKER = "203.0.113.77"
NORMAL = "203.0.113.88"
LOCAL = "192.168.56.1"

cfg = load_config()
configure(cfg.get("ml"), cfg.get("never_block"))
print("DRY_RUN =", responder.DRY_RUN)

det = LiveDetector(lambda p: None, on_attack=respond, ml=cfg.get("ml"))

now = time.time()

# 1) attacker: SYN to 400 different ports within ~1s
for i in range(400):
    det(Packet(now + i * 0.002, ATTACKER, LOCAL, "tcp", 60,
               44000, 1 + i, "S", "in"))

# 2) normal host: a few ACK/PSH packets to the same local port
for i in range(10):
    det(Packet(now + i * 0.3, NORMAL, LOCAL, "tcp", 600 + i * 40,
               443, 50000, "PA", "in"))

print("packets sent, waiting for window flush...")
time.sleep(8)
print("done")
