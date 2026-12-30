import pytest
from ifw.models import Packet
from ifw.ml.rate import RateDetector

ME, ATT = "192.168.56.1", "192.168.56.101"


def P(t, src, dst, proto, sport, dport, flags="", d="in", length=60):
    return Packet(t, src, dst, proto, length, sport, dport, flags, d)


def run(rd, pkts):
    out = []
    for p in pkts:
        out += rd.observe(p)
    return out


def test_syn_flood_single_port_detected_once():
    pk = [P(1000 + i * 0.0005, ATT, ME, "tcp", 1024 + i, 80, "S") for i in range(3000)]
    ev = run(RateDetector(), pk)
    assert [e.kind for e in ev] == ["syn_flood"] and ev[0].ip == ATT


def test_outbound_curl_loop_not_flagged():
    pk = [P(1000 + i * 0.01, ME, ATT, "tcp", 50000 + i, 8000, "S", d="out") for i in range(300)]
    assert run(RateDetector(), pk) == []


def test_completed_inbound_connections_not_flagged():
    pk = []
    for i in range(300):
        t = 1000 + i * 0.01
        pk.append(P(t, ATT, ME, "tcp", 40000 + i, 80, "S"))
        pk.append(P(t + 0.001, ATT, ME, "tcp", 40000 + i, 80, "A"))
        pk.append(P(t + 0.002, ATT, ME, "tcp", 40000 + i, 80, "PA"))
    assert run(RateDetector(), pk) == []


def test_udp_scan_detected_once():
    pk = [P(1000 + i * 0.05, ATT, ME, "udp", 43334, 1000 + i, d="in") for i in range(50)]
    ev = run(RateDetector(), pk)
    assert [e.kind for e in ev] == ["udp_scan"] and ev[0].detail["unique_udp_ports"] >= 10


def test_dns_replies_to_our_queries_not_flagged():
    pk = []
    for i in range(40):
        t = 1000 + i * 0.1
        pk.append(P(t, ME, "8.8.8.8", "udp", 50000 + i, 53, d="out"))
        pk.append(P(t + 0.02, "8.8.8.8", ME, "udp", 53, 50000 + i, d="in"))
    assert run(RateDetector(), pk) == []


def test_multicast_and_broadcast_ignored():
    pk = [P(1000 + i * 0.05, ATT, "239.255.255.250", "udp", 1900, 1900 + i) for i in range(50)]
    pk += [P(1010 + i * 0.05, ATT, "192.168.56.255", "udp", 137, 2000 + i) for i in range(50)]
    assert run(RateDetector(), pk) == []


def test_cooldown_then_refire():
    rd = RateDetector(cooldown=60)
    burst = lambda t0: [P(t0 + i * 0.0005, ATT, ME, "tcp", 1024 + i, 80, "S") for i in range(1000)]
    assert len(run(rd, burst(1000))) == 1
    assert run(rd, burst(1010)) == []            # inside cooldown
    assert len(run(rd, burst(1100))) == 1        # after cooldown


def test_unknown_setting_rejected():
    with pytest.raises(ValueError):
        RateDetector(syn_treshold=5)
