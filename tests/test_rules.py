import pytest
from ifw.models import Packet
from ifw.rules import Rule, RuleEngine, parse_ports
from ifw.enforcer import Enforcer


def pkt(**kw):
    base = dict(timestamp=0.0, src_ip="203.0.113.5", dst_ip="192.168.1.5",
                protocol="tcp", length=60, src_port=40000, dst_port=80, direction="in")
    base.update(kw)
    return Packet(**base)


def engine():
    rules = [
        Rule.from_dict({"name": "telnet", "priority": 10, "action": "block",
                        "direction": "in", "protocol": "tcp", "dst_port": 23}),
        Rule.from_dict({"name": "web", "priority": 20, "action": "allow",
                        "protocol": "tcp", "dst_port": "80,443"}),
    ]
    return RuleEngine(rules, default_policy="block")


def test_block_telnet():
    assert engine().evaluate(pkt(dst_port=23)).action == "block"

def test_allow_web():
    assert engine().evaluate(pkt(dst_port=443)).action == "allow"

def test_default_policy():
    d = engine().evaluate(pkt(dst_port=9999))
    assert d.action == "block" and d.rule == "default-policy"

def test_priority_order():
    r1 = Rule.from_dict({"name": "a", "priority": 5, "action": "allow"})
    r2 = Rule.from_dict({"name": "b", "priority": 1, "action": "block"})
    assert RuleEngine([r1, r2]).evaluate(pkt()).rule == "b"

def test_port_ranges():
    assert parse_ports("1000-2000") == [(1000, 2000)]
    with pytest.raises(ValueError):
        parse_ports(70000)

def test_bad_action():
    with pytest.raises(ValueError):
        Rule.from_dict({"name": "x", "action": "explode"})

def test_enforcer_rejects_bad_ip():
    with pytest.raises(ValueError):
        Enforcer().block("1.2.3.4; rm -rf /")
