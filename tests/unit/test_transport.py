import json
import unittest
from unittest.mock import patch

from agy_box_cli import transport
from agy_box_cli.state import StateError


def vendor_fixture(mark=0x1234abcd, ct=0x13579, priority=-137):
    def chain(name, kind, hook, prio):
        return {"chain": {"name": name, "type": kind, "hook": hook, "prio": prio}}
    def rule(name, *expr):
        return {"rule": {"chain": name, "expr": list(expr)}}
    def set_mark(kind, value):
        return {"mangle": {"key": {kind: {"key": "mark"}}, "value": value}}
    match = {"match": {"op": "==", "left": {"ct": {"key": "mark"}}, "right": ct}}
    return [chain("route", "route", "output", priority),
            chain("out", "filter", "output", 7), chain("in", "filter", "input", 9),
            rule("route", {"match": {"op": "==", "left": {"meta": {"key": "skuid"}}, "right": 65534}},
                 set_mark("ct", ct), set_mark("meta", mark)),
            rule("out", match, {"accept": None}), rule("in", match, {"accept": None})]


class TransportTests(unittest.TestCase):
    def test_dynamic_vendor_contract(self):
        self.assertIsNone(transport.discover(None))
        self.assertEqual(transport.discover(vendor_fixture()), transport.Vendor(0x1234abcd, 0x13579, -138))
        with self.assertRaises(StateError):
            transport.discover(vendor_fixture()[:-1])
        with self.assertRaises(StateError):
            transport.discover(vendor_fixture(priority=-200))

    def test_exact_scoped_policy(self):
        record = transport.Transport("0123456789abcdef", "192.0.2.2:51820", 54321,
                                     0x40000001, 0x1234abcd, 0x13579, -138,
                                     "eth0", "192.0.2.1", "EXCLUDED")
        rule = transport.policy(record)
        self.assertIn(b'udp sport 54321 meta mark 305441741 ip daddr 192.0.2.2 udp dport 51820 ip saddr 192.0.2.1 oifname "eth0"', rule)
        self.assertEqual(rule.count(b"ct mark set"), 1)
        self.assertIn(b"postrouting", rule)
        self.assertNotIn(b"ct mark set", transport.policy(record, blocked=True))
        self.assertNotIn(b"ct mark set", transport.policy(transport.Transport(
            "0123456789abcdef", "[2001:db8::2]:51820", 54321, 123, 123)))

    def test_route_requires_main_non_tunnel_and_source(self):
        result = [{"dst": "192.0.2.2", "dev": "eth0", "prefsrc": "192.0.2.1"}]
        link = [{"ifname": "eth0", "link_type": "ether"}]
        for table, kind, expected in (("main", "", transport.Route("eth0", "192.0.2.1")),
                                      (12345, "", None), ("main", "wireguard", None)):
            fib = [{"dst": "192.0.2.0/30", "dev": "eth0", "table": table}]
            link[0]["linkinfo"] = {"info_kind": kind}
            responses = [json.dumps(x).encode() for x in (result, fib, link)]
            with patch.object(transport, "run_tool", side_effect=responses):
                self.assertEqual(transport.route("192.0.2.2:51820", 54321, 123), expected)
