"""Deterministic network validation and policy invariants."""

import base64
import ipaddress as ip
import json
import unittest

from agy_box_cli.config import ConfigError
from agy_box_cli.gateway import BoxNetwork, GatewayRecord
from agy_box_cli.network_policy import (Link, SLOT_COUNT, allocate_slot, host_prefixes,
                                         proxy_address, redsocks_config, ruleset)
from agy_box_cli.wireguard import parse_tunnel


def synthetic_config():
    # Deliberately generated fixture bytes, not a real registered credential.
    private = base64.b64encode(bytes(range(1, 33))).decode()
    public = base64.b64encode(bytes(range(33, 65))).decode()
    return (f"[Interface]\nPrivateKey = {private}\nAddress = 10.64.10.1/32, fc00::1/128\n"
            "DNS = 10.64.0.1\n[Peer]\n"
            f"PublicKey = {public}\nEndpoint = 192.0.2.2:51820\n"
            "AllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 25\n").encode()


class WireGuardTests(unittest.TestCase):
    def test_roundtrip_and_native_config(self):
        tunnel = parse_tunnel(synthetic_config())
        self.assertEqual(parse_tunnel(tunnel.canonical()), tunnel)
        self.assertEqual(str(tunnel.ipv4), "10.64.10.1/32")
        self.assertTrue(tunnel.supports_proxy(ip.IPv4Address("10.64.0.2")))
        self.assertFalse(tunnel.supports_proxy(ip.IPv4Address("198.18.0.2")))
        self.assertFalse(tunnel.supports_proxy(tunnel.ipv4.ip))
        native = tunnel.native_config()
        self.assertNotIn(b"DNS", native)
        self.assertNotIn(b"Address", native)
        self.assertNotIn(tunnel.private_key, repr(tunnel))

    def test_invalid_declarative_input(self):
        source = synthetic_config()
        for candidate in (
            source + b"PostUp = id\n", source + b"[Peer]\n",
            source.replace(b"[Peer]", b"PreUp = id\n[Peer]"),
            source.replace(b"192.0.2.2", b"host.example"),
            source.replace(b"51820", b"65536"),
            source.replace(b"10.64.10.1/32", b"198.18.0.1/32"),
            source.replace(b"10.64.10.1/32", b"10.64.10.1/24"),
            source.replace(b"10.64.10.1/32", b"192.0.2.2/32"),
            source.replace(b"DNS = 10.64.0.1", b"DNS = invalid"),
            source.replace(b"0.0.0.0/0", b"0.0.0.1/0"),
            source.replace(b"Address =", b"Table = off\nAddress ="),
            source.replace(b"PersistentKeepalive = 25", b"PersistentKeepalive = 65536"),
            source.replace(b"PrivateKey =", b"PrivateKey = bad\nPrivateKey ="),
            source + b"\x00", b"x" * 65537,
        ):
            with self.subTest(candidate_size=len(candidate)), self.assertRaises(ConfigError) as error:
                parse_tunnel(candidate)
            self.assertNotIn(parse_tunnel(source).private_key, str(error.exception))

    def test_numeric_ipv6_outer_and_allowed_proxy(self):
        tunnel = parse_tunnel(synthetic_config().replace(
            b"192.0.2.2:51820", b"[2001:db8::2]:51820").replace(
            b"0.0.0.0/0", b"10.64.0.0/24"))
        self.assertEqual(tunnel.endpoint, "[2001:db8::2]:51820")
        self.assertTrue(tunnel.supports_proxy(ip.IPv4Address("10.64.0.2")))
        self.assertFalse(tunnel.supports_proxy(ip.IPv4Address("10.65.0.2")))


class PolicyTests(unittest.TestCase):
    def setUp(self):
        self.a = Link("0123456789abcdef", 0, 1000, "10.64.0.2")
        self.b = Link("fedcba9876543210", 1, 1001, "10.64.0.3")

    def test_transit_and_ownership(self):
        self.assertEqual((self.a.gateway, self.a.client), ("198.18.0.1", "198.18.0.2"))
        self.assertEqual(self.b.gateway, "198.18.0.5")
        self.assertFalse(self.a.network.overlaps(self.b.network))
        self.assertEqual(allocate_slot([self.b]), 0)
        self.assertEqual(allocate_slot([self.a, self.b]), 2)
        for value in ("8.8.8.8", "localhost", "127.0.0.1", "198.18.0.1", "::1", "10.64.0.2:1080"):
            with self.subTest(value=value), self.assertRaises(ConfigError):
                proxy_address(value)
        with self.assertRaises(ConfigError):
            Link(self.a.id, SLOT_COUNT, 1000, self.a.endpoint)
        with self.assertRaises(ConfigError):
            GatewayRecord("invalid", 0, 0, False)
        with self.assertRaises(ConfigError):
            BoxNetwork(self.a.id, self.b.id, 0, 1000, 1000, self.a.endpoint, ready=True)

    def test_host_prefixes_include_public_lan_and_ignore_default(self):
        addresses = [{"addr_info": [{"family": "inet", "local": "44.55.66.1", "prefixlen": 24}]}]
        routes = [{"dst": "default", "gateway": "44.55.66.254"},
                  {"dst": "9.8.7.6", "scope": "host", "type": "local"},
                  {"dst": "22.33.44.0/24", "scope": "link"},
                  {"dst": "6.5.4.0/24", "gateway": "44.55.66.254"}]
        result = {str(n) for n in host_prefixes(json.dumps(addresses), json.dumps(routes))}
        self.assertEqual(result, {"44.55.66.0/24", "44.55.66.1/32",
                                  "9.8.7.6/32", "22.33.44.0/24"})

    def test_policy_default_deny_and_per_worker_restrictions(self):
        policy = ruleset("10.64.10.1", [self.a, self.b],
                         [ip.IPv4Network("44.55.66.0/24")], replace=True).decode()
        self.assertTrue(policy.startswith("delete table inet agy_box_cli\n"))
        self.assertEqual(policy.count("policy drop;"), 4)
        self.assertEqual(policy.count("redirect to :12345"), 2)
        self.assertIn("44.55.66.0/24", policy)
        self.assertIn('ip daddr 10.64.0.2 tcp dport 1080 meta skuid 1000', policy)
        self.assertIn('ip daddr 10.64.0.3 tcp dport 1080 meta skuid 1001', policy)
        self.assertIn("ct status dnat ct direction reply ct state established", policy)
        self.assertNotIn("masquerade", policy)
        self.assertNotIn("flush ruleset", policy)
        disabled = ruleset("10.64.10.1", [], replace=True).decode()
        self.assertNotIn("redirect to", disabled)
        self.assertNotIn("counter accept", disabled)
        for links in ([self.a, self.a],
                      [self.a, Link(self.b.id, 1, 1000, self.b.endpoint)],
                      [self.a, Link(self.b.id, 1, 1001, self.a.endpoint)]):
            with self.assertRaises(ConfigError):
                ruleset("10.64.10.1", links)
        self.assertIn(b"local_ip = 198.18.0.1;", redsocks_config(self.a))
