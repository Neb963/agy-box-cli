"""Provider boundary and deterministic activation policy tests."""
import json
import unittest
from unittest.mock import patch
from dataclasses import replace
from agy_box_cli import config, execution, gate, gateway, relay, resolver, network_probe, activation, management
from agy_box_cli.state import StateError


class RelayTests(unittest.TestCase):
    def test_gateway_evidence_is_shared_only_within_one_snapshot(self):
        for count in (1, 8, 32):
            with self.subTest(count=count), patch.object(activation, "verified_gateway") as read:
                snapshots = management._gateway_check_for_snapshot()
                for _ in range(count):
                    self.assertIs(snapshots(), read.return_value)
                read.assert_called_once_with()
                management._gateway_check_for_snapshot()()
                self.assertEqual(read.call_count, 2)

    def test_public_schema_and_metadata(self):
        name = "se-got-wg-001"
        row = dict(hostname=name, type="wireguard", active=True,
                   socks_name="se-got-wg-socks5-001.relays.mullvad.net", socks_port=1080)
        self.assertEqual(relay.parse_catalog(json.dumps([row]).encode())[name].hostname, row["socks_name"])
        for bad in ([row, row], [dict(row, socks_port=80)], [dict(row, socks_name="host.example")],
                    [dict(row, active=1)], [], {"relays": [row]}):
            with self.assertRaises(config.ConfigError):
                relay.parse_catalog(json.dumps(bad).encode())
        assignment = relay.Assignment(name, row["socks_name"], "10.64.0.2")
        box = config.BoxRequest("0123456789abcdef", "test", "#123456", name, "/srv/projects",
                                relay_hostname=assignment.hostname, relay_endpoint=assignment.endpoint)
        self.assertEqual(config.parse_record(config.encode_record(box), config.BoxRequest), box)
        with self.assertRaises(config.ConfigError):
            replace(box, relay_endpoint="10.64.0.1")
        with self.assertRaises(config.ConfigError):
            replace(box, relay_hostname="wrong.example")

    def test_resolution_only_at_explicit_assignment(self):
        name = "se-got-wg-001"
        entry = relay.Relay(name, relay.socks_hostname(name))
        class Tunnel:
            def supports_proxy(self, address):
                return str(address) == "10.64.0.2"
        with patch.object(relay, "catalog", return_value={name: entry}), patch.object(
            relay.socket, "getaddrinfo", return_value=[(2, 1, 6, "", ("10.64.0.2", 1080))]
        ):
            self.assertEqual(relay.resolve_assignment(name, Tunnel()).endpoint, "10.64.0.2")

    def test_skipped_diagnostic_cannot_reuse_same_second_as_fresh_online(self):
        name, endpoint = "se-got-wg-001", "10.64.0.2"
        box = config.BoxRequest("0123456789abcdef", "test", "#123456", name, "/srv/projects",
                                relay_hostname=relay.socks_hostname(name), relay_endpoint=endpoint)
        old = activation.Observation(box.id, name, endpoint, 123, 123, "45.67.89.11", name,
                                     "ONLINE", "VERIFIED")
        record = gateway.BoxNetwork(box.id, "fedcba9876543210", 0, 1000, 1000, endpoint,
                                    device=1, inode=2, ready=True, gate_mode="online")
        with patch.object(activation, "_runtime", return_value=record), \
             patch.object(activation, "observation", return_value=old), \
             patch.object(activation, "load_tunnel"), patch.object(gateway, "verify_enforcement"), \
             patch.object(gate, "verify"), patch.object(activation, "_failed_layer", return_value=None), \
             patch.object(execution, "diagnostic_probe_locked") as probe, \
             patch.object(activation, "_finish", return_value=old):
            skipped = activation.diagnose(box, probe=False)
            probe.assert_not_called()
            self.assertIsNone(skipped)
            self.assertEqual(activation.status(box, fresh=skipped, check_gateway=lambda: object())[1:5],
                             ("UNVERIFIED", "45.67.89.11", "123", "123"))
            fresh = activation.diagnose(box)
            probe.assert_called_once_with(box, record)
            self.assertEqual(activation.status(box, fresh=fresh, check_gateway=lambda: object())[1], "ONLINE")


class GateTests(unittest.TestCase):
    def test_policy_modes(self):
        record = gateway.BoxNetwork("0123456789abcdef", "fedcba9876543210", 0, 1000, 1000, "10.64.0.2")
        offline = gate.policy(record, "offline")
        probe = gate.policy(record, "probe", 1001, ("1.1.1.1",))
        online = gate.policy(record, "online")
        for policy in (offline, probe, online):
            self.assertEqual(policy.count(b"policy drop"), 3)
        self.assertNotIn(b'agyb000000', offline)
        self.assertIn(b"meta skuid 1001", probe)
        self.assertIn(b"tcp dport 853", probe)
        self.assertIn(b"tcp dport 443", probe)
        self.assertNotIn(b"meta skuid", online)
        with self.assertRaises(config.ConfigError):
            gate.policy(record, "probe", 0, ("1.1.1.1",))

    def test_resolver_strict_configuration(self):
        self.assertIn(b"timeout:8 attempts:2", resolver.RESOLV)
        upstream = resolver.Upstream()
        text = resolver.configuration(upstream, "/etc/ssl/certs/ca-certificates.crt")
        for line in (b"forward-tls-upstream: yes", b"forward-first: no", b"1.1.1.1@853#one.one.one.one",
                     b"interface: 127.0.0.1", b"do-ip6: no"):
            self.assertIn(line, text)
        for args in (("127.0.0.1","example.com"),("1.1.1.1","a\nb"),
                     ("1.1.1.1,1.1.1.1","example.com"),("localhost","example.com")):
            with self.assertRaises(config.ConfigError):
                resolver.Upstream(*args)

    def test_resolver_uses_only_fixed_distribution_ca_bundles(self):
        fedora = "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem"
        debian = "/etc/ssl/certs/ca-certificates.crt"
        for expected in (fedora, debian):
            with self.subTest(bundle=expected), patch.object(resolver.os.path, "isfile", side_effect={expected}.__contains__):
                self.assertEqual(resolver.ca_bundle(), expected)
                self.assertIn(b"tls-cert-bundle: " + expected.encode(),
                              resolver.configuration(resolver.Upstream(), expected))
        with patch.object(resolver.os.path, "isfile", return_value=False), self.assertRaises(StateError):
            resolver.ca_bundle()
        with self.assertRaises(config.ConfigError):
            resolver.configuration(resolver.Upstream(), "/tmp/user-ca.pem")

    def test_connection_check_strict(self):
        good = {"ip":"45.67.89.11", "mullvad_exit_ip":True,
                "mullvad_exit_ip_hostname":"se-got-wg-001"}
        self.assertEqual(network_probe.parse_response(json.dumps(good).encode())["result"], "OBSERVED")
        for bad in (dict(good, ip="127.0.0.1"), dict(good, ip="::1"),
                    dict(good, mullvad_exit_ip=1), dict(good, mullvad_exit_ip_hostname="")):
            with self.assertRaises(ValueError):
                network_probe.parse_response(json.dumps(bad).encode())
