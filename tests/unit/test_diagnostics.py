"""Fixed diagnostic output and redacted correlated management events."""
from contextlib import nullcontext
from dataclasses import asdict, replace
import json
import unittest
from unittest.mock import patch

from agy_box_cli import activation, audit, config, conversations, diagnostics, execution, management, lifecycle, credentials, github, agy_binary, setup_state, wireguard
from agy_box_cli.state import StateError


class DiagnosticTests(unittest.TestCase):
    def test_setup_readiness_tracks_live_failures_retirement_and_inventory_change(self):
        box = config.Box("0123456789abcdef", "test", "#abcdef", "se-got-wg-001",
                         "/srv/projects", 1001, 1002, 100000, 100000)
        retirement = lifecycle.Retirement(**asdict(box), decision="retain", phase="remove")
        installed = config.Config("operator", 1001, "/srv/projects", 1003)
        peer = replace(box, id="fedcba9876543210", name="second", uid=1004, gid=1005,
                       subuid=200000, subgid=200000)
        online = ("RUNNING", "ONLINE", "45.67.89.11", "1", "1", "yes",
                  "PROVISIONED_UNVERIFIED", "READY", "VERIFIED")
        variants = (
            (({box.id: box}, {}, {}), ("RUNNING", "UNVERIFIED", "45.67.89.11", "1", "1", "no",
                                      "PROVISIONED_UNVERIFIED", "READY", "CHECK_FAILED"), None, False),
            (({box.id: box}, {}, {}), ("STOPPED", "UNVERIFIED", "45.67.89.11", "1", "1", "no",
                                      "PROVISIONED_UNVERIFIED", "STOPPED", "STOPPED"), None, True),
            (({}, {}, {box.id: retirement}), ("ERROR", "UNVERIFIED", "-", "-", "-", "no", "-",
                                            "UNAVAILABLE", "REPEAT_DELETE_RETAIN"), None, False),
            (({box.id: box}, {}, {}), online,
             ({box.id: replace(box, name="renamed")}, {}, {}), False),
            (({box.id: box}, {}, {}), online, ({box.id: box, peer.id: peer}, {}, {}), False),
            (({box.id: box}, {}, {}), online, ({}, {}, {}), False),
            (({box.id: box}, {}, {}), online, None, True),
        )
        for inventory, observation, changed, ready in variants:
            snapshot = installed, None, None, None, None, inventory
            with self.subTest(observation=observation, changed=changed), \
                 patch.object(management, "_root"), patch.object(management, "ensure_initialized"), \
                 patch.object(setup_state, "mutation_lock", return_value=nullcontext()), \
                 patch.object(setup_state, "_snapshot", side_effect=[snapshot, (*snapshot[:-1], changed or inventory)]), \
                 patch.object(setup_state, "host_checks", return_value=[]), \
                 patch.object(setup_state, "operator_account"), patch.object(setup_state.display, "parent_session"), \
                 patch.object(github, "source"), patch.object(wireguard, "load_tunnel"), \
                 patch.object(agy_binary, "verify_installed"), patch.object(agy_binary, "verify_usable"), \
                 patch.object(management, "diagnose", return_value=[(box, observation)]):
                result = setup_state.status(check=True)
                self.assertEqual(result["ready"], ready)
                self.assertEqual(result["boxes"][0]["detail"], observation[-1])
                if changed is not None:
                    self.assertIn("INVENTORY", [row[0] for row in result["checks"] if row[1] == "ERROR"])

    def test_strict_probe_output(self):
        for result in ("OFFLINE", "DNS", "UNVERIFIED"):
            self.assertEqual(activation.parse_probe(json.dumps({"result": result}).encode()),
                             {"result": result})
        for raw in (b"{}", b"[]", b'{"result":"OFFLINE","extra":"private"}', b"x" * 65537):
            self.assertEqual(activation.parse_probe(raw), {"result": "UNVERIFIED"})

    def test_version_and_metadata_validation(self):
        data = {"version": "1.4.12", "metadata": "READABLE"}
        self.assertEqual(conversations.validate_diagnostic(data), data)
        for bad in (dict(data, version="1.4.12\nsecret"), dict(data, metadata="secret"),
                    dict(data, contents="private")):
            with self.assertRaises(StateError):
                conversations.validate_diagnostic(bad)

    def test_safety_action_and_redacted_correlated_journal(self):
        box = "0123456789abcdef"
        row = ("ERROR", "UNVERIFIED", "-", "-", "-", "no", "STALE", "UNKNOWN",
               "ERROR", "INCOMPLETE", "UNAVAILABLE", "NOT_CHECKED", "WRONG_EXIT")
        self.assertIn("SAFETY: external path blocked", diagnostics.action(row))
        with patch.object(audit.os, "geteuid", return_value=0), patch.object(audit.syslog, "syslog") as log:
            with self.assertRaises(StateError):
                with audit.operation("doctor") as event:
                    audit.identify(box)
                    audit.blocked(box, "WRONG_EXIT")
                    raise StateError("private synthetic error content")
            lines = [call.args[1] for call in log.call_args_list]
            self.assertEqual(len(lines), 2)
            self.assertTrue(all("box=" + box in line and "correlation=" + event.correlation in line
                                and "private synthetic" not in line for line in lines))
            self.assertIn("result=BLOCKED_WRONG_EXIT", lines[0])
            self.assertIn("result=ERROR", lines[1])

    def test_invalid_resolver_does_not_start_metadata_worker(self):
        box = config.Box("0123456789abcdef", "test", "#abcdef", "se-got-wg-001",
                         "/srv/projects", 1001, 1002, 100000, 100000)
        for detail in ("RESOLVER_DOMAIN", "RESOLVER_START", "ENFORCEMENT"):
            observed = ("RUNNING", "OFFLINE", "45.67.89.11", "1", "1", "no", detail)
            with self.subTest(detail=detail), \
                 patch.object(management, "_root"), \
                 patch.object(management, "mutation_lock", return_value=nullcontext()), \
                 patch.object(management, "ensure_initialized"), \
                 patch.object(management, "_all_records", return_value=({box.id: box}, {})), \
                 patch.object(management, "_identity_status", return_value="OK"), \
                 patch.object(management, "_network_status", return_value=observed), \
                 patch.object(lifecycle, "records", return_value={}), \
                 patch.object(audit, "identify"), \
                 patch.object(agy_binary, "pending", return_value=None), \
                 patch.object(execution, "excluded", return_value=False), \
                 patch.object(execution.host_guard, "running_systemd", return_value=True), \
                 patch.object(execution, "units", return_value=[]), \
                 patch.object(credentials, "status", return_value="UNLOCKED"), \
                 patch.object(github, "status", return_value="PROVISIONED"), \
                 patch.object(activation, "diagnose"), \
                 patch.object(execution, "inspect_locked") as inspect:
                rows = management.diagnose(extra=True)
                self.assertEqual(len(rows), 1)
                row = rows[0][1]
                self.assertEqual(row[:6], observed[:6])
                self.assertEqual(row[6:9], ("NOT_CHECKED",) * 3)
                self.assertEqual(row[-1], detail)
                inspect.assert_not_called()
