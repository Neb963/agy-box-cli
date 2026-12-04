"""Fixed diagnostic output and redacted correlated management events."""
import json
import unittest
from unittest.mock import patch

from agy_box_cli import activation, audit, conversations, diagnostics
from agy_box_cli.state import StateError


class DiagnosticTests(unittest.TestCase):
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
               "ERROR", "INCOMPLETE", "UNAVAILABLE", "WRONG_EXIT")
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
