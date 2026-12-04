import unittest
from unittest.mock import patch

from agy_box_cli import config, credentials
from agy_box_cli.state import StateError


class CredentialTests(unittest.TestCase):
    def setUp(self):
        self.box = config.Box("0123456789abcdef", "test", "#abcdef", "se-got-wg-001",
                              "/srv/projects", 1001, 1002, 100000, 100000)

    def test_bus_configuration_is_private(self):
        conf = credentials.bus_configuration(self.box)
        self.assertIn(b"unix:path=/run/user/1001/bus", conf)
        self.assertIn(b'<auth>EXTERNAL</auth>', conf)
        self.assertIn(b'<allow user="agy-box-0123456789abcdef"/>', conf)
        for word in (b"standard_session_servicedirs", b"abstract=", b"tcp:", b"systemd"):
            self.assertNotIn(word, conf)
        for name in credentials.PROMPTERS:
            self.assertIn(b"Exec=/usr/libexec/gcr-prompter", credentials.prompt_service(name))
        with self.assertRaises(ValueError):
            credentials.prompt_service("org.freedesktop.systemd1")

    def test_require_persistent_unlocked_collection(self):
        cases = ((b'o "/"', None, "UNINITIALIZED"),
                 (b'o "/org/freedesktop/secrets/collection/session"', None, "UNINITIALIZED"),
                 (b'o "/org/freedesktop/secrets/collection/login"', b"b true", "LOCKED"),
                 (b'o "/org/freedesktop/secrets/collection/login"', b"b false", "UNLOCKED"),
                 (b'o "/other/path"', None, "UNAVAILABLE"))
        for alias, locked, expected in cases:
            with self.subTest(expected=expected), patch.object(credentials, "provider_pid", return_value=123):
                with patch.object(credentials, "_bus", side_effect=[alias] + ([locked] if locked is not None else [])):
                    self.assertEqual(credentials.collection_status(), expected)
                with patch.object(credentials, "collection_status", return_value=expected):
                    if expected == "UNLOCKED":
                        credentials.require_unlocked()
                    else:
                        with self.assertRaises(StateError):
                            credentials.require_unlocked()
        with patch.object(credentials, "provider_pid", side_effect=StateError("unavailable")):
            self.assertEqual(credentials.collection_status(), "UNAVAILABLE")

    def test_reject_foreign_owner_and_display(self):
        with patch.object(credentials, "bus_peer", return_value=123), patch.object(credentials, "provider_pid", return_value=456):
            credentials.verify_local(123, 456)
            with self.assertRaises(StateError):
                credentials.verify_local(123, 789)
        for name in ("../outside", "/run/host", "", "a/b"):
            with self.assertRaises(StateError):
                credentials.configure_prompt(name)

    def test_unit_identity(self):
        self.assertEqual(credentials.unit_name(self.box.id, "keyring"),
                         "agy-box-cli-keyring-0123456789abcdef.service")
        with self.assertRaises(ValueError):
            credentials.unit_name(self.box.id, "arbitrary")
