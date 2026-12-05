import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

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

    def test_one_connection_and_exact_native_metadata(self):
        class String(str):
            pass
        class ObjectPath(str):
            pass
        class Boolean(int):
            pass
        class DBusException(Exception):
            def get_dbus_name(self):
                return "org.freedesktop.DBus.Error.UnknownObject"

        dbus = SimpleNamespace(String=String, ObjectPath=ObjectPath, Boolean=Boolean,
                               DBusException=DBusException)
        owner = String(":1.2")
        path = ObjectPath(credentials.ROOT + "/collection/login")
        cases = (
            ([owner, ObjectPath("/"), owner], ("UNINITIALIZED", "OK")),
            ([owner, ObjectPath(credentials.ROOT + "/collection/session"), owner], ("UNINITIALIZED", "OK")),
            ([owner, path, Boolean(1), owner], ("LOCKED", "OK")),
            ([owner, path, Boolean(0), owner], ("UNLOCKED", "OK")),
            ([owner, ObjectPath("/other/path")], ("UNAVAILABLE", "ALIAS_INVALID")),
            ([owner, String(path)], ("UNAVAILABLE", "ALIAS_INVALID")),
            ([owner, path, 0], ("UNAVAILABLE", "LOCKED_INVALID")),
            ([owner, path, Boolean(0), String(":1.3")], ("UNAVAILABLE", "OWNER_CHANGED")),
            ([String("org.freedesktop.secrets")], ("UNAVAILABLE", "OWNER_INVALID")),
            ([owner, path, DBusException()], ("UNAVAILABLE", "LOCKED_OBJECT_MISSING")),
            ([owner, DBusException()], ("UNAVAILABLE", "ALIAS_OBJECT_MISSING")),
        )
        for replies, expected in cases:
            with self.subTest(expected=expected):
                connection = Mock()
                connection.call_blocking.side_effect = replies
                self.assertEqual(credentials._read_collection(connection, dbus), expected)
                calls = [call.args for call in connection.call_blocking.call_args_list]
                self.assertEqual(calls[0], (credentials.DBUS, "/org/freedesktop/DBus",
                                           credentials.DBUS, "GetNameOwner", "s", (credentials.SECRET,)))
                if len(calls) > 1:
                    self.assertEqual(calls[1], (owner, credentials.ROOT, "org.freedesktop.Secret.Service",
                                               "ReadAlias", "s", ("default",)))
                if len(calls) > 2 and replies[1] == path:
                    self.assertEqual(calls[2], (owner, path, "org.freedesktop.DBus.Properties", "Get", "ss",
                                               ("org.freedesktop.Secret.Collection", "Locked")))
                self.assertTrue(all(call.kwargs == {"timeout": 2.0}
                                    for call in connection.call_blocking.call_args_list))

    def test_metadata_worker_result_is_bounded_and_fixed(self):
        import subprocess
        cases = ((b"UNLOCKED OK\n", 0, ("UNLOCKED", "OK")),
                 (b"LOCKED OK\n", 0, ("LOCKED", "OK")),
                 (b"UNINITIALIZED OK\n", 0, ("UNINITIALIZED", "OK")),
                 (b"UNAVAILABLE LOCKED_OBJECT_MISSING\n", 0, ("UNAVAILABLE", "LOCKED_OBJECT_MISSING")),
                 (b"UNAVAILABLE arbitrary\n", 0, ("UNAVAILABLE", "WORKER_INVALID")),
                 (b"UNLOCKED LOCKED_INVALID\n", 0, ("UNAVAILABLE", "WORKER_INVALID")),
                 (b"UNAVAILABLE OK\n", 0, ("UNAVAILABLE", "WORKER_INVALID")),
                 (b"UNLOCKED OK\n", 3, ("UNAVAILABLE", "WORKER_INVALID")))
        for raw, status, expected in cases:
            with self.subTest(raw=raw, status=status), patch.object(credentials.os, "getuid", return_value=1001), \
                 patch.object(credentials.subprocess, "run", return_value=SimpleNamespace(
                     stdout=raw, returncode=status)) as run:
                self.assertEqual(credentials.collection_metadata(), expected)
                self.assertEqual(run.call_args.args[0], ["/usr/bin/python3", "-I", "-m",
                                                        "agy_box_cli.credentials", "metadata"])
                self.assertEqual(run.call_args.kwargs["timeout"], 12)
                self.assertEqual(run.call_args.kwargs["stderr"], subprocess.DEVNULL)
                self.assertNotIn("DBUS_SESSION_BUS_ADDRESS", run.call_args.kwargs["env"])
        with patch.object(credentials.os, "getuid", return_value=1001), \
             patch.object(credentials.subprocess, "run", side_effect=subprocess.TimeoutExpired("worker", 12)):
            self.assertEqual(credentials.collection_metadata(), ("UNAVAILABLE", "WORKER_TIMEOUT"))

    def test_require_persistent_unlocked_collection(self):
        for state in credentials.METADATA_STATES:
            with self.subTest(state=state), patch.object(credentials, "collection_metadata", return_value=(state, "OK")):
                self.assertEqual(credentials.collection_status(), state)
                if state == "UNLOCKED":
                    credentials.require_unlocked()
                else:
                    with self.assertRaises(StateError):
                        credentials.require_unlocked()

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
