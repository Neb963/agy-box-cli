"""Verify fixed native clipboard policy without reading real clipboard data."""

from pathlib import Path
import fcntl
import tempfile
import os
import unittest
from unittest.mock import patch

from agy_box_cli import clipboard, display
from agy_box_cli.state import StateError


class ClipboardTests(unittest.TestCase):
    def setUp(self):
        self.parent = clipboard.Endpoint("/run/user/1000/wayland-0", 1, 2, 3)
        self.nested = clipboard.Endpoint("/run/agy-box-cli-displays/0123456789abcdef/wayland-agy", 1, 4, 5)
        self.pair = (self.parent, self.nested, "/run/agy-box-cli-clipboard-0123456789abcdef")

    def test_fixed_weston_panel(self):
        # The installed RPM and source tree use the same fixed config.
        packaged = Path(display.WESTON_CONFIG)
        source = Path(__file__).resolve().parents[2] / "packaging/weston.ini"
        text = (packaged if packaged.is_file() else source).read_text()
        self.assertIn("[input-method]\npath=\n", text)
        self.assertEqual(text.count("[launcher]\n"), 2)
        for action in clipboard.DIRECTIONS:
            self.assertIn("path=/usr/bin/python3 -I -m agy_box_cli.clipboard " + action + "\n", text)
        self.assertNotIn("path=/usr/bin/weston-terminal", text)

    def test_native_direction_and_anonymous_fd(self):
        sample = b"synthetic clipboard\nsecond line\n"
        for direction, source, target in (
                ("from-system", self.parent, self.nested),
                ("to-system", self.nested, self.parent)):
            def native(args, endpoint, temporary, **kwargs):
                self.assertEqual(temporary, self.pair[2])
                if args[0] in (clipboard.PASTE, "read"):
                    self.assertEqual(endpoint, source)
                    self.assertEqual(args, ["read"] if source == self.parent else
                                     [clipboard.PASTE, "--type", "text", "--no-newline"])
                    os.write(kwargs["target"], sample)
                else:
                    self.assertEqual(endpoint, target)
                    self.assertEqual(args, ["write"] if target == self.parent else
                                     [clipboard.COPY, "--type", "text/plain;charset=utf-8"])
                    seals = fcntl.fcntl(kwargs["source"], fcntl.F_GET_SEALS)
                    self.assertTrue(seals & fcntl.F_SEAL_WRITE)
                    self.assertEqual(os.read(kwargs["source"], 4096), sample)
                return True
            with patch.object(clipboard, "endpoints", return_value=self.pair), \
                 patch.object(clipboard, "_run", side_effect=native) as run, \
                 patch.object(clipboard, "_run_host", side_effect=lambda action, ep, tmp, **kw: native([action], ep, tmp, **kw)) as host:
                clipboard.transfer(direction, {})
                self.assertEqual(run.call_count, 1)
                self.assertEqual(host.call_count, 1)

    def test_empty_failed_oversized_and_changed_source_never_replace_target(self):
        for result, size, changed in ((False, 1, False), (True, 0, False),
                                      (True, clipboard.LIMIT + 1, False), (True, 1, True)):
            def read(action, endpoint, temporary, **kwargs):
                self.assertEqual(action, "read")
                os.ftruncate(kwargs["target"], size)
                return result
            second = (self.parent, clipboard.Endpoint(self.nested.path, 1, 9, 5),
                      self.pair[2]) if changed else self.pair
            with self.subTest(result=result, size=size, changed=changed), \
                 patch.object(clipboard, "endpoints", side_effect=[self.pair, second]), \
                 patch.object(clipboard, "_run_host", side_effect=read) as host, \
                 patch.object(clipboard, "_run") as run:
                with self.assertRaises(StateError):
                    clipboard.transfer("from-system", {})
                self.assertEqual(host.call_count, 1)
                run.assert_not_called()

    def test_nonservice_refused_and_environment_scrubbed(self):
        with patch.object(clipboard.os, "getuid", return_value=1000), \
             patch.object(clipboard.os, "geteuid", return_value=1000), \
             patch.object(clipboard, "_group", return_value="/user.slice"):
            with self.assertRaisesRegex(StateError, "clipboard buttons"):
                clipboard.endpoints({"AGY_BOX_ID": "0123456789abcdef"})
            env = clipboard._environment(self.nested, self.pair[2])
            self.assertEqual(env["WAYLAND_DISPLAY"], self.nested.path)
            self.assertNotIn("WAYLAND_SOCKET", env)
            self.assertEqual(env["DBUS_SESSION_BUS_ADDRESS"], "unix:path=/nonexistent")

    def test_fixed_volatile_result_never_contains_payload(self):
        with tempfile.TemporaryDirectory() as temporary:
            clipboard._result(temporary, "from-system", "START")
            path = Path(temporary) / clipboard.RESULT
            self.assertEqual(path.read_bytes(), b"from-system START\n")
            clipboard._result(temporary, "to-system", "TARGET_REFUSED")
            self.assertEqual(path.read_bytes(), b"to-system TARGET_REFUSED\n")
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            with self.assertRaises(ValueError):
                clipboard._result(temporary, "from-system", "arbitrary private text")
            self.assertEqual(path.read_bytes(), b"to-system TARGET_REFUSED\n")

    def test_panel_derives_verified_endpoint_not_inherited_display(self):
        with patch.object(clipboard, "panel_runtime", return_value=(
                "0123456789abcdef", "/system.slice/managed.service", self.pair[2])), \
             patch.object(clipboard, "_endpoint", return_value=self.nested) as endpoint:
            self.assertEqual(clipboard.panel_context({"WAYLAND_DISPLAY": "untrusted",
                                                     "WAYLAND_SOCKET": "9"}),
                             (self.nested, self.pair[2]))
            endpoint.assert_called_once_with(display.path("0123456789abcdef") + "/" + display.SOCKET,
                                             os.getuid(), service="/system.slice/managed.service")

    def test_previous_default_compositor_not_reused(self):
        with patch.object(display.Path, "read_bytes", return_value=b"/usr/bin/weston\0--no-config\0"):
            self.assertFalse(display._configured(123))
        with patch.object(display.Path, "read_bytes",
                          return_value=b"/usr/bin/weston\0--config=" + display.WESTON_CONFIG.encode() + b"\0"):
            self.assertTrue(display._configured(123))
