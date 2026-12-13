import os
from pathlib import Path
import tempfile
import unittest
from dataclasses import asdict, replace
from unittest.mock import patch

from agy_box_cli import config, lifecycle
from agy_box_cli.state import StateError


class LifecycleTests(unittest.TestCase):
    def setUp(self):
        self.box = config.Box("0123456789abcdef", "Retired", "#123456", "se-got-wg-001",
                              "/srv/projects", 1200, 1200, 100000, 100000)
        self.entry = lifecycle.Retirement(**asdict(self.box), decision="purge", phase="remove")

    def test_strict_roundtrip(self):
        self.assertEqual(config.parse_record(config.encode_record(self.entry), lifecycle.Retirement), self.entry)
        self.assertEqual(self.entry.box, self.box)
        for changes in ({"decision": "delete"}, {"phase": "unknown"}, {"id": "../etc"}):
            with self.assertRaises(config.ConfigError):
                replace(self.entry, **changes)

    def test_exclusion(self):
        with patch.object(lifecycle, "package_maintenance", return_value=None), \
             patch.object(lifecycle, "uninstall_state", return_value=None), patch.object(lifecycle, "record", return_value=self.entry):
            self.assertTrue(lifecycle.excluded(self.box.id))
            with self.assertRaisesRegex(StateError, "--confirm " + self.box.id):
                lifecycle.require_available(self.box.id)
        with patch.object(lifecycle, "package_maintenance", return_value=None), \
             patch.object(lifecycle, "uninstall_state", return_value=lifecycle.Uninstall("complete")):
            with self.assertRaisesRegex(StateError, "original operator"):
                lifecycle.require_available(self.box.id)
        with patch.object(lifecycle, "package_maintenance", return_value="qualified"), \
             patch.object(lifecycle, "uninstall_state", return_value=None):
            with self.assertRaisesRegex(StateError, "Package maintenance pending"):
                lifecycle.require_available(self.box.id)
            lifecycle.require_installed(for_stop=True)

    def test_no_follow_walk(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            outside = root / "outside"
            outside.write_text("unchanged")
            private = root / "private"
            private.mkdir()
            (private / "link").symlink_to(outside)
            os.link(outside, private / "hardlink")
            os.mkfifo(private / "fifo")
            (private / "nested").mkdir()
            (private / "nested/data").write_text("private")
            fd = os.open(private, lifecycle.DIR)
            try:
                boundary = lifecycle._identity(fd)[::2]
                with self.assertRaisesRegex(StateError, "Unexpected mount"):
                    lifecycle._walk(fd, (boundary[0], boundary[1]+1), remove=True)
                self.assertEqual(len(os.listdir(fd)), 4)
                lifecycle._walk(fd, boundary)
                lifecycle._walk(fd, boundary, remove=True)
                self.assertEqual(os.listdir(fd), [])
                self.assertEqual(outside.read_text(), "unchanged")
            finally:
                os.close(fd)
