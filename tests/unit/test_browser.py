import unittest

from agy_box_cli import browser
from agy_box_cli.state import StateError


class BrowserTests(unittest.TestCase):
    def test_native_flags_and_no_override(self):
        argv = browser.arguments(["http://localhost:12345/"])
        self.assertEqual(argv[0], "/usr/bin/chromium-browser")
        self.assertIn("--ozone-platform=wayland", argv)
        self.assertIn("--password-store=gnome-libsecret", argv)
        self.assertNotIn("--no-sandbox", argv)
        self.assertFalse(any(x.startswith("--user-data-dir") for x in argv))
        for bad in ("--no-sandbox", "--password-store=basic", "--user-data-dir=/tmp/a",
                    "file:///etc/passwd", "https://user:pass@example.com/", "http://localhost/\n"):
            with self.subTest(bad=bad), self.assertRaises(StateError):
                browser.arguments([bad])
