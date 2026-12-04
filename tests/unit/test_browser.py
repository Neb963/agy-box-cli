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


    def test_explicit_native_provider_success_required(self):
        value = {"name": browser.HISTOGRAM, "count": 1, "sum": 0,
                 "buckets": [{"low": 0, "high": 1, "count": 1}]}
        self.assertTrue(browser.histogram_success(value))
        self.assertFalse(browser.histogram_success(
            {"name": browser.HISTOGRAM, "count": 0, "sum": 0, "buckets": []}))
        for invalid in (
            None, {"name": "other", "count": 1},
            dict(value, buckets=[{"low": 1, "high": 2, "count": 1}], sum=1),
            dict(value, buckets=[{"low": 0, "high": 1, "count": 1},
                                 {"low": 2, "high": 3, "count": 1}], count=2, sum=2),
        ):
            with self.subTest(invalid=invalid), self.assertRaises(StateError):
                browser.histogram_success(invalid)
        self.assertIn("--remote-debugging-pipe", browser.arguments([]))
        self.assertFalse(any("remote-debugging-port" in arg for arg in browser.arguments([])))
