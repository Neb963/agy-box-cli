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
        def event(value, name=browser.HISTOGRAM):
            return {"name": "HistogramSample", "cat": browser.TRACE_CATEGORY,
                    "args": {"chrome_histogram_sample": {"name": name, "sample": value}}}
        self.assertTrue(browser.histogram_success({"traceEvents": [event(0)]}))
        self.assertFalse(browser.histogram_success({"traceEvents": [event(0, "other.metric")]}))
        self.assertFalse(browser.histogram_success({"traceEvents": []}))
        for invalid in (None, {}, {"traceEvents": [event(1)]},
                        {"traceEvents": [event(0), event(2)]}):
            with self.subTest(invalid=invalid), self.assertRaises(StateError):
                browser.histogram_success(invalid)
        self.assertTrue(browser.histogram_success({"traceEvents": [
            {"name": "HistogramSample", "cat": browser.TRACE_CATEGORY,
             "args": {"chrome_histogram_sample.name_hash": str(browser.HISTOGRAM_HASH),
                      "chrome_histogram_sample.sample": 0}}]}))
        self.assertEqual(browser.trace_configuration("/private/metric")["trace_config"]["histogram_names"],
                         [browser.HISTOGRAM])
        self.assertFalse(any("remote-debugging" in arg or "automation" in arg
                             for arg in browser.arguments([])))
        with self.assertRaises(StateError):
            browser.arguments(["https://example.com/"])
