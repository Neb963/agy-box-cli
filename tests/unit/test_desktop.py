import unittest

from agy_box_cli import config, desktop


class DesktopTests(unittest.TestCase):
    def test_fixed_command_and_escaped_metadata(self):
        box_id = "0123456789abcdef"
        resources = desktop.render(box_id, 'Box "x" \\ %f ; $()', "#12ab34")
        self.assertEqual(len(resources), 4)
        entry = resources["applications/agy-box-cli-" + box_id + ".desktop"]
        self.assertIn("Exec=/usr/bin/konsole --separate --profile agy-box-cli-" + box_id + "\n", entry)
        self.assertIn('Name=AGY: Box "x" \\\\ %f ; $()\n', entry)
        profile = resources["konsole/agy-box-cli-" + box_id + ".profile"]
        self.assertIn("Command=/usr/bin/agy-box-cli open " + box_id + "\n", profile)
        self.assertIn("LocalTabTitleFormat=AGY " + box_id, profile)
        self.assertIn('fill="#12ab34"', next(v for k,v in resources.items() if k.endswith(".svg")))
        for invalid in ("../etc", "a" * 17, ""):
            with self.assertRaises(config.ConfigError):
                desktop.render(invalid, "Box", "#123456")
        with self.assertRaises(config.ConfigError):
            desktop.render(box_id, "bad\nExec=malicious", "#123456")
