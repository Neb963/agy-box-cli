import unittest
from unittest.mock import patch

from agy_box_cli import menu


class MenuTests(unittest.TestCase):
    def test_all_actions_use_public_command_contract(self):
        cases = (
            ("1", [], ["list"]),
            ("2", ["Test", "#123456", "se-got-wg-001", ""],
             ["create", "--name", "Test", "--color", "#123456", "--relay", "se-got-wg-001"]),
            ("3", ["0123456789abcdef"], ["open", "0123456789abcdef"]),
            ("4", ["Test", "", "", "", ""], ["config", "Test"]),
            ("5", [], ["relays"]),
            ("6", ["Test"], ["conversations", "Test"]),
            ("7", ["A", "B", "uuid", "no", "no"], ["copy", "A", "B", "uuid"]),
            ("8", ["Test"], ["auth", "refresh", "Test"]),
            ("9", ["Test"], ["stop", "Test"]),
            ("10", ["Test"], ["delete", "Test"]),
            ("11", [""], ["doctor"]),
            ("12", ["operator", "/srv/projects", "/home/operator/wg.conf", "", "yes", "no"],
             ["init", "--operator", "operator", "--workspace", "/srv/projects",
              "--wireguard", "/home/operator/wg.conf", "--approve-workspace"]),
            ("13", ["0123456789abcdef"], ["desktop-open", "0123456789abcdef"]),
            ("14", [], ["copy", "--recover"]),
            ("15", ["0123456789abcdef"], ["create", "--resume", "0123456789abcdef"]),
            ("16", ["resume"], ["agy-binary", "resume"]),
            ("?", [], ["--help"]),
        )
        for choice, inputs, expected in cases:
            with self.subTest(choice=choice):
                values = iter(inputs)
                self.assertEqual(menu.arguments(choice, lambda _: next(values)), expected)

    def test_explicit_decisions(self):
        for choice, inputs in (("4", ["Box", "", "", "se-got-wg-001", "", "no"]),
                               ("7", ["A", "B", "uuid", "maybe"]),
                               ("16", ["rollback", "digest", "no"]),
                               ("3", [""])):
            with self.subTest(choice=choice), self.assertRaises(ValueError):
                values = iter(inputs)
                menu.arguments(choice, lambda _: next(values))

    def test_dispatch_preserves_existing_authorization(self):
        with patch("agy_box_cli.menu.os.geteuid", return_value=1000), \
             patch("agy_box_cli.menu.subprocess.run") as run:
            run.return_value.returncode = 0
            self.assertEqual(menu.dispatch(["open", "0123456789abcdef"]), 0)
            run.assert_called_with(["/usr/bin/agy-box-cli", "open", "0123456789abcdef"], check=False)
            menu.dispatch(["config", "Name with spaces", "--name", "Other"])
            run.assert_called_with(["/usr/bin/sudo", "--", "/usr/bin/agy-box-cli", "config",
                                    "Name with spaces", "--name", "Other"], check=False)
