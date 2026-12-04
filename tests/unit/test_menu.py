import unittest
from unittest.mock import patch

from agy_box_cli import menu, colors
from agy_box_cli.relay import Relay, socks_hostname


class MenuTests(unittest.TestCase):
    def test_named_color_defaults_and_selections(self):
        self.assertEqual(colors.normalize("2"), colors.normalize("teal"))
        self.assertEqual(colors.select(lambda _: ""), colors.PALETTE[0][1])
        self.assertEqual(colors.choose_default({colors.PALETTE[0][1]}), colors.PALETTE[1][1])
        self.assertIsNone(colors.select(lambda _: "", optional=True))
        with self.assertRaises(ValueError):
            colors.normalize("unknown")
        rows = [{"id": "0123456789abcdef", "name": "Test", "color": colors.PALETTE[0][1],
                 "relay": "se-got-wg-001", "provisioning": "GITHUB_INCOMPLETE", "creation_pending": True}]
        available = "se-got-wg-002"
        catalog = {key: Relay(key, socks_hostname(key), location="Gothenburg")
                   for key in ("se-got-wg-001", available)}
        with patch.object(menu, "box_rows", return_value=rows), \
             patch.object(menu, "local_rows", return_value=rows), \
             patch("agy_box_cli.relay.catalog", return_value=catalog):
            def action(choice, values):
                data = iter(values)
                return menu.arguments(choice, lambda _: next(data))
            self.assertEqual(action("2", ["New", "", "Gothenburg", "1"]),
                             ["create", "--name", "New", "--color", colors.PALETTE[1][1],
                              "--relay", available])
            self.assertEqual(action("3", ["1"]), ["open", rows[0]["id"]])
            self.assertEqual(action("4", ["Test", "", "", "", "n"]), ["config", rows[0]["id"]])
            self.assertEqual(action("15", ["1", "n"]), ["create", "--resume", rows[0]["id"]])
            self.assertEqual(action("11", [""]), ["doctor"])
            self.assertEqual(action("7", ["1", "1", "uuid", "no", "no"]),
                             ["copy", rows[0]["id"], rows[0]["id"], "uuid"])
            with self.assertRaises(ValueError):
                action("4", ["Test", "", "", "", "yes", "", "2", "no"])
            with self.assertRaises(ValueError):
                action("2", ["New", "1", "q"])
            self.assertEqual(menu.local_reference("test"), rows[0]["id"])
            with patch.object(menu, "box_rows", return_value=[dict(rows[0], creation_pending=False)]):
                with self.assertRaises(menu.StateError):
                    action("15", ["1"])

    def test_dispatch_preserves_existing_authorization(self):
        with patch("agy_box_cli.menu.os.geteuid", return_value=1000), \
             patch("agy_box_cli.menu.subprocess.run") as run:
            run.return_value.returncode = 0
            self.assertEqual(menu.dispatch(["open", "0123456789abcdef"]), 0)
            run.assert_called_with(["/usr/bin/agy-box-cli", "open", "0123456789abcdef"], check=False)
            menu.dispatch(["config", "Name with spaces", "--name", "Other"])
            run.assert_called_with(["/usr/bin/sudo", "--", "/usr/bin/agy-box-cli", "config",
                                    "Name with spaces", "--name", "Other"], check=False)
