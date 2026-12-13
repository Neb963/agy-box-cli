import unittest
from subprocess import TimeoutExpired
from unittest.mock import patch

from agy_box_cli import cli, menu, colors
from agy_box_cli.relay import Relay, socks_hostname


class MenuTests(unittest.TestCase):
    def test_numeric_box_names_require_an_explicit_choice_on_collision(self):
        first = {"id": "0123456789abcdef", "name": "Alpha", "creation_pending": True}
        second = {"id": "fedcba9876543210", "creation_pending": True}
        for name in ("1", "01", "١"):
            rows = [first, dict(second, name=name)]
            with self.subTest(name=name), patch.object(menu, "box_rows", return_value=rows), \
                 patch.object(menu, "local_rows", return_value=rows), \
                 patch.object(menu.os, "geteuid", return_value=1000):
                for action in ("3", "4", "6", "8", "9", "10", "11", "13", "15"):
                    with self.assertRaisesRegex(ValueError, "Ambiguous selection"):
                        menu.arguments(action, lambda _: name)
                self.assertEqual(menu.pick_box(lambda _: "#1"), first["id"])
                self.assertEqual(menu.pick_box(lambda _: f"name:{name}"), second["id"])
                self.assertEqual(menu.pick_box(lambda _: second["id"]), second["id"])

    def test_failed_inventory_can_retry_in_the_same_menu(self):
        row = '{"id":"0123456789abcdef","name":"Alpha","color":"#000000","relay":""}'
        with patch.object(menu.sys.stdin, "isatty", return_value=True), \
             patch.object(menu.sys.stdout, "isatty", return_value=True), \
             patch("builtins.input", side_effect=["9", "9", "9", "9", "1", "0"]), \
             patch.object(menu, "dispatch", return_value=0) as dispatch, \
             patch.object(menu.subprocess, "run") as process:
            from subprocess import CompletedProcess
            process.side_effect = [TimeoutExpired("list", 60), CompletedProcess([], 3, ""),
                                   CompletedProcess([], 0, "{}"), CompletedProcess([], 0, f"[{row}]")]
            self.assertEqual(menu.run(), 0)
        dispatch.assert_called_once_with(["stop", "0123456789abcdef"])

    def test_names_round_trip_through_public_parser(self):
        row = {"id": "0123456789abcdef", "name": "Alpha", "color": colors.PALETTE[0][1]}
        with patch.object(menu, "box_rows", return_value=[row]), \
             patch.object(menu, "pick_relay", side_effect=["se-got-wg-002", None] * 4):
            for name in ("Example", "-ops", "日本語", "Two words"):
                with self.subTest(name=name):
                    create = menu.arguments("2", lambda _, values=iter((name, "")): next(values))
                    configure = menu.arguments("4", lambda _, values=iter(("1", name, "", "")): next(values))
                    self.assertEqual(cli.parser().parse_args(create).name, name)
                    self.assertEqual(cli.parser().parse_args(configure).name, name)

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
            with self.assertRaises(menu.StateError):
                action("7", [])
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

    def test_copy_uses_one_inventory_and_a_recent_history(self):
        source = "0123456789abcdef"
        destination = "fedcba9876543210"
        older = "11111111-1111-1111-1111-111111111111"
        recent = "22222222-2222-2222-2222-222222222222"
        rows = [dict(id=box, name=name, runtime="STOPPED", provisioning="READY", creation_pending=False)
                for box, name in ((source, "Source"), (destination, "Destination"))]
        histories = [{"id": recent, "title": "New", "modified": "2026-12-10 10:00"},
                     {"id": older, "title": "Old", "modified": "2026-12-09 10:00"}]
        with patch.object(menu, "box_rows", return_value=rows) as inventory, \
             patch.object(menu, "conversation_rows", return_value=histories) as conversations:
            choices = iter(("1", "1", "1"))
            self.assertEqual(menu.arguments("7", lambda _: next(choices)),
                             ["copy", source, destination, recent])
        inventory.assert_called_once_with()
        conversations.assert_called_once_with(source)
