"""Deterministic validation and ACL planning, not a substitute for kernel tests."""

import os
import stat
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from agy_box_cli import authorization, config, identity, workspace
from agy_box_cli.state import StateError


class RecordTests(unittest.TestCase):
    def setUp(self):
        self.request = config.BoxRequest("0123456789abcdef", "Development A",
                                         "#AABBCC", "se-got-wg-001", "/srv/projects/a")
        self.box = config.Box(self.request.id, self.request.name, self.request.color,
                              self.request.relay, self.request.workdir, 1001, 1001,
                              165536, 165536)

    def test_roundtrip(self):
        for record in (self.request, self.box,
                       config.InitRequest("operator", 1000, "/srv/projects", True, True),
                       config.Config("operator", 1000, "/srv/projects", 999)):
            self.assertEqual(config.parse_record(config.encode_record(record), type(record)), record)
        self.assertEqual(self.box.account, "agy-box-0123456789abcdef")
        self.assertEqual(self.box.home, "/home/agy-box-0123456789abcdef")
        self.assertEqual(self.box.color, "#aabbcc")

    def test_validation(self):
        for value in ("", " root", "a\nb", "a\u202eb", "a" * 81, "0123456789abcdef"):
            with self.subTest(value=value), self.assertRaises(config.ConfigError):
                config.validate_name(value)
        for value in ("red", "#xxx000", "#1234", "#123456\n"):
            with self.subTest(value=value), self.assertRaises(config.ConfigError):
                config.validate_color(value)
        for value in ("-bad", "one", "a/../b", "a--b", "a b", "a-" + "b" * 80):
            with self.subTest(value=value), self.assertRaises(config.ConfigError):
                config.validate_relay(value)
        for value in ("/srv/projects2", "/srv/projects/../elsewhere", "/etc", "relative"):
            with self.subTest(value=value), self.assertRaises(config.ConfigError):
                config.validate_workdir("/srv/projects", value)
        with self.assertRaises(config.ConfigError):
            config.InitRequest("operator", 1000, "/srv/projects", False, True)
        with self.assertRaises(config.ConfigError):
            config.Box(self.box.id, self.box.name, self.box.color, self.box.relay,
                       self.box.workdir, 0, 1001, 165536, 165536)
        with self.assertRaises(config.ConfigError):
            config.parse_record(config.encode_record(self.box) + b"extra = 1\n", config.Box)

    def test_reserved_workspace_trees(self):
        operator = SimpleNamespace(pw_dir="/home/operator")
        for path in ("/home", "/etc/projects", "/root/projects", "/var/lib/projects",
                     "/home/operator", "/home/agy-box-a/projects", "/srv"):
            with self.subTest(path=path), self.assertRaises(StateError):
                workspace.validate_project_root(path, operator)
        self.assertEqual(workspace.validate_project_root("/srv/projects", operator), "/srv/projects")


class SubordinateTests(unittest.TestCase):
    def test_nonoverlap_and_numeric_owner(self):
        self.assertEqual(identity.verify_range([("1000", 100000, 65536),
                                                 ("other", 165536, 65536)],
                                                "box", 1000, [0, 1000]), 100000)
        for rows, real_ids in (
            ([("box", 100000, 65536), ("other", 165535, 65536)], [1000]),
            ([("box", 100000, 65536)], [100000]),
            ([("box", 100000, 65536), ("1000", 165536, 65536)], [1000]),
            ([("box", 100000, 65535)], [1000]),
            ([], [1000]),
        ):
            with self.subTest(rows=rows), self.assertRaises(StateError):
                identity.verify_range(rows, "box", 1000, real_ids)
        with self.assertRaises(StateError):
            identity.verify_real_id([("other", 100000, 65536)], 100001)


class AclTests(unittest.TestCase):
    def test_raise_mask_without_unmasking_unrelated_user(self):
        old = {"user:": 6, "group:": 4, "user:2000": 7, "mask:": 0, "other:": 0}
        info = SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_gid=1000)
        acl = workspace._merged_acl(old, info, 1000, 999, False)
        self.assertEqual(acl["user:2000"], 0)
        self.assertEqual(acl["group:"], 0)
        self.assertEqual(acl["user:1000"], 6)
        self.assertEqual(acl["group:999"], 6)
        self.assertEqual(acl["mask:"], 6)
        self.assertEqual(acl["other:"], 0)

    def test_directory_keeps_existing_group_and_default_access(self):
        old = {"user:": 7, "group:": 5, "other:": 1,
               "default:user:": 7, "default:group:": 4, "default:other:": 0}
        info = SimpleNamespace(st_mode=stat.S_IFDIR | 0o751, st_gid=2000)
        acl = workspace._merged_acl(old, info, 1000, 999, True)
        self.assertEqual(acl["group:2000"], 5)
        self.assertEqual(acl["default:group:2000"], 4)
        self.assertEqual(acl["default:user:1000"], 7)
        self.assertEqual(acl["default:group:999"], 7)
        self.assertEqual(acl["other:"], 1)
        self.assertEqual(acl["default:other:"], 0)


class LauncherTests(unittest.TestCase):
    def test_fixed_rule_and_identity(self):
        record = config.Config("operator", 1000, "/srv/projects", 999)
        box_id = "0123456789abcdef"
        env = {"SUDO_USER": "operator", "SUDO_UID": "1000"}
        with patch("agy_box_cli.authorization.operator_account") as account:
            self.assertEqual(authorization.validate_launch(["open", box_id], env, record, 0), box_id)
            account.assert_called_once_with("operator", 1000)
        for args, caller, uid in (
            (["open", box_id, "extra"], env, 0),
            (["exec", box_id], env, 0), (["open", "../etc"], env, 0),
            (["open", box_id], env, 1000),
            (["open", box_id], {"SUDO_USER": "other", "SUDO_UID": "1000"}, 0),
            (["open", box_id], {"SUDO_USER": "operator", "SUDO_UID": "0"}, 0),
        ):
            with self.subTest(args=args, uid=uid), self.assertRaises((StateError, config.ConfigError)):
                authorization.validate_launch(args, caller, record, uid)
        rule = authorization.sudoers_rule(1000)
        self.assertIn(b"#1000 ALL=(root) NOPASSWD: NOSETENV:", rule)
        self.assertTrue(rule.endswith(b"^(open|desktop) [0-9a-f]{16}$\n"))
        with patch("agy_box_cli.authorization.operator_account"):
            self.assertEqual(authorization.validate_launch(["desktop", box_id], env, record, 0), box_id)
