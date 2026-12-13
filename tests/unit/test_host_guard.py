import unittest
from types import SimpleNamespace
from unittest.mock import patch

from agy_box_cli import config, host_guard, management
from agy_box_cli.config import ConfigError


class GuardTests(unittest.TestCase):
    def test_unrecorded_matching_account_is_not_looked_up(self):
        foreign = SimpleNamespace(pw_name="agy-box-fedcba9876543210", pw_uid=2222)
        owned = config.Box("0123456789abcdef", "Owned", "#abcdef", "se-got-wg-001",
                           "/srv/projects", 1001, 1002, 100000, 100000)
        account = SimpleNamespace(pw_name=owned.account, pw_uid=owned.uid)
        with patch.object(management, "inventory", return_value=({owned.id: owned}, {}, {})), \
             patch.object(management, "_read", return_value=SimpleNamespace(project_gid=4000)), \
             patch.object(host_guard.pwd, "getpwall", return_value=[account, foreign]), \
             patch.object(host_guard.pwd, "getpwnam", return_value=account) as lookup, \
             patch.object(host_guard, "check_box_identity", return_value=owned):
            accounts, intervals = host_guard.ranges()
        self.assertEqual(accounts, [account])
        self.assertEqual(intervals, ((1001, 1001), (100000, 165535)))
        lookup.assert_called_once_with(owned.account)

    def test_primary_and_subordinate_intervals(self):
        intervals = host_guard.merge([(1000, 1000), (100000, 165535),
                                      (165536, 231071), (1002, 1002)])
        self.assertEqual(intervals, ((1000, 1000), (1002, 1002), (100000, 231071)))
        policy = host_guard.policy(intervals, replace=True)
        self.assertIn(b"delete table inet agy_box_host", policy)
        self.assertIn(b"meta skuid { 1000, 1002, 100000-231071 } counter drop", policy)
        self.assertIn(b"policy accept", policy)
        self.assertNotIn(b"drop", host_guard.policy(()))
        with self.assertRaises(ConfigError):
            host_guard.merge([(0, 10)])
