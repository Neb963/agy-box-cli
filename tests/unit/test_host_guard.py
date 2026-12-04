import unittest

from agy_box_cli import host_guard
from agy_box_cli.config import ConfigError


class GuardTests(unittest.TestCase):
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
