"""Every public command must enter the fixed, secret-free audit boundary."""
import argparse
import unittest

from agy_box_cli import audit, cli


class CLIAuditTests(unittest.TestCase):
    def test_all_public_commands_have_audit_action(self):
        parser = cli.parser()
        commands = next(action.choices for action in parser._actions
                        if isinstance(action, argparse._SubParsersAction))
        self.assertEqual(set(commands), set(audit.ACTIONS) - {"launcher"})
