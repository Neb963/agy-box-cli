from contextlib import nullcontext
import unittest
from unittest.mock import patch

from agy_box_cli import agy_binary, config
from agy_box_cli.state import StateError


class SharedBinaryTests(unittest.TestCase):
    def test_digest_and_intent(self):
        old, new = "a" * 64, "b" * 64
        self.assertEqual(agy_binary.validate_digest(old), old)
        for bad in (None, "", "a" * 63, "A" * 64, "g" * 64, "a" * 64 + "\n"):
            with self.subTest(bad=bad), self.assertRaises(config.ConfigError):
                agy_binary.validate_digest(bad)
        for previous in ("", old):
            intent = agy_binary.Update(previous, new)
            self.assertEqual(config.parse_record(config.encode_record(intent), agy_binary.Update), intent)
        with self.assertRaises(config.ConfigError):
            agy_binary.Update(new, new)

    def test_receipt_only_migration_preserves_quiescence_for_binary_changes(self):
        installed, different = "a" * 64, "b" * 64
        for expected in (installed, different):
            with self.subTest(expected=expected), patch.object(agy_binary.management, "_root"), \
                    patch.object(agy_binary.management, "ensure_initialized"), \
                    patch.object(agy_binary, "mutation_lock", return_value=nullcontext()), \
                    patch.object(agy_binary, "open_trusted_directory", side_effect=[nullcontext(10), nullcontext(11)]), \
                    patch.object(agy_binary, "pending", return_value=None), \
                    patch.object(agy_binary, "_hash", return_value=installed), \
                    patch.object(agy_binary, "atomic_write") as write, \
                    patch.object(agy_binary, "_quiescent", side_effect=StateError("Incomplete box")) as quiescent:
                if expected == installed:
                    self.assertEqual(agy_binary.update("promote", expected), installed)
                    write.assert_called_once_with(11, agy_binary.APPROVED, installed.encode("ascii"))
                    quiescent.assert_not_called()
                else:
                    with self.assertRaisesRegex(StateError, "Incomplete box"):
                        agy_binary.update("promote", expected)
                    quiescent.assert_called_once()
                    write.assert_not_called()
