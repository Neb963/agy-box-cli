import unittest

from agy_box_cli import agy_binary, config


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
