"""Verify that the desktop fixture observes persisted cookies without locking Chromium's DB."""
from contextlib import closing
from pathlib import Path
import runpy
import sqlite3
import tempfile
from types import SimpleNamespace
import unittest


FIXTURE = runpy.run_path(str(Path(__file__).resolve().parents[1] / "integration" / "desktop_ci.py"))
CHECK = FIXTURE["check_cookie_storage"]


class DesktopCookieTests(unittest.TestCase):
    def test_persistent_cookie_in_wal_with_an_unused_alternate_store(self):
        with tempfile.TemporaryDirectory() as directory:
            box = SimpleNamespace(home=directory, account="synthetic-account")
            profile = Path(directory) / ".config/chromium/Default"
            (profile / "Network").mkdir(parents=True)
            (profile / "Network/Cookies").touch()
            persistent = profile / "Cookies"
            with closing(sqlite3.connect(persistent)) as writer:
                self.assertEqual(writer.execute("PRAGMA journal_mode=WAL").fetchone()[0], "wal")
                writer.execute("CREATE TABLE cookies (name TEXT, value TEXT, encrypted_value BLOB)")
                writer.execute("INSERT INTO cookies VALUES ('agy_ci', '', ?)", (b"synthetic ciphertext",))
                writer.commit()
                self.assertTrue(persistent.with_name("Cookies-wal").is_file())
                original = {path.name: path.read_bytes() for path in profile.glob("Cookies*")}
                self.assertTrue(CHECK(box))
                self.assertEqual(original, {path.name: path.read_bytes() for path in profile.glob("Cookies*")})
                writer.execute("UPDATE cookies SET value = 'plaintext'")
                writer.commit()
                with self.assertRaisesRegex(AssertionError, "not encrypted at rest"):
                    CHECK(box)

    def test_live_rollback_transaction_is_not_read_as_a_commit(self):
        with tempfile.TemporaryDirectory() as directory:
            box = SimpleNamespace(home=directory, account="synthetic-account")
            profile = Path(directory) / ".config/chromium/Default"
            profile.mkdir(parents=True)
            with closing(sqlite3.connect(profile / "Cookies")) as writer:
                writer.execute("CREATE TABLE cookies (name TEXT, value TEXT, encrypted_value BLOB)")
                writer.execute("INSERT INTO cookies VALUES ('agy_ci', '', ?)", (b"synthetic ciphertext",))
                self.assertFalse(CHECK(box))
                self.assertTrue((profile / "Cookies-journal").is_file())
                writer.commit()
                self.assertTrue(CHECK(box))
