import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

from agy_box_cli import config, conversations as conv, execution
from agy_box_cli.state import StateError

A = "11111111-1111-4111-8111-111111111111"
B = "22222222-2222-4222-8222-222222222222"
C = "33333333-3333-4333-8333-333333333333"
HEADER = "Saved conversations: 1 (total 40.0 KB)\n\nID SIZE MODIFIED STATUS TITLE\n"
ROW = A + "  40.0 KB  2026-12-04 15:24  idle    First fixture\n"


class ConversationTests(unittest.TestCase):
    def test_native_list_strict(self):
        row, = conv.parse_list((HEADER + ROW).encode())
        self.assertEqual((row.id, row.size, row.modified, row.status, row.title),
                         (A, "40.0 KB", "2026-12-04 15:24", "idle", "First fixture"))
        self.assertEqual(conv.parse_list(b"No saved conversations.\n"), [])
        self.assertEqual(conv.parse_list(b"No saved conversations found.\n"), [])
        for raw in (HEADER, HEADER + ROW + ROW, HEADER + ROW.replace(A, "../etc"),
                    HEADER + ROW.replace("idle", "other"),
                    HEADER + ROW.replace("2026-12-04", "2026-99-04")):
            with self.subTest(raw=raw), self.assertRaises((StateError, ValueError)):
                conv.parse_list(raw.encode())

    def test_local_workspace_uri_and_dependencies(self):
        self.assertEqual(conv.workspace_uri("file:///srv/projects/a%20b"), "/srv/projects/a b")
        for value in ("file://other/srv/projects/a", "https://example.com/a",
                      "file:///srv/../etc", "file:///bad%00path", "file:///bad%xx", "file:///a\nb"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                conv.workspace_uri(value)
        index = {A: ("a", ["/srv/projects/a"], None),
                 B: ("b", ["/srv/projects/a"], A), C: ("c", None, B)}
        self.assertEqual(conv.dependencies(index, A, {A, B}),
                         [{"id": B, "present": True}, {"id": C, "present": False}])
        index[A] = ("a", None, C)
        self.assertIsNone(conv.dependencies(index, A, {A, B, C}))
        self.assertIsNone(conv.dependencies(None, A, {A}))

    def test_metadata_real_sqlite_and_no_index_mutation(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            db_path = path / "conversation_summaries.db"
            with sqlite3.connect(db_path) as db:
                db.execute("CREATE TABLE conversation_summaries (conversation_id TEXT PRIMARY KEY,"
                           " title TEXT, workspace_uris TEXT, parent_conversation_id TEXT)")
                for identifier, parent in ((A, ""), (B, A)):
                    db.execute("INSERT INTO conversation_summaries VALUES (?,?,?,?)",
                               (identifier, "synthetic", json.dumps(["file:///srv/projects/a"]), parent))
            before = db_path.read_bytes()
            index = conv.summary(path)
            self.assertEqual(index[A], ("synthetic", ["/srv/projects/a"], None))
            self.assertEqual(index[B][2], A)
            self.assertEqual(db_path.read_bytes(), before)
            db_path.rename(path / "other.db")
            db_path.symlink_to(path / "other.db")
            self.assertIsNone(conv.summary(path))

    def test_per_conversation_workspace_fallback(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / (A + ".db")
            # Observed field 6 root ID and field 7 file URI.
            metadata = b"\x32\x24" + A.encode() + b"\x3a\x16file:///srv/projects/a"
            with sqlite3.connect(path) as db:
                db.execute("CREATE TABLE trajectory_meta (cascade_id TEXT, trajectory_type INTEGER, source INTEGER)")
                db.execute("INSERT INTO trajectory_meta VALUES (?,4,17)", (A,))
                db.execute("CREATE TABLE trajectory_metadata_blob (id TEXT PRIMARY KEY, data BLOB)")
                db.execute("INSERT INTO trajectory_metadata_blob VALUES ('main',?)", (metadata,))
            self.assertEqual(conv.conversation_workspace(path, A), ["/srv/projects/a"])
            self.assertIsNone(conv.conversation_workspace(path, B))

    def test_private_home_and_inherited_internal_modes(self):
        with tempfile.TemporaryDirectory() as temp:
            home = Path(temp)
            conv._directory(home, private=True)
            directory = home / "nested"
            directory.mkdir()
            directory.chmod(0o775)
            conv._directory(directory)
            with self.assertRaises(StateError):
                conv._directory(directory, private=True)
            file = directory / "fixture.db"
            file.touch()
            file.chmod(0o664)
            conv._regular(file)
            (directory / "link.db").symlink_to(file)
            with self.assertRaises(StateError):
                conv._regular(directory / "link.db")
            import os
            os.link(file, directory / "hardlink.db")
            with self.assertRaises(StateError):
                conv._regular(file)

    def test_worker_boundary_contract(self):
        box = config.Box("0123456789abcdef", "test", "#abcdef", "se-got-wg-001",
                         "/srv/projects", 1001, 1002, 100000, 100000)
        intent = execution.Intent(box.id, "fedcba9876543210")
        args = execution.inspection_arguments(box, intent)
        for arg in ("--property=PrivateNetwork=yes", "--property=ProtectHome=read-only",
                    "--property=RestrictAddressFamilies=AF_UNIX", "--property=NoNewPrivileges=yes"):
            self.assertIn(arg, args)
        self.assertNotIn("DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1001/bus", args)
        self.assertEqual(args[-4:], ("/usr/bin/python3", "-I", "-m", "agy_box_cli.conversations"))
        self.assertRaises(StateError, conv.validate_result, {"initialized": False, "conversations": [{}]})
