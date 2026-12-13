import contextlib
import errno
import fcntl
import io
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from agy_box_cli import cli, config, native, state


VALID = b'version = 1\noperator = "synthetic"\noperator_uid = 1000\nworkspace_root = "/srv/projects"\nproject_gid = 999\n'


class ConfigTests(unittest.TestCase):
    def test_valid(self):
        self.assertEqual(config.parse_config(VALID),
                         config.Config("synthetic", 1000, "/srv/projects", 999))
        self.assertEqual(config.validate_box_id("0123456789abcdef"), "0123456789abcdef")

    def test_reject_invalid_configs(self):
        for data in (b"", VALID + b'other = "x"\n', VALID + b'version = 1\n',
                     VALID.replace(b"1", b"true", 1), VALID.replace(b"1", b"2", 1),
                     VALID.replace(b"synthetic", b"root"), VALID.replace(b"synthetic", b"agy-box-a"),
                     VALID.replace(b"/srv/projects", b"relative"),
                     VALID.replace(b"/srv/projects", b"/srv/../etc"),
                     VALID.replace(b"/srv/projects", b"/"), b"\xff", b"x" * 65537):
            with self.subTest(data=data[:60]), self.assertRaises(config.ConfigError):
                config.parse_config(data)

    def test_reject_invalid_ids(self):
        for value in ("../etc", "0123456789ABCDEf", "", "-x", None, "a" * 17):
            with self.subTest(value=value), self.assertRaises(config.ConfigError):
                config.validate_box_id(value)


class StateTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.fd = os.open(self.root, os.O_DIRECTORY | os.O_RDONLY)
        self.addCleanup(os.close, self.fd)
        self.uid = os.getuid()

    def write(self, name, content):
        state.atomic_write(self.fd, name, content, owner=self.uid)

    def read(self, name, limit=64):
        return state.read_private_file(self.fd, name, limit, owner=self.uid)

    def test_atomic_replacement_and_permissions(self):
        self.write("config", b"old")
        first = (self.root / "config").stat().st_ino
        self.write("config", b"new")
        self.assertEqual(self.read("config"), b"new")
        self.assertNotEqual(first, (self.root / "config").stat().st_ino)
        self.assertEqual((self.root / "config").stat().st_mode & 0o777, 0o600)
        self.assertEqual(sorted(p.name for p in self.root.iterdir()), ["config"])
        with self.assertRaises(state.StateError):
            self.read("config", 2)

    def test_failed_replace_preserves_previous_file(self):
        self.write("config", b"old")
        with patch("agy_box_cli.state.os.replace", side_effect=OSError("synthetic failure")):
            with self.assertRaises(OSError):
                self.write("config", b"new")
        self.assertEqual(self.read("config"), b"old")
        self.assertEqual([p.name for p in self.root.iterdir()], ["config"])

    def test_reject_symlink_hardlink_fifo_and_unsafe_mode(self):
        self.write("target", b"untouched")
        (self.root / "sym").symlink_to("target")
        os.link(self.root / "target", self.root / "hard")
        os.mkfifo(self.root / "fifo", 0o600)
        (self.root / "public").touch(mode=0o644)
        (self.root / "public").chmod(0o644)
        for name in ("sym", "hard", "fifo", "public", "../escape"):
            with self.subTest(name=name):
                with self.assertRaises((OSError, state.StateError)):
                    self.read(name)
                with self.assertRaises((OSError, state.StateError)):
                    self.write(name, b"bad")
        self.assertEqual((self.root / "target").read_bytes(), b"untouched")

    def test_reject_writable_directory(self):
        self.root.chmod(0o777)
        try:
            with self.assertRaises(state.StateError):
                self.write("config", b"no")
        finally:
            self.root.chmod(0o700)

    def test_lock_excludes_independent_process_and_preserves_inode(self):
        with state._lock(self.fd, owner=self.uid, operation="copy"):
            inode = (self.root / state.LOCK_NAME).stat().st_ino
            child = subprocess.run(
                [sys.executable, "-c",
                 "import fcntl,sys; f=open(sys.argv[1], 'r+'); "
                 "fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)",
                 str(self.root / state.LOCK_NAME)],
                capture_output=True, timeout=5,
            )
            self.assertNotEqual(child.returncode, 0)
            self.assertIn(b"BlockingIOError", child.stderr)
            with self.assertRaisesRegex(state.StateError, "Busy with copy"):
                with state._lock(self.fd, owner=self.uid, timeout=0):
                    self.fail("double acquisition")
        with state._lock(self.fd, owner=self.uid, timeout=0):
            self.assertEqual((self.root / state.LOCK_NAME).stat().st_ino, inode)

    def test_system_root_group_exception_is_narrow(self):
        for uid, gid, mode, root, allowed in (
            (0, 0, 0o775, True, True),
            (0, 0, 0o775, False, False),
            (0, 99, 0o775, True, False),
            (99, 0, 0o775, True, False),
            (0, 0, 0o777, True, False),
            (0, 0, 0o755, True, True),
        ):
            with self.subTest(uid=uid, gid=gid, mode=mode, root=root):
                info = SimpleNamespace(st_mode=stat.S_IFDIR | mode, st_uid=uid, st_gid=gid)
                with (patch("agy_box_cli.state.os.fstat", return_value=info),
                      patch("agy_box_cli.state.os.getxattr",
                            side_effect=OSError(errno.ENODATA, "no ACL"))):
                    if allowed:
                        state._check_directory(self.fd, 0, system_root=root)
                    else:
                        with self.assertRaises(state.StateError):
                            state._check_directory(self.fd, 0, system_root=root)

    def test_system_root_rejects_extended_or_unreadable_acl(self):
        info = SimpleNamespace(st_mode=stat.S_IFDIR | 0o775, st_uid=0, st_gid=0)
        with patch("agy_box_cli.state.os.fstat", return_value=info):
            with patch("agy_box_cli.state.os.getxattr", return_value=b"synthetic ACL"):
                with self.assertRaisesRegex(state.StateError, "extended access ACL"):
                    state._check_directory(self.fd, 0, system_root=True)
            with patch("agy_box_cli.state.os.getxattr",
                       side_effect=OSError(errno.EACCES, "unreadable")):
                with self.assertRaisesRegex(state.StateError, "Cannot verify"):
                    state._check_directory(self.fd, 0, system_root=True)

    def test_atomic_write_never_replaces_lock_inode(self):
        with state._lock(self.fd, owner=self.uid):
            inode = (self.root / state.LOCK_NAME).stat().st_ino
            with self.assertRaisesRegex(state.StateError, "must never be replaced"):
                self.write(state.LOCK_NAME, b"unsafe")
            self.assertEqual((self.root / state.LOCK_NAME).stat().st_ino, inode)

    def test_lock_rejects_symlink(self):
        (self.root / state.LOCK_NAME).symlink_to("/dev/null")
        with self.assertRaises(OSError):
            with state._lock(self.fd, owner=self.uid, timeout=0):
                self.fail("unsafe lock")


class NativeTests(unittest.TestCase):
    def test_absolute_executable_and_clean_environment(self):
        with tempfile.TemporaryDirectory() as directory:
            fake = Path(directory) / "id"
            fake.write_text("#!/bin/sh\nexit 99\n")
            fake.chmod(0o755)
            with patch.dict(os.environ, {"PATH": directory, "GITHUB_TOKEN": "synthetic"}):
                self.assertEqual(native.run_tool(native.Tool.ID, ("-u",)).strip(),
                                 str(os.getuid()).encode())
            with patch("agy_box_cli.native.subprocess.run", wraps=subprocess.run) as call:
                native.run_tool(native.Tool.ID, ("-u",))
                kwargs = call.call_args.kwargs
                self.assertFalse(kwargs["shell"])
                self.assertTrue(kwargs["close_fds"])
                self.assertEqual(kwargs["cwd"], "/")
                self.assertNotIn("GITHUB_TOKEN", kwargs["env"])

    def test_reject_arbitrary_executable_and_redact_errors(self):
        with self.assertRaises(TypeError):
            native.run_tool("/bin/sh")
        with self.assertRaises(ValueError):
            native.run_tool(native.Tool.ID, ("bad\x00arg",))
        with self.assertRaisesRegex(native.NativeError, r"^ID: failed \(exit \d+\)$"):
            native.run_tool(native.Tool.ID, ("--invalid-synthetic-private-value",))

    def test_timeout_redacted(self):
        with patch("agy_box_cli.native.subprocess.run",
                   side_effect=subprocess.TimeoutExpired("synthetic-private-value", 1)):
            with self.assertRaisesRegex(native.NativeError, "^ID: timed out$"):
                native.run_tool(native.Tool.ID)


class CliTests(unittest.TestCase):
    def test_all_operations_refuse_without_mutation(self):
        commands = [[], ["open", "box"],
                    ["delete", "box"]]
        for argv in commands:
            with self.subTest(argv=argv), contextlib.redirect_stderr(io.StringIO()) as err:
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(cli.main(argv), 3)
                self.assertIn("no changes made", err.getvalue())

    def test_management_commands_require_root(self):
        with patch("agy_box_cli.management.os.geteuid", return_value=1000), \
             patch("agy_box_cli.management.mutation_lock") as lock, \
             contextlib.redirect_stderr(io.StringIO()) as err:
            for args in (["auth", "refresh", "box"], ["conversations", "box"],
                         ["copy", "a", "b", "id"], ["copy", "--recover"]):
                self.assertEqual(cli.main(args), 3)
                self.assertIn("sudo", err.getvalue())
            lock.assert_not_called()

    def test_help_version_invalid_arguments(self):
        for argv, status in ((["--help"], 0), (["--version"], 0), (["open"], 2),
                             (["--ver"], 2), (["open", "box", "unexpected"], 2),
                             (["copy", "a", "b", "id", "--over"], 2),
                             (["copy", "a", "b"], 2), (["copy", "--recover", "--overwrite"], 2),
                             (["copy", "a", "b", "id", "--recover"], 2)):
            with self.subTest(argv=argv), contextlib.redirect_stdout(io.StringIO()):
                with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as result:
                    cli.main(argv)
                self.assertEqual(result.exception.code, status)


if __name__ == "__main__":
    unittest.main()
