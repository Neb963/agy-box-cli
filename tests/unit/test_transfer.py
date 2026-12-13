"""Transfer contracts; actual filesystem and UID operations live in integration."""
import copy
import io
import sys
import unittest
from unittest.mock import patch

from agy_box_cli import config, execution, transfer, transfer_worker as worker
from agy_box_cli.state import StateError

A = "11111111-1111-4111-8111-111111111111"
C = "33333333-3333-4333-8333-333333333333"
SRC = "0123456789abcdef"
DST = "fedcba9876543210"
NONCE = "1111111122222222"


class TransferTests(unittest.TestCase):
    def manifest(self):
        return {"ids": [A, C], "parents": [True, False, False],
                "old": [False] * 12,
                "new": [True, False, False, False] * 2 + [True, False, True, False]}

    def marker(self):
        return {"version": 1, "src": SRC, "dst": DST, "id": A, "nonce": NONCE,
                "phase": "prepared", "manifest": self.manifest(), "worker": None}

    def test_explicit_canonical_identifiers_and_slots(self):
        for bad in ([], [A, A], ["../etc"], [A.upper().replace("1", "A")], [None]):
            with self.subTest(bad=bad), self.assertRaises((StateError, ValueError)):
                worker.ids_valid(bad)
        self.assertEqual(worker.components([A, C])[4], (("conversations", C + ".db"), False))
        self.assertEqual(worker.components([A, C])[9], (("brain", C), True))
        self.assertEqual(worker.components([A, C])[10], (("annotations", A + ".pbtxt"), False))
        for name in ("/etc/passwd", "brain/../secret", "brain//x", "brain/./x", "brain/\x00x"):
            with self.subTest(name=name), self.assertRaises(StateError):
                worker.archive_path(name)

    def test_manifest_and_marker_strict_validation(self):
        self.assertEqual(transfer.validate_marker(self.marker()), self.marker())
        for field, value in (("src", DST), ("phase", "started"), ("version", True),
                             ("id", C), ("worker", {"box": SRC, "nonce": NONCE, "action": "publish"})):
            marker = self.marker()
            marker[field] = value
            with self.subTest(field=field), self.assertRaises((StateError, ValueError)):
                transfer.validate_marker(marker)
        for key, index, value in (("new", 1, True), ("old", 8, True),
                                  ("parents", 0, False), ("old", 0, 1)):
            manifest = self.manifest()
            manifest[key][index] = value
            with self.subTest(key=key, index=index), self.assertRaises(StateError):
                worker.validate_manifest(manifest)

    def test_fixed_worker_lease_and_offline_arguments(self):
        marker = self.marker()
        marker["worker"] = {"box": DST, "nonce": NONCE, "action": "publish"}
        box = config.Box(DST, "test", "#abcdef", "se-got-wg-001",
                         "/srv/projects", 1001, 1002, 100000, 100000)
        with patch("agy_box_cli.runtime.mount_properties", return_value=()):
            args = transfer.arguments(box, marker, "publish", marker["manifest"])
        self.assertIn("--property=PrivateNetwork=yes", args)
        self.assertIn("--property=RestrictNamespaces=yes", args)
        self.assertIn("--property=ProtectHome=read-only", args)
        self.assertIn("--property=ReadWritePaths=" + box.home, args)
        self.assertIn("--uid=1001", args)
        self.assertTrue(any("check-worker " + DST + " " + NONCE + " publish" in arg for arg in args))
        self.assertTrue(all(not arg.startswith("DBUS_SESSION_BUS_ADDRESS=") for arg in args))
        with patch("agy_box_cli.transfer.os.geteuid", return_value=0), \
             patch("agy_box_cli.transfer.require_clear"), \
             patch("agy_box_cli.transfer.pending", return_value=marker), \
             patch("agy_box_cli.management.pending_create", return_value=None), \
             patch("agy_box_cli.execution._intent", return_value=None), \
             patch("agy_box_cli.lifecycle.require_available"), \
             patch("agy_box_cli.management.load_box") as load:
            transfer.check_worker(DST, NONCE, "publish")
            load.assert_called_once_with(DST)
            with self.assertRaises(StateError):
                transfer.check_worker(SRC, NONCE, "publish")
            marker["worker"] = None
            with self.assertRaises(StateError):
                transfer.check_worker(DST, NONCE, "publish")

    def test_both_identities_excluded_from_all_execution(self):
        marker = self.marker()
        with patch("agy_box_cli.transfer.pending", return_value=marker), \
             patch("agy_box_cli.lifecycle.excluded", return_value=False), \
             patch("agy_box_cli.execution._intent", return_value=None):
            self.assertTrue(execution.excluded(SRC))
            self.assertTrue(execution.excluded(DST))
            self.assertFalse(execution.excluded("2222222222222222"))
        with patch("agy_box_cli.transfer.pending", return_value=marker), \
             patch("agy_box_cli.execution.os.geteuid", return_value=0), \
             patch("agy_box_cli.execution._intent",
                   side_effect=lambda identifier, kind: execution.Intent(identifier, NONCE)
                   if kind == "start" else None):
            with self.assertRaisesRegex(StateError, "copy --recover"):
                execution.check_start(execution.Intent(SRC, NONCE))

    def test_source_plan_explicit_unresolved(self):
        plan = {"ids": [A, C], "workspace": ["/srv/projects/alpha"],
                "unresolved": ["database:" + C], "generation": "0" * 64, "size": 20,
                "entries": 2, "largest_database": 12,
                "scratch_space": {"available": 1048576, "block_size": 4096, "filesystem": 42}}
        self.assertEqual(transfer.validate_plan(plan, A), plan)
        for key, value in (("ids", [C]), ("workspace", ["relative"]),
                           ("unresolved", ["unknown:" + C]), ("unresolved", ["brain:../etc"])):
            bad = copy.deepcopy(plan)
            bad[key] = value
            with self.subTest(key=key, value=value), self.assertRaises(StateError):
                transfer.validate_plan(bad, A)

    def test_capacity_estimate_combines_overlapping_allocations_on_one_filesystem(self):
        spool = {"available": 500000, "block_size": 4096, "filesystem": 1}
        staging = dict(spool, filesystem=2)
        scratch = dict(spool, available=2000000, filesystem=3)
        plan = {"size": 200000, "entries": 16, "largest_database": 39000, "scratch_space": scratch}
        transfer._check_transfer_space(plan, staging, spool)
        with self.assertRaisesRegex(StateError, "destination stage"):
            transfer._check_transfer_space(plan, dict(staging, filesystem=1), spool)
        with self.assertRaisesRegex(StateError, "source snapshot"):
            transfer._check_transfer_space(dict(plan, scratch_space=dict(scratch, filesystem=1)), staging, spool)

    def test_pipe_relay_preserves_bytes_and_drains_diagnostics(self):
        data = bytes(range(256)) * 8192
        output = io.BytesIO()
        source = io.BytesIO(data)
        code, control, errors = transfer.stream_worker(
            [sys.executable, "-I", "-c",
             "import sys; sys.stderr.buffer.write(b'x'*100000); "
             "sys.stdout.buffer.write(sys.stdin.buffer.read())"],
            input_file=source, output_file=output)
        self.assertEqual((code, control, errors), (0, b"", b"x" * 4096))
        self.assertEqual(output.getvalue(), data)

    def test_pipe_relay_control_bound_and_early_refusal(self):
        with patch("agy_box_cli.transfer.MAX_CONTROL", 64):
            with self.assertRaisesRegex(StateError, "exceeds bound"):
                transfer.stream_worker([sys.executable, "-I", "-c", "print('x'*128)"])
        code, control, errors = transfer.stream_worker(
            [sys.executable, "-I", "-c",
             "import sys; print('AGY conversation store is not initialized', file=sys.stderr); sys.exit(3)"],
            input_file=io.BytesIO(b"x" * 1048576))
        self.assertEqual((code, control), (3, b""))
        self.assertEqual(errors, b"AGY conversation store is not initialized\n")
