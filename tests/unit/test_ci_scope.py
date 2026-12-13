"""Impact selection and immutable RPM reuse for the Actions workflows."""
import hashlib
import io
import os
from pathlib import Path
import runpy
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch
from urllib.error import HTTPError
from zipfile import ZipFile


ROOT = Path(__file__).resolve().parents[2]
SCOPE = runpy.run_path(str(ROOT / "scripts" / "ci_scope.py"))
ARTIFACT = runpy.run_path(str(ROOT / "scripts" / "fedora_candidate.py"))


class ScopeTests(unittest.TestCase):
    def test_select_whole_change_with_shared_fallback(self):
        classify = SCOPE["affected"]
        self.assertEqual(classify(["todo.md", "tests/unit/test_args.py"]), set())
        self.assertEqual(classify(["tests/integration/network_ci.py"]), {"network"})
        self.assertEqual(classify(["agy_box_cli/resolver.py"]), {"network", "package"})
        self.assertEqual(classify(["README.md", "tests/integration/setup_ci.py"]), {"package"})
        self.assertEqual(classify(["tests/integration/network_ci.py", "packaging/agy-box-cli.spec"]),
                         SCOPE["ALL"])
        self.assertEqual(classify(["todo.md", ".github/workflows/fedora.yml"]), SCOPE["ALL"])

    def test_event_base_and_safe_fallback(self):
        plan = SCOPE["plan"]
        head = "b" * 40
        base = "a" * 40

        def compare(before, after):
            self.assertEqual((before, after), (base, head))
            return ["phases.md", "memory.md"]

        self.assertEqual(plan("push", {"before": base}, head, compare=compare), (False, set()))
        self.assertEqual(plan("pull_request", {"pull_request": {"base": {"sha": base}}}, head,
                              compare=compare), (False, set()))
        self.assertEqual(plan("push", {"before": base}, head, compare=lambda *_: ["tests/unit/test_args.py"]),
                         (True, set()))
        self.assertEqual(plan("push", {"before": base}, head, compare=lambda *_: None), (True, SCOPE["ALL"]))
        self.assertEqual(plan("pull_request", {}, head, compare=compare), (True, SCOPE["ALL"]))

    def test_real_diff_includes_both_sides_of_rename(self):
        compare = SCOPE["compared_paths"]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)

            def git(*args):
                return subprocess.check_output(["git", "-C", directory, *args], text=True).strip()

            git("init", "-q")
            git("config", "user.name", "CI fixture")
            git("config", "user.email", "fixture@example.test")
            (root / "previous.py").write_text("value = 1\n")
            git("add", "previous.py")
            git("commit", "-qm", "base")
            base = git("rev-parse", "HEAD")
            git("mv", "previous.py", "README.md")
            git("commit", "-qm", "rename")
            head = git("rev-parse", "HEAD")
            run = subprocess.run
            with patch("subprocess.run", side_effect=lambda args, **kwargs: run(
                    [args[0], "-C", directory, *args[1:]], **kwargs)):
                self.assertEqual(set(compare(base, head)), {"previous.py", "README.md"})
            self.assertIsNone(compare("0" * 40, head))

    def test_manual_supplements_do_not_claim_fast_or_build_evidence(self):
        plan = SCOPE["plan"]
        for group, result in (("identity", (False, {"identity"})), ("network", (False, {"network"})),
                              ("package", (True, {"package"})), ("full", (True, SCOPE["ALL"]))):
            with self.subTest(group=group):
                self.assertEqual(plan("workflow_dispatch", {}, "b" * 40, group), result)
        with self.assertRaises(ValueError):
            plan("workflow_dispatch", {}, "b" * 40, "unknown")


class CandidateArchiveTests(unittest.TestCase):
    def test_signed_download_does_not_forward_or_log_authorization(self):
        download = ARTIFACT["download_archive"]
        target = "https://artifacts.example.test/result.zip?signature=synthetic"
        origin = "https://api.github.com/repos/Neb963/agy-box-cli/actions/artifacts/123/zip"
        opener = Mock()
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, GH_TOKEN="synthetic"), \
                patch.dict(download.__globals__, build_opener=lambda *_: opener):
            output = Path(directory) / "artifact.zip"
            for status in (200, 403):
                with self.subTest(status=status):
                    opener.open.reset_mock()
                    redirect = HTTPError(origin, 302, "", {"Location": target}, io.BytesIO())
                    result = io.BytesIO(b"archive") if status == 200 else HTTPError(
                        target, status, target, {}, io.BytesIO())
                    opener.open.side_effect = [redirect, result]
                    if status == 200:
                        download(123, 7, output)
                        self.assertEqual(output.read_bytes(), b"archive")
                    else:
                        with self.assertRaisesRegex(ValueError, r"^GitHub archive download failed \(HTTP 403\)$"):
                            download(123, 7, output)
                    initial, follow = opener.open.call_args_list
                    self.assertEqual(initial.args[0].full_url, origin)
                    self.assertEqual(initial.args[0].get_header("Authorization"), "Bearer synthetic")
                    self.assertEqual(follow.args, (target,))

    def test_only_exact_archive_and_rpm_bytes_are_reused(self):
        install = ARTIFACT["install_checked_archive"]
        rpm = b"synthetic immutable RPM"
        pin = hashlib.sha256(rpm).hexdigest() + "  agy-box-cli.rpm\n"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            archive, output = root / "input.zip", root / "output"
            for expected, checked_pin, extras in (
                ("Development archive differs", pin, False),
                ("Tested RPM checksum", "0" * 64 + "  agy-box-cli.rpm\n", False),
                ("Unexpected development archive contents", pin, True),
                (None, pin, False),
            ):
                with self.subTest(expected=expected), ZipFile(archive, "w") as bundle:
                    bundle.writestr("agy-box-cli.rpm", rpm)
                    bundle.writestr("agy-box-cli.rpm.sha256", checked_pin)
                    if extras:
                        bundle.writestr("../foreign", "unexpected")
                digest = hashlib.sha256(archive.read_bytes()).hexdigest()
                if expected:
                    with self.assertRaisesRegex(ValueError, expected):
                        install(archive, output, "0" * 64 if expected.startswith("Development") else digest)
                    self.assertFalse(output.exists())
                else:
                    install(archive, output, digest)
                    self.assertEqual((output / "agy-box-cli.rpm").read_bytes(), rpm)
                    self.assertEqual((output / "agy-box-cli.rpm.sha256").read_text(), pin)
            self.assertFalse((root / "foreign").exists())
