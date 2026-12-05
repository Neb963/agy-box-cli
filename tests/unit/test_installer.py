"""Bundle verification and action planning; actual TTY and DNF are guest-tested."""
import hashlib
from pathlib import Path
import runpy
import subprocess
import tempfile
import unittest
from unittest.mock import patch


class InstallerTests(unittest.TestCase):
    def setUp(self):
        self.path = Path(__file__).resolve().parents[2] / "install.sh"
        self.module = runpy.run_path(str(self.path))
        self.globals = self.module["inspect_bundle"].__globals__

    def test_bash_entrypoint(self):
        result = subprocess.run(["bash", str(self.path), "--help"],
                                capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0)
        self.assertIn(b"install,update,uninstall,doctor", result.stdout)

    def test_credential_library_dependency_refusal(self):
        missing = subprocess.CompletedProcess([], 1, b"", b"")
        with patch.dict(self.globals, command=unittest.mock.Mock(return_value=missing)):
            self.assertFalse(self.module["verify_package"]())
            self.globals["command"].assert_called_once_with(
                [self.globals["RPM"], "-q", "--whatprovides", "libsecret >= 0.21.8.2"],
                capture=True, allowed=(0, 1), operation="credential library verification")

    def test_pinned_bundle_and_downgrade(self):
        source = "a" * 40
        release = "4." + source + ".fc43"
        data = b"synthetic immutable artifact bytes"
        digest = hashlib.sha256(data).hexdigest()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with patch.dict(self.globals, ROOT=root, SOURCE=source, DIGEST=digest,
                            RELEASE=release, RUN="12", ATTEMPT="1"):
                check = self.module["inspect_bundle"]
                plan = self.module["candidate_action"]
                refused = self.module["Refused"]
                with self.assertRaises(refused):
                    check()
                (root / "qualification.txt").write_text(
                    f"source_commit={source}\nrpm_sha256={digest}\nqualification_run=12\n"
                    "qualification_attempt=1\nsuites=F,L,U,V(setup)\nstatus=operator-acceptance-only\n"
                    f"installer_sha256={hashlib.sha256(self.path.read_bytes()).hexdigest()}\n")
                (root / "agy-box-cli.rpm").write_bytes(data)
                stream, provenance = check()
                with stream:
                    self.assertEqual(stream.read(), data)
                self.assertEqual(provenance, "operator-acceptance-only")
                self.assertEqual(plan(None, "install"), "install")
                self.assertEqual(plan("0.1.0|2." + "b"*40 + ".fc43|noarch", "update"), "upgrade")
                self.assertEqual(plan("0.1.0|3." + "b"*40 + ".fc43|noarch", "update"), "upgrade")
                self.assertEqual(plan("0.1.0|" + release + "|noarch", "install"), "same")
                for installed in ("0.1.0|5." + "b"*40 + ".fc43|noarch",
                                  "0.1.0|4." + "b"*40 + ".fc43|noarch"):
                    with self.assertRaises(refused):
                        plan(installed, "update")
                (root / "agy-box-cli.rpm").write_bytes(data + b"changed")
                with self.assertRaises(refused):
                    check()
