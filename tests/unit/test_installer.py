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

    def test_action_default_and_unknown_choice(self):
        main = self.module["main"]
        for installed, inputs, doctors in ((None, ["typo", "4"], 1), (None, ["0"], 0),
                                           ("installed", [""], 0), ("installed", ["typo", "0"], 0)):
            with self.subTest(installed=installed, inputs=inputs), \
                 patch.dict(self.globals, preflight=unittest.mock.Mock(),
                            package=unittest.mock.Mock(return_value=installed),
                            doctor=unittest.mock.Mock(return_value=0)), \
                 patch("sys.argv", ["install.sh"]), patch("builtins.input", side_effect=inputs) as read:
                self.assertEqual(main(), 0)
                self.assertEqual(read.call_count, len(inputs))
                self.assertEqual(self.globals["doctor"].call_count, doctors)

    def test_credential_library_dependency_refusal(self):
        for rc, version, expected in (
            (1, b"", False), (0, b"0.21.7\n", False),
            (0, b"0.21.8\n", False), (0, b"0.21.8.1\n", False),
            (0, b"0.21.8.2\n", True), (0, b"0.21.9\n", True),
            (0, b"1.0\n", True), (0, b"0.21.8.2\n0.21.7\n", False),
            (0, b"malformed\n", False),
        ):
            with self.subTest(version=version, rc=rc):
                result = subprocess.CompletedProcess([], rc, version, b"")
                with patch.dict(self.globals, command=unittest.mock.Mock(return_value=result)):
                    self.assertEqual(self.module["credential_library"](), expected)
                    self.globals["command"].assert_called_once_with(
                        [self.globals["RPM"], "-q", "--qf", "%{VERSION}\n", "libsecret.x86_64"],
                        capture=True, allowed=(0, 1), operation="credential library verification")
        missing = subprocess.CompletedProcess([], 1, b"", b"")
        with patch.dict(self.globals, command=unittest.mock.Mock(return_value=missing)):
            self.assertFalse(self.module["verify_package"]())
            self.assertEqual(self.globals["command"].call_count, 1)

    def test_doctor_refuses_readiness_when_legacy_package_has_maintenance_marker(self):
        state = {"initialized": True, "workspace": None, "checks": [], "boxes": [], "ready": True}
        for returncode, status in ((0, 0), (3, 3)):
            test = unittest.mock.Mock(return_value=subprocess.CompletedProcess([], returncode))
            with self.subTest(returncode=returncode), patch.dict(
                    self.globals, preflight=unittest.mock.Mock(), verify_package=lambda: True,
                    package=lambda: "synthetic", setup_state=lambda check: state, command=test):
                self.assertEqual(self.module["doctor"](), status)
                test.assert_called_once()
                self.assertEqual(test.call_args.kwargs["allowed"], (0, 3))

    def test_pinned_bundle_and_downgrade(self):
        source = "a" * 40
        release = "6." + source + ".fc43"
        data = b"synthetic immutable artifact bytes"
        digest = hashlib.sha256(data).hexdigest()
        suites = self.module["SUITES"]
        installer = hashlib.sha256(self.path.read_bytes()).hexdigest()
        evidence = hashlib.sha256(f"operator-acceptance-only\n{suites}\n{digest}\n{installer}\n".encode()).hexdigest()
        run = {"id": 12, "run_attempt": 1, "head_sha": source, "head_branch": "main",
               "head_repository": {"full_name": "Neb963/agy-box-cli"},
               "path": ".github/workflows/fedora.yml", "event": "workflow_dispatch",
               "status": "completed", "conclusion": "success"}
        names = sorted(self.module["REQUIRED_JOBS"] | {"Acceptance evidence " + evidence})
        jobs = {"total_count": len(names), "jobs": [{"name": name, "head_sha": source,
                "status": "completed", "conclusion": "success"} for name in names]}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with patch.dict(self.globals, ROOT=root, SOURCE=source, DIGEST=digest,
                            RELEASE=release, RUN="12", ATTEMPT="1",
                            _qualification_json=lambda url: jobs if "/jobs?" in url else run):
                check = self.module["inspect_bundle"]
                plan = self.module["candidate_action"]
                refused = self.module["Refused"]
                with self.assertRaises(refused):
                    check()
                (root / "qualification.txt").write_text(
                    f"source_commit={source}\nrpm_sha256={digest}\nqualification_run=12\n"
                    f"qualification_attempt=1\nsuites={suites}\nstatus=operator-acceptance-only\n"
                    f"installer_sha256={installer}\n")
                (root / "agy-box-cli.rpm").write_bytes(data)
                stream, provenance = check()
                with stream:
                    self.assertEqual(stream.read(), data)
                self.assertEqual(provenance, "operator-acceptance-only")
                with patch.dict(run, head_branch="foreign"):
                    with self.assertRaises(refused):
                        check()
                with patch.dict(jobs["jobs"][0], conclusion="skipped"):
                    with self.assertRaises(refused):
                        check()
                record = root / "qualification.txt"
                approved = record.read_text()
                for changed in (approved.replace(suites, "F,L,U,V(setup)"),
                                approved.replace("operator-acceptance-only", "released")):
                    record.write_text(changed)
                    with self.assertRaises(refused):
                        check()
                record.write_text(approved)
                self.assertEqual(plan(None, "install"), "install")
                self.assertEqual(plan("0.1.0|2." + "b"*40 + ".fc43|noarch", "update"), "upgrade")
                self.assertEqual(plan("0.1.0|3." + "b"*40 + ".fc43|noarch", "update"), "upgrade")
                self.assertEqual(plan("0.1.0|" + release + "|x86_64", "install"), "same")
                self.assertEqual(plan("0.1.0|4." + "b"*40 + ".fc43|noarch", "update"), "upgrade")
                for installed in ("0.1.0|6." + "b"*40 + ".fc43|noarch",
                                  "0.1.0|7." + "b"*40 + ".fc43|noarch",
                                  "0.1.0|" + release + "|noarch",
                                  "0.1.0|6." + "b"*40 + ".fc43|x86_64"):
                    with self.assertRaises(refused):
                        plan(installed, "update")
                (root / "agy-box-cli.rpm").write_bytes(data + b"changed")
                with self.assertRaises(refused):
                    check()
