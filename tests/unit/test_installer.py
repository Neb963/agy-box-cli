"""Bundle verification and action planning; actual TTY and DNF are guest-tested."""
import hashlib
import io
from contextlib import redirect_stdout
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

    def test_doctor_reports_marker_after_fedora_43_manager_refuses_status(self):
        test = unittest.mock.Mock(return_value=subprocess.CompletedProcess([], 3))
        refused = self.module["Refused"]("Legacy status unavailable")
        installed = "0.1.0|6." + "a" * 40 + ".fc43|x86_64"
        with patch.dict(self.globals, preflight=unittest.mock.Mock(), verify_package=lambda: True,
                        package=lambda: installed, setup_state=unittest.mock.Mock(side_effect=refused),
                        command=test), redirect_stdout(io.StringIO()) as output:
            self.assertEqual(self.module["doctor"](), 3)
        self.assertIn("Package maintenance: PENDING", output.getvalue())
        test.assert_called_once()

    def test_preflight_refuses_unsupported_hosts_and_wrong_bundle(self):
        for fedora, machine, bundle in (("42", "x86_64", "44"), ("44", "aarch64", "44"),
                                        ("43", "x86_64", "44"), ("44", "x86_64", "43")):
            with self.subTest(fedora=fedora, machine=machine, bundle=bundle), \
                 patch("platform.freedesktop_os_release", return_value={"ID": "fedora", "VERSION_ID": fedora}), \
                 patch("platform.machine", return_value=machine), patch.dict(self.globals, FEDORA=bundle):
                with self.assertRaises(self.module["Refused"]):
                    self.module["preflight"]()

    def test_pinned_bundle_and_downgrade(self):
        for fedora in ("43", "44"):
            with self.subTest(fedora=fedora):
                self.check_bundle(fedora)

    def check_bundle(self, fedora):
        source = "a" * 40
        release = "8." + source + ".fc" + fedora
        data = b"synthetic immutable artifact bytes"
        digest = hashlib.sha256(data).hexdigest()
        suites = self.module["suite_record"](fedora)
        installer = hashlib.sha256(self.path.read_bytes()).hexdigest()
        ci_evidence = "13/2,14/1"
        manifest = {"status": "operator-acceptance-only", "suites": suites, "rpm_sha256": digest,
                    "installer_sha256": installer, "ci_evidence": ci_evidence, "fedora": fedora,
                    "architecture": "x86_64", "rpm_release": release, "source_commit": source,
                    "qualification_run": "12", "qualification_attempt": "1"}
        evidence = self.module["acceptance_digest"](manifest)
        responses = {}

        def proof(run_id, attempt, workflow, event, names):
            root = f"https://api.github.com/repos/Neb963/agy-box-cli/actions/runs/{run_id}/attempts/{attempt}"
            run = {"id": run_id, "run_attempt": attempt, "head_sha": source, "head_branch": "main",
                   "head_repository": {"full_name": "Neb963/agy-box-cli"},
                   "path": ".github/workflows/" + workflow, "event": event,
                   "status": "completed", "conclusion": "success"}
            jobs = {"total_count": len(names), "jobs": [{"name": name, "head_sha": source,
                    "status": "completed", "conclusion": "success"} for name in sorted(names)]}
            responses[root] = run
            responses[root + "/jobs?per_page=50"] = jobs
            return run, jobs

        guest, guest_jobs = proof(12, 1, "fedora.yml", "workflow_dispatch",
                                  self.module["guest_jobs"](fedora) | {f"Fedora {fedora} acceptance evidence " + evidence})
        build, build_jobs = proof(13, 2, "ci.yml", "push", self.module["build_jobs"](fedora))
        linux, linux_jobs = proof(14, 1, "ci.yml", "workflow_dispatch",
                                  self.module["ci_jobs"](fedora) - self.module["build_jobs"](fedora))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            native_rpm = unittest.mock.Mock(return_value=subprocess.CompletedProcess(
                [], 0, f"agy-box-cli|0.1.0|{release}|x86_64".encode("ascii")))
            with patch.dict(self.globals, ROOT=root, SOURCE=source, DIGEST=digest, FEDORA=fedora,
                            RELEASE=release, RUN="12", ATTEMPT="1", CI_EVIDENCE=ci_evidence,
                            _qualification_json=responses.__getitem__, command=native_rpm):
                def check():
                    return self.module["inspect_bundle"](fedora)

                plan = self.module["candidate_action"]
                refused = self.module["Refused"]
                with self.assertRaises(refused):
                    check()
                (root / "qualification.txt").write_text(
                    "".join(f"{key}={value}\n" for key, value in manifest.items()))
                (root / "agy-box-cli.rpm").write_bytes(data)
                stream, provenance = check()
                with stream:
                    self.assertEqual(stream.read(), data)
                self.assertEqual(provenance, "operator-acceptance-only")
                other = "43" if fedora == "44" else "44"
                with self.assertRaisesRegex(refused, f"Obtain the Fedora {other}"):
                    self.module["inspect_bundle"](other)
                with patch.dict(self.globals, RELEASE=release.removesuffix(fedora) + other):
                    with self.assertRaises(refused):
                        check()
                for output in (f"agy-box-cli|0.1.0|{release}|aarch64",
                               f"agy-box-cli|0.1.0|{release.removesuffix(fedora) + other}|x86_64"):
                    wrong = subprocess.CompletedProcess([], 0, output.encode())
                    with patch.dict(self.globals, command=unittest.mock.Mock(return_value=wrong)):
                        with self.assertRaisesRegex(refused, "package identity mismatch"):
                            check()
                for payload, changes in (
                    (guest, {"head_branch": "foreign"}),
                    (build, {"run_attempt": 1}),
                    (build, {"event": "pull_request"}),
                    (build_jobs, {"total_count": 50}),
                    (linux, {"path": ".github/workflows/unrelated.yml"}),
                    (linux, {"head_sha": "b" * 40}),
                    (guest_jobs["jobs"][0], {"conclusion": "skipped"}),
                    (guest_jobs["jobs"][0], {"name": guest_jobs["jobs"][0]["name"].replace(f"Fedora {fedora}", f"Fedora {other}")}),
                    (build_jobs["jobs"][0], {"conclusion": "skipped"}),
                    (linux_jobs["jobs"][0], {"conclusion": "skipped"}),
                ):
                    with self.subTest(changes=changes), patch.dict(payload, changes), self.assertRaises(refused):
                        check()
                record = root / "qualification.txt"
                approved = record.read_text()
                for changed in (approved.replace(suites, "F,L,U,V(setup)"),
                                approved.replace("operator-acceptance-only", "released"),
                                approved.replace(ci_evidence, "13/1,14/1"),
                                approved.replace(f"fedora={fedora}", f"fedora={other}"),
                                approved.replace("architecture=x86_64", "architecture=aarch64"),
                                approved.replace(f"source_commit={source}", "source_commit=" + "b" * 40)):
                    record.write_text(changed)
                    with self.assertRaises(refused):
                        check()
                record.write_text(approved)
                self.assertEqual(plan(None, "install"), "install")
                self.assertEqual(plan("0.1.0|2." + "b"*40 + ".fc43|noarch", "update"), "upgrade")
                self.assertEqual(plan("0.1.0|3." + "b"*40 + ".fc43|noarch", "update"), "upgrade")
                self.assertEqual(plan("0.1.0|" + release + "|x86_64", "install"), "same")
                self.assertEqual(plan("0.1.0|4." + "b"*40 + ".fc43|noarch", "update"), "upgrade")
                self.assertEqual(plan("0.1.0|6." + "b"*40 + ".fc43|x86_64", "update"), "upgrade")
                if fedora == "44":
                    self.assertEqual(plan("0.1.0|7." + "b"*40 + ".fc44|x86_64", "update"), "upgrade")
                    self.assertEqual(plan("0.1.0|8." + source + ".fc43|x86_64", "update"), "upgrade")
                    with self.assertRaises(refused):
                        plan("0.1.0|8." + source + ".fc43|noarch", "update")
                else:
                    with self.assertRaises(refused):
                        plan("0.1.0|7." + "b"*40 + ".fc44|x86_64", "update")
                for installed in ("0.1.0|8." + "b"*40 + ".fc" + fedora + "|x86_64",
                                  "0.1.0|9." + "b"*40 + ".fc" + fedora + "|x86_64",
                                  "0.1.0|" + release + "|noarch"):
                    with self.assertRaises(refused):
                        plan(installed, "update")
                (root / "agy-box-cli.rpm").write_bytes(data + b"changed")
                with self.assertRaises(refused):
                    check()
