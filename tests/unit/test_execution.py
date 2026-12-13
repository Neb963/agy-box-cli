import unittest

from agy_box_cli import config, execution, runtime
from types import SimpleNamespace
from unittest.mock import patch
import tomllib


class ExecutionTests(unittest.TestCase):
    def setUp(self):
        self.box = config.Box("0123456789abcdef", "test", "#abcdef", "se-got-wg-001",
                              "/srv/projects", 1001, 1002, 100000, 100000)

    def test_environment_is_allowlist(self):
        env = execution.clean_environment(self.box, "invalid\nTERM")
        self.assertEqual(env["TERM"], "xterm-256color")
        self.assertEqual(env["XDG_RUNTIME_DIR"], "/run/user/1001")
        self.assertEqual(env["HOME"], self.box.home)
        self.assertEqual(env["AGY_CLI_DISABLE_AUTO_UPDATE"], "true")
        self.assertTrue(env["PATH"].startswith("/usr/local/bin:"))
        self.assertEqual(env["NPM_CONFIG_PREFIX"], self.box.home + "/.local")
        self.assertEqual(env["NPM_CONFIG_CACHE"], self.box.home + "/.cache/npm")
        self.assertEqual(env["PIP_CACHE_DIR"], self.box.home + "/.cache/pip")
        self.assertEqual(env["PIP_REQUIRE_VIRTUALENV"], "true")
        self.assertEqual(env["DBUS_SESSION_BUS_ADDRESS"], "unix:path=/run/user/1001/bus")
        self.assertEqual(env["GNOME_KEYRING_CONTROL"], "/run/user/1001/keyring")
        for key in ("SSH_AUTH_SOCK", "GITHUB_TOKEN",
                    "DISPLAY", "HTTP_PROXY", "PYTHONPATH"):
            self.assertNotIn(key, env)

    def test_unit_identity(self):
        intent = execution.Intent(self.box.id, "fedcba9876543210")
        self.assertEqual(execution.unit_name(intent),
                         "agy-box-cli-shell-0123456789abcdef-fedcba9876543210.service")
        self.assertEqual(execution.cgroup(self.box.id),
                         "/agybox.slice/agybox-0123456789abcdef.slice")
        with self.assertRaises(config.ConfigError):
            execution.Intent(self.box.id, "../etc")

    def test_native_rootless_defaults_and_delegation(self):
        defaults = tomllib.loads(runtime.CONTAINERS_CONF.decode())
        self.assertEqual(defaults, {"engine": {"cgroup_manager": "cgroupfs",
                                             "events_logger": "file", "remote": False},
                                    "containers": {"log_driver": "k8s-file", "default_sysctls": [],
                                                   "cgroups": "disabled"},
                                    "network": {"default_rootless_network_cmd": "pasta",
                                                "pasta_options": ["--dns-host", "127.0.0.1"]}})
        intent = execution.Intent(self.box.id, "fedcba9876543210")
        record = SimpleNamespace(link=SimpleNamespace(namespace="agy-box-cli-" + self.box.id))
        with patch("agy_box_cli.runtime.mount_properties", return_value=()) as mounts:
            args = execution.shell_arguments(self.box, record, intent, "xterm", (123, 124))
        mounts.assert_called_once_with(self.box, rootless=True)
        self.assertIn("--property=Delegate=yes", args)
        self.assertIn("--property=DelegateSubgroup=workloads", args)
        self.assertIn("CONTAINERS_CONF_OVERRIDE=" + runtime.CONTAINERS_PATH, args)
        self.assertNotIn("--property=NoNewPrivileges=yes", args)
        self.assertFalse(any(arg.startswith(("CONTAINER_HOST=", "DOCKER_HOST=", "CONTAINER_CONNECTION="))
                             for arg in args))

    def test_mount_source_labels_use_canonical_destination(self):
        context = b"system_u:object_r:tmp_t:s0"
        with patch("agy_box_cli.runtime.os.path.exists", return_value=True), \
             patch("agy_box_cli.runtime.run_tool", return_value=context + b"\n") as query, \
             patch("agy_box_cli.runtime.os.getxattr",
                   side_effect=[b"system_u:object_r:var_run_t:s0\0", context + b"\0"]), \
             patch("agy_box_cli.runtime.os.setxattr") as label:
            runtime._label_mount_source(11, "/tmp")
        query.assert_called_once_with(runtime.Tool.MATCHPATHCON, ("-n", "/tmp"))
        label.assert_called_once_with(11, "security.selinux", context + b"\0")

    def test_rootless_mount_exception_scoped(self):
        with patch("agy_box_cli.runtime.os.path.isdir", return_value=False), \
             patch("agy_box_cli.runtime.os.path.realpath", return_value="/run/systemd/resolve/stub-resolv.conf"):
            fixed = runtime.mount_properties(self.box)
            workload = runtime.mount_properties(self.box, rootless=True)
        self.assertIn("--property=ProtectKernelTunables=yes", fixed)
        self.assertEqual(set(fixed) - set(workload), {"--property=ProtectKernelTunables=yes"})
        self.assertFalse(set(workload) - set(fixed))

    def test_offline_mounts_are_independent_of_active_runtime(self):
        base = runtime.path(self.box)
        with patch("agy_box_cli.runtime.os.path.isdir", return_value=True), \
             patch("agy_box_cli.runtime.os.path.realpath", return_value="/etc/resolv.conf"):
            properties = runtime.mount_properties(self.box, offline=True)
        self.assertIn(base + "/inspect/run:/run", properties[1].split())
        self.assertIn(base + "/inspect/var-tmp:/var/tmp", properties[0].split())
        for item in (base + "/run:/run", runtime.display.MOUNT, "TemporaryFileSystem"):
            self.assertNotIn(item, " ".join(properties))

    def test_stop_waits_only_for_kernel_exit_completion(self):
        for state in ("EXITING", "GONE"):
            with patch.object(execution, "units", return_value=[]), \
                 patch.object(execution, "verify_processes",
                              side_effect=[execution.UnmanagedProcessError(123, state), None]) as verify, \
                 patch.object(execution.time, "sleep") as pause:
                self.assertEqual(execution._wait_stopped(self.box), [])
                self.assertEqual(verify.call_count, 2)
                pause.assert_called_once_with(0.1)
        for state in ("LIVE", "UNKNOWN"):
            with patch.object(execution, "units", return_value=[]), \
                 patch.object(execution, "verify_processes",
                              side_effect=execution.UnmanagedProcessError(123, state)), \
                 patch.object(execution.time, "sleep") as pause:
                with self.assertRaises(execution.UnmanagedProcessError):
                    execution._wait_stopped(self.box)
                pause.assert_not_called()
        with patch.object(execution, "units", return_value=[]), \
             patch.object(execution, "verify_processes",
                          side_effect=execution.UnmanagedProcessError(123, "EXITING")), \
             patch.object(execution.time, "sleep") as pause:
            with self.assertRaises(execution.UnmanagedProcessError):
                execution._wait_stopped(self.box, timeout=0)
            pause.assert_not_called()

    def test_stop_result_does_not_attribute_other_kills_to_systemd_escalation(self):
        workload = [("shell.service", {"ActiveState": "deactivating"})]
        result = {"TimeoutStopFailureMode": "terminate", "FinalKillSignal": "9",
                  "ExecMainCode": "2", "ExecMainStatus": "9"}
        for native_result, quality in (("timeout", "FORCED"), ("oom-kill", "UNKNOWN"), ("signal", "UNKNOWN")):
            with self.subTest(native_result=native_result):
                self.assertEqual(execution._stop_quality(
                    workload, {"shell.service": dict(result, Result=native_result)}, recovering=True), quality)
        already_failed = [("shell.service", {"ActiveState": "failed"})]
        self.assertEqual(execution._stop_quality(
            already_failed, {"shell.service": dict(result, Result="timeout")}, recovering=False), "UNKNOWN")
        self.assertEqual(execution._stop_quality(workload, {}, recovering=True), "UNKNOWN")

    def test_native_exit_state_parsing(self):
        from pathlib import Path
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            proc = Path(directory) / "123"
            proc.mkdir()
            for state, flags, expected in (("S", 0, "LIVE"), ("D", 4, "EXITING"),
                                           ("Z", 0, "EXITING"), ("X", 0, "EXITING")):
                (proc / "stat").write_text(f"123 (native ) name) {state} 1 1 1 0 0 {flags} 0")
                self.assertEqual(execution._process_exit_state(proc), expected)
            (proc / "stat").write_text("123 (broken)")
            self.assertEqual(execution._process_exit_state(proc), "UNKNOWN")
            (proc / "stat").unlink()
            self.assertEqual(execution._process_exit_state(proc), "GONE")
