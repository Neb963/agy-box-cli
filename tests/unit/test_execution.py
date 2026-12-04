import unittest

from agy_box_cli import config, execution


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
