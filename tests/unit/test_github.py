import hashlib
from contextlib import contextmanager
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from agy_box_cli import config, credentials, execution, github, management
from agy_box_cli.state import StateError


class GitHubTests(unittest.TestCase):
    def setUp(self):
        self.account = github.Account("synthetic-ci", "Synthetic Author",
                                      "synthetic@example.invalid")
        self.token = hashlib.sha256(b"P10 unit synthetic value").hexdigest().encode()

    def test_refresh_preserves_git_aliases(self):
        key = "url.https://github.com/.insteadOf"
        with tempfile.TemporaryDirectory() as home:
            env = github.clean_env({"HOME": home})
            github.quiet([github.GIT, "config", "--global", "--add", key, "work-alias:"], env)

            def run(args, environment, **kwargs):
                if args[0] == github.GH:
                    return b""
                if args[1:3] == ["credential", "fill"]:
                    return b"password=" + self.token + b"\n"
                return github.quiet(args, environment, **kwargs)

            for _ in range(2):
                github.configure_git(self.account, env, self.token, run)
            self.assertEqual(github.quiet([github.GIT, "config", "--global", "--get-all", key], env),
                             b"work-alias:\ngit@github.com:\nssh://git@github.com/\n")

    def test_refresh_source_failure_preserves_provisioning_record(self):
        box = config.Box("0123456789abcdef", "test", "#abcdef", "se-got-wg-001",
                         "/srv/projects", 1001, 1002, 100000, 100000)
        prior = github.Record(box.id, self.account.login, "PROVISIONED")
        for outcome in (github.SourceError("PROVIDER_UNAVAILABLE"),
                        (github.Account("another", "Other", "other@example.invalid"), self.token, "test", None)):
            with patch.object(github, "record", return_value=prior), \
                 patch.object(github, "save") as save, patch.object(github, "source") as source, \
                 patch.object(execution, "github_locked") as launch:
                if isinstance(outcome, Exception):
                    source.side_effect = outcome
                else:
                    source.return_value = outcome
                with self.assertRaises(github.SourceError):
                    github.provision_locked(box, object())
                save.assert_not_called()
                launch.assert_not_called()

    def test_source_preflight_releases_management_lock_and_rechecks_target(self):
        box = config.Box("0123456789abcdef", "test", "#abcdef", "se-got-wg-001",
                         "/srv/projects", 1001, 1002, 100000, 100000)
        cfg = object()
        target = cfg, box, None, None
        held = False

        @contextmanager
        def lock():
            nonlocal held
            self.assertFalse(held)
            held = True
            try:
                yield
            finally:
                held = False

        def source(configuration):
            self.assertIs(configuration, cfg)
            self.assertFalse(held)
            with lock():  # An unrelated management client can still enter.
                self.assertTrue(held)
            return self.account, self.token, "test", None

        def destination(*args, **kwargs):
            self.assertTrue(held)

        with patch.object(management, "mutation_lock", side_effect=lock), \
             patch.object(management, "_github_target_locked", return_value=target) as snapshot, \
             patch.object(github, "source", side_effect=source), \
             patch.object(github, "provision_locked", side_effect=destination) as provision:
            self.assertEqual(management._provision_from_checked_source(target), box)
            snapshot.assert_called_once_with(box.id)
            provision.assert_called_once()
            provision.reset_mock()
            snapshot.return_value = (cfg, box, None, object())
            with self.assertRaisesRegex(StateError, "state changed"):
                management._provision_from_checked_source(target)
            provision.assert_not_called()

    def test_private_input_and_redaction(self):
        self.assertEqual(github.read_payload(github.payload(self.account, self.token)),
                         (self.account, self.token))
        for value in (b"", b"bad", b" " + self.token, self.token + b"\n", b"a" * 4097):
            with self.assertRaises(StateError) as error:
                github.token_bytes(value)
            if value:
                self.assertNotIn(value.decode(), str(error.exception))
        env = github.clean_env({"HOME": "/home/fixture", "GH_TOKEN": "fixture",
                                "GITHUB_TOKEN": "fixture", "GH_DEBUG": "api",
                                "GH_CONFIG_DIR": "/unsafe", "GIT_TRACE": "1",
                                "HTTP_PROXY": "unsafe", "SSH_AUTH_SOCK": "unsafe"})
        self.assertEqual(env["HOME"], "/home/fixture")
        for key in ("GH_TOKEN", "GITHUB_TOKEN", "GH_DEBUG", "GH_CONFIG_DIR",
                    "GIT_TRACE", "HTTP_PROXY", "SSH_AUTH_SOCK"):
            self.assertNotIn(key, env)

    def test_fixed_native_failure_protocol(self):
        for raw, expected in ((b"REFUSED STORAGE UNSAFE_STORAGE\n", "STORAGE UNSAFE_STORAGE"),
                              (b"REFUSED REMOVE TIMEOUT\n", "REMOVE TIMEOUT"),
                              (b"REFUSED INPUT REFUSED\n", "INPUT REFUSED")):
            self.assertEqual(github.refusal(raw), expected)
        for raw in (b"REFUSED STORAGE private-secret\n", b"OK\n",
                    b"REFUSED UNKNOWN REFUSED\n", b"REFUSED STORAGE REFUSED\nextra"):
            self.assertIsNone(github.refusal(raw))
        with self.assertRaises(github.StageError) as error:
            with github.stage("LOGIN"):
                raise StateError(self.token.decode())
        self.assertEqual(str(error.exception), "LOGIN REFUSED")
        self.assertNotIn(self.token.decode(), str(error.exception))

    def test_native_reason_is_fixed_and_preserved(self):
        for message, code, reason in (
                (b"", 1, "NO_DIAGNOSTIC"), (b"", -11, "NATIVE_SIGNAL"),
                (b"org.freedesktop.DBus.Error.LimitsExceeded", 1, "BUS_LIMIT"),
                (b"Object does not exist at path /synthetic", 1, "OBJECT_MISSING"),
                (b"encryption failure", 1, "CRYPTO"),
                (b"received an invalid or unencryptable secret", 1, "CRYPTO"),
                (b"The secret was transferred or encrypted in an invalid way", 1, "CRYPTO"),
                (b"Received invalid secret from the secret storage", 1, "CRYPTO"),
                (self.token, 1, "REFUSED")):
            self.assertEqual(credentials.native_failure(message, code), reason)
        with self.assertRaises(github.StageError) as error:
            with github.stage("PROVIDER"):
                raise credentials.ProviderError("TIMEOUT")
        self.assertEqual(str(error.exception), "PROVIDER TIMEOUT")
        with patch("agy_box_cli.credentials.verify_local"), \
             patch("agy_box_cli.credentials.collection_status", return_value="LOCKED"):
            with self.assertRaises(github.NativeCredentialError) as error:
                github.native_provider({}, (1, 2), prompt=False)
        self.assertEqual(error.exception.reason, "LOCKED")

    def test_account_and_expiry_metadata(self):
        raw = (b"HTTP/2 200 OK\r\nGitHub-Authentication-Token-Expiration: "
               b"2037-01-01 00:00:00 UTC\r\nX-OAuth-Scopes: repo, gist, read:org\r\n\r\n"
               b'{"login":"synthetic-ci","id":123}')
        login, number, expiry = github.api_identity(raw, headers=True)
        self.assertEqual((login, number), (self.account.login, 123))
        self.assertTrue(expiry)
        self.assertEqual(github.api_identity(b'{"login":"synthetic-ci","id":123}'),
                         ("synthetic-ci", 123, None))
        for raw in (b'{"login":"../bad","id":123}', b'{"login":"a","id":true}', b'{}'):
            with self.assertRaises(StateError):
                github.api_identity(raw)
        expired = (b"HTTP/2 200 OK\nGitHub-Authentication-Token-Expiration: "
                   b"2000-01-01 00:00:00 UTC\n\n" + b'{"login":"a","id":1}')
        with self.assertRaises(StateError):
            github.api_identity(expired, headers=True)

    def test_only_known_nonsecret_host_config(self):
        raw = github.host_document(self.account.login)
        self.assertNotIn(self.token, raw)
        self.assertTrue(github.known_host_document(raw, self.account.login))
        native = (b"github.com:\n    git_protocol: https\n    users:\n"
                  b"        synthetic-ci:\n    user: synthetic-ci\n")
        self.assertTrue(github.known_host_document(native, self.account.login))
        for empty in (b' ""', b" ''", b" {}", b" null"):
            self.assertTrue(github.known_host_document(
                native.replace(b"synthetic-ci:\n", b"synthetic-ci:" + empty + b"\n"),
                self.account.login))
        self.assertFalse(github.known_host_document(
            native.replace(b"        synthetic-ci:", b"    synthetic-ci:"),
            self.account.login))
        for invalid in (native + b"    oauth_token: synthetic\n",
                        raw + b"other: host\n", native.replace(b"https", b"ssh"),
                        native.replace(b"synthetic-ci", b"other")):
            self.assertFalse(github.known_host_document(invalid, self.account.login))

    def test_staged_plaintext_never_accepted(self):
        with tempfile.TemporaryDirectory() as path:
            stage = Path(path)
            native = stage / "hosts.yml"
            native.write_bytes(github.host_document(self.account.login))
            github.check_stage(stage, self.token)
            native.write_bytes(b"oauth_token: " + self.token)
            with self.assertRaises(StateError) as error:
                github.check_stage(stage, self.token)
            self.assertNotIn(self.token.decode(), str(error.exception))
            native.unlink()
            native.symlink_to("/etc/passwd")
            with self.assertRaises(OSError):
                github.check_stage(stage, self.token)

    def test_distinct_fixed_auth_intent_and_service(self):
        intent = execution.Intent("0123456789abcdef", "fedcba9876543210")
        self.assertEqual(execution.unit_name(intent, "auth"),
                         "agy-box-cli-auth-0123456789abcdef-fedcba9876543210.service")
        box = config.Box(intent.id, "test", "#abcdef", "se-got-wg-001",
                         "/srv/projects", 1001, 1002, 100000, 100000)
        from types import SimpleNamespace
        record = SimpleNamespace(link=SimpleNamespace(namespace="agy-box-cli-" + box.id))
        with patch("agy_box_cli.runtime.mount_properties", return_value=()):
            args = execution.auth_arguments(box, record, intent, (123, 124))
        self.assertIn("--pipe", args)
        self.assertNotIn("--pty", args)
        self.assertIn("--property=LimitCORE=0", args)
        self.assertTrue(any("check-auth " + intent.id in arg for arg in args))
        self.assertEqual(args[-4:], ("agy_box_cli.github", "provision", "123", "124"))
        self.assertNotIn(self.token.decode(), " ".join(args))
        with patch("agy_box_cli.execution.os.geteuid", return_value=0), \
             patch("agy_box_cli.execution._intent", return_value=None):
            with self.assertRaises(StateError):
                execution.check_start(intent, auth=True)

    def test_secure_verification_refuses_stale_or_session_item(self):
        def runner(args, env):
            return self.token + b"\n"
        with patch("agy_box_cli.credentials.verify_local"), \
             patch("agy_box_cli.credentials.collection_status", return_value="UNLOCKED"), \
             patch("agy_box_cli.github.keyring_items", return_value=(
                 ["/org/freedesktop/secrets/collection/session/1"], [])):
            with self.assertRaises(StateError):
                github.verify_secure(self.account, self.token, {}, (1, 2), runner)
        with patch("agy_box_cli.credentials.verify_local"), \
             patch("agy_box_cli.credentials.collection_status", return_value="UNLOCKED"):
            with self.assertRaises(StateError):
                github.verify_secure(self.account, self.token, {}, (1, 2),
                                     lambda *args: b"another-token")

    def test_metadata_retry_is_bounded_and_fail_closed(self):
        item = "/org/freedesktop/secrets/collection/login/1"
        with patch("agy_box_cli.github.time.sleep"), \
             patch("agy_box_cli.credentials._bus", side_effect=[
                 StateError("busy"), ('aoao 1 "' + item + '" 0').encode()]) as bus:
            self.assertEqual(github.keyring_items(self.account.login), ([item], []))
            self.assertEqual(bus.call_count, 2)
        with patch("agy_box_cli.github.time.sleep"), \
             patch("agy_box_cli.credentials._bus", side_effect=StateError("unavailable")) as bus:
            with self.assertRaises(StateError):
                github.keyring_items(self.account.login)
            self.assertEqual(bus.call_count, 3)

    def test_collection_alias_retry_requires_same_provider_and_persistence(self):
        for transient in ("UNINITIALIZED", "UNAVAILABLE"):
            with self.subTest(transient=transient), \
                 patch("agy_box_cli.github.time.sleep") as delay, \
                 patch("agy_box_cli.credentials.verify_local") as owner, \
                 patch("agy_box_cli.credentials.collection_status",
                       side_effect=[transient, "UNLOCKED"]) as status:
                github.native_provider({}, (1, 2), prompt=False)
                self.assertEqual(status.call_count, 2)
                self.assertEqual(owner.call_count, 4)
                delay.assert_called_once_with(0.15)
        for state, calls in (("UNINITIALIZED", 3), ("UNAVAILABLE", 3), ("LOCKED", 1)):
            with self.subTest(state=state), \
                 patch("agy_box_cli.github.time.sleep"), \
                 patch("agy_box_cli.credentials.verify_local"), \
                 patch("agy_box_cli.credentials.collection_status", return_value=state) as status:
                with self.assertRaises(StateError):
                    github.native_provider({}, (1, 2), prompt=False)
                self.assertEqual(status.call_count, calls)
        with patch("agy_box_cli.github.time.sleep"), \
             patch("agy_box_cli.credentials.verify_local",
                   side_effect=[None, StateError("owner changed")]), \
             patch("agy_box_cli.credentials.collection_status", return_value="UNINITIALIZED") as status:
            with self.assertRaisesRegex(StateError, "owner changed"):
                github.native_provider({}, (1, 2), prompt=False)
            status.assert_called_once()
