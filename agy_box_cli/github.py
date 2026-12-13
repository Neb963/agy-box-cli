"""Authorized GitHub CLI provisioning, using only private stdin and native storage.

No broker, persistent token file, environment token or administrator keyring
copy. Remote authentication is delegated to the installed GitHub CLI. Only
the one verified account and non-secret host configuration are published.
"""

from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
import hmac
import json
import os
from pathlib import Path
import pwd
import re
import shlex
import stat
import subprocess
import sys
import tempfile
import time

from . import credentials
from .config import STATE_DIR, validate_box_id
from .native import Tool
from .state import StateError

GH = "/usr/bin/gh"
GIT = "/usr/bin/git"
HOST = "github.com"
SERVICE = "gh:" + HOST
LIMIT = 65536
TOKEN_LIMIT = 4096
STAGES = ("INPUT", "PROVIDER", "CONFIG", "LOGIN", "STORAGE", "ACCOUNT",
          "GIT", "REMOVE", "VERIFY_REMOVAL")
REASONS = ("BUS_LIMIT", "LOCKED", "DENIED", "TIMEOUT", "UNAVAILABLE", "NETWORK",
           "REFUSED", "UNSAFE_STORAGE", "INVALID", "NATIVE_ERROR", "NATIVE_SIGNAL",
           "OBJECT_MISSING", "CRYPTO", "NO_DIAGNOSTIC", "UNINITIALIZED")


SOURCE_ACTIONS = {
    "SIGN_IN_REQUIRED": "Authorize the administrator's GitHub account using native gh login.",
    "PROVIDER_UNAVAILABLE": "Check the administrator session, native gh provider and GitHub API reachability.",
    "IDENTITY_MISMATCH": "Restore the previously authorized administrator GitHub account before refreshing.",
    "AUTHOR_INVALID": "Correct the administrator's Git user.name and user.email.",
}


class SourceError(StateError):
    def __init__(self, reason):
        self.reason = reason
        super().__init__(SOURCE_ACTIONS[reason])


class NativeCredentialError(StateError):
    def __init__(self, reason):
        self.reason = reason if reason in REASONS else "NATIVE_ERROR"
        super().__init__("Native GitHub/Git operation: " + self.reason)


class StageError(StateError):
    def __init__(self, stage, reason):
        self.stage = stage if stage in STAGES else "INPUT"
        self.reason = reason if reason in REASONS else "NATIVE_ERROR"
        super().__init__(self.stage + " " + self.reason)


@contextmanager
def stage(label):
    try:
        yield
    except StageError:
        raise
    except (StateError, OSError, ValueError, UnicodeError) as error:
        # Fixed category only; never serialize a native exception or arguments.
        reason = getattr(error, "reason", None)
        if reason is None:
            reason = "INVALID" if isinstance(error, ValueError) else (
                "UNAVAILABLE" if isinstance(error, OSError) else "REFUSED")
        raise StageError(label, reason) from None


def refusal(raw):
    if raw == b"REFUSED\n":
        return "INPUT REFUSED"  # compatibility with the earlier fixed protocol
    try:
        match = re.fullmatch(rb"REFUSED ([A-Z_]+) ([A-Z_]+)\n", raw)
        if match:
            name, reason = (item.decode("ascii") for item in match.groups())
            if name in STAGES and reason in REASONS:
                return name + " " + reason
    except (TypeError, UnicodeError):
        pass
    return None



def login_name(value):
    if not isinstance(value, str) or re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})", value) is None:
        raise StateError("Invalid authenticated GitHub account")
    return value


def token_bytes(value):
    if not isinstance(value, bytes) or not re.fullmatch(rb"[A-Za-z0-9_-]{20,4096}", value):
        raise StateError("Unsupported or missing administrator GitHub access token")
    return value


def author_value(value):
    if (not isinstance(value, str) or not 1 <= len(value) <= 512
            or value != value.strip() or any(ord(c) < 32 or ord(c) == 127 for c in value)):
        raise StateError("Invalid Git author configuration")
    return value


def token_kind(token):
    # These are format categories, never a lifetime or scope inference.
    for prefix, label in ((b"gho_", "OAuth"), (b"ghp_", "classic PAT"),
                          (b"github_pat_", "fine-grained PAT"), (b"ghu_", "user access"),
                          (b"ghs_", "installation access")):
        if token.startswith(prefix):
            return label
    return "unclassified access"


@dataclass(frozen=True)
class Account:
    login: str
    name: str
    email: str

    def __post_init__(self):
        login_name(self.login)
        author_value(self.name)
        author_value(self.email)
        if not re.fullmatch(r"[^@\s<>]+@[^@\s<>]+", self.email):
            raise StateError("Invalid Git author email")


@dataclass(frozen=True)
class Record:
    id: str
    login: str
    status: str

    def __post_init__(self):
        validate_box_id(self.id)
        if self.login:
            login_name(self.login)
        if self.status not in ("INCOMPLETE", "PROVISIONED") or self.status == "PROVISIONED" and not self.login:
            raise StateError("Invalid GitHub provisioning state")


def record(box_id):
    from . import management
    value = management._read(STATE_DIR, "github-" + validate_box_id(box_id) + ".toml",
                             Record, optional=True)
    if value is not None and value.id != box_id:
        raise StateError("GitHub provisioning record ID mismatch")
    return value


def save(box_id, login, status):
    from . import management
    management._write(STATE_DIR, "github-" + validate_box_id(box_id) + ".toml",
                      Record(box_id, login, status))


def status(box_id):
    value = record(box_id)
    if value is None:
        return "UNPROVISIONED"
    # This is provisioning evidence, not a live account/expiry probe.
    return "PROVISIONED_UNVERIFIED" if value.status == "PROVISIONED" else "INCOMPLETE"


def quiet(args, env, *, data=None, timeout=30, who=None, allowed=(0,)):
    """Never include native stdout/stderr/arguments in an exception or log."""
    try:
        result = subprocess.run(args, input=b"" if data is None else data,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                env=env, cwd="/", timeout=timeout, close_fds=True,
                                **(who or {}))
    except subprocess.TimeoutExpired:
        raise NativeCredentialError("TIMEOUT") from None
    except OSError:
        raise NativeCredentialError("UNAVAILABLE") from None
    if result.returncode not in allowed:
        if tuple(args[:2]) in ((GH, "api"), (GH, "auth")) and (
            result.returncode == 4
            or re.search(rb"(?im)^(?:HTTP/\S+ 401\b|gh: .*\(HTTP 401\)\s*$)", result.stdout[:LIMIT])
            or re.search(rb"(?im)^(?:gh: .*\(HTTP 401\)\s*$|To get started with GitHub CLI, please run:\s+gh auth login\s*$)",
                         result.stderr[:LIMIT])
        ):
            raise SourceError("SIGN_IN_REQUIRED")
        raise NativeCredentialError(credentials.native_failure(result.stderr, result.returncode))
    if len(result.stdout) > LIMIT:
        raise NativeCredentialError("INVALID")
    return result.stdout


def clean_env(env):
    # Caller supplies a trusted, explicit home and private bus address.
    # No GH_TOKEN/GITHUB_TOKEN, proxy, tracing or arbitrary config override.
    keys = ("HOME", "USER", "LOGNAME", "XDG_RUNTIME_DIR", "XDG_CONFIG_HOME",
            "XDG_CACHE_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME", "DBUS_SESSION_BUS_ADDRESS",
            "GNOME_KEYRING_CONTROL", "WAYLAND_DISPLAY", "GDK_BACKEND", "XDG_SESSION_TYPE")
    return {**{k: env[k] for k in keys if k in env},
            "PATH": "/usr/bin:/usr/sbin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
            "GH_PROMPT_DISABLED": "1", "GH_NO_UPDATE_NOTIFIER": "1",
            "GH_NO_EXTENSION_UPDATE_NOTIFIER": "1", "GIT_TERMINAL_PROMPT": "0",
            "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_SYSTEM": "/dev/null"}


def api_identity(raw, *, headers=False):
    """Read only the authenticated account and optional provider expiry metadata."""
    expiry = None
    if headers:
        # gh api --include emits HTTP headers, then the filtered JSON body.
        raw = raw.replace(b"\r\n", b"\n")
        if not raw.startswith(b"HTTP/"):
            raise StateError("Cannot verify administrator GitHub response metadata")
        head, sep, raw = raw.partition(b"\n\n")
        if not sep:
            raise StateError("Cannot verify administrator GitHub response metadata")
        for line in head.splitlines():
            key, _, value = line.partition(b":")
            if key.lower() == b"github-authentication-token-expiration" and value.strip():
                try:
                    reported = value.strip().decode("ascii")
                    if reported.endswith(" UTC"):
                        when = datetime.strptime(reported, "%Y-%m-%d %H:%M:%S UTC").replace(tzinfo=timezone.utc)
                    else:
                        when = datetime.fromisoformat(reported.replace("Z", "+00:00"))
                    if when.tzinfo is None or when <= datetime.now(timezone.utc):
                        raise ValueError()
                    expiry = when.astimezone(timezone.utc).isoformat()
                except (ValueError, UnicodeError):
                    raise StateError("Administrator GitHub access token expired or has invalid expiry metadata") from None
    try:
        value = json.loads(raw)
        login = login_name(value["login"])
        number = value["id"]
        if type(number) is not int or number <= 0:
            raise ValueError()
    except (ValueError, KeyError, TypeError, UnicodeError):
        raise StateError("Cannot verify authenticated GitHub identity") from None
    return login, number, expiry


def source(config, runner=quiet):
    """Retrieve the operator's currently authorized account, not inherited tokens.

    The API check precedes auth token so a native refreshable administrator
    credential can be refreshed by gh itself. Destination login checks the
    installed CLI's actual token/scope compatibility independently.
    """
    from .identity import operator_account
    operator = operator_account(config.operator, config.operator_uid)
    home = operator.pw_dir
    runtime = "/run/user/" + str(operator.pw_uid)
    env = clean_env({"HOME": home, "USER": operator.pw_name, "LOGNAME": operator.pw_name,
                     "XDG_CONFIG_HOME": home + "/.config",
                     "XDG_RUNTIME_DIR": runtime,
                     "DBUS_SESSION_BUS_ADDRESS": "unix:path=" + runtime + "/bus"})
    who = {"user": operator.pw_uid, "group": operator.pw_gid,
           "extra_groups": os.getgrouplist(operator.pw_name, operator.pw_gid)}
    try:
        raw = runner([GH, "api", "--hostname", HOST, "--include", "user", "--jq",
                      "{login,id}"], env, who=who)
        login, number, expiry = api_identity(raw, headers=True)
        token = token_bytes(runner([GH, "auth", "token", "--hostname", HOST], env,
                                   who=who).rstrip(b"\r\n"))
    except SourceError:
        raise
    except (StateError, UnicodeError):
        raise SourceError("PROVIDER_UNAVAILABLE") from None

    # Use only the operator's configured author identity.
    def author(key, default):
        raw = runner([GIT, "config", "--global", "--get", key], env, who=who, allowed=(0, 1))
        return author_value(raw.decode("utf-8").rstrip("\n")) if raw else default

    try:
        account = Account(login, author("user.name", login),
                          author("user.email", f"{number}+{login}@users.noreply.github.com"))
        if any(token in value.encode("utf-8") for value in (account.login, account.name, account.email)):
            raise StateError("Invalid credential metadata")
    except (StateError, UnicodeError):
        raise SourceError("AUTHOR_INVALID") from None
    return account, token, token_kind(token), expiry


def payload(account, token):
    return json.dumps({"login": account.login, "name": account.name, "email": account.email,
                       "token": token_bytes(token).decode("ascii")},
                      ensure_ascii=False).encode("utf-8")


def read_payload(raw):
    try:
        if len(raw) > LIMIT:
            raise ValueError()
        data = json.loads(raw)
        if set(data) != {"login", "name", "email", "token"}:
            raise ValueError()
        account = Account(data["login"], data["name"], data["email"])
        token = token_bytes(data["token"].encode("ascii"))
        return account, token
    except (ValueError, TypeError, KeyError, AttributeError, UnicodeError):
        raise StateError("Invalid private GitHub provisioning input") from None


def host_document(login):
    # Use gh's native block-style YAML so its config writer cannot turn our
    # generated document into an unfamiliar flow-style representation.
    scalar = json.dumps(login_name(login))
    return (f"github.com:\n    git_protocol: https\n    users:\n"
            f"        {scalar}:\n    user: {scalar}\n").encode()


def known_host_document(raw, login):
    # Only the single account and the known nonsecret scalar fields. gh
    # versions can serialize empty user entries as null, {}, or empty strings.
    login_name(login)
    try:
        # Accept the previous canonical JSON representation too, but compare
        # the complete structure, not a subset of its fields.
        if raw.lstrip().startswith(b"{"):
            return json.loads(raw) == {
                HOST: {"git_protocol": "https", "users": {login: None}, "user": login}
            }
        rows = [line.rstrip() for line in raw.decode("utf-8").splitlines() if line.strip()]
        if len(rows) != 5 or rows[0] != HOST + ":":
            return False
        scalar = r'(?:"' + re.escape(login) + r'"|\x27' + re.escape(login) + r'\x27|' + re.escape(login) + r')'
        for width in (2, 4):
            indent = " " * width
            nested = indent * 2
            fields = {
                "protocol": re.compile(indent + r"git_protocol: https"),
                "user": re.compile(indent + r"user: " + scalar),
                "users": re.compile(indent + r"users:"),
                "entry": re.compile(nested + scalar + r":(?: \{\}| null| \"\"| \x27\x27)?"),
            }
            matched = []
            for row in rows[1:]:
                kinds = [key for key, pattern in fields.items() if pattern.fullmatch(row)]
                if len(kinds) != 1:
                    break
                matched.append(kinds[0])
            if (len(matched) == 4 and set(matched) == set(fields)
                    and matched.index("entry") == matched.index("users") + 1):
                return True
        return False
    except (ValueError, UnicodeError):
        return False


def private_dir(path, *, create=False, exact=False):
    if create:
        path.mkdir(mode=0o700, exist_ok=True)
    info = path.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid()
            or stat.S_IMODE(info.st_mode) & 0o022
            or exact and stat.S_IMODE(info.st_mode) != 0o700):
        raise StateError("Unsafe private GitHub configuration or runtime directory")


def read_file(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_nlink != 1 or info.st_size > LIMIT
                or stat.S_IMODE(info.st_mode) & 0o022):
            raise StateError("Unsafe native GitHub configuration file")
        data = stream.read(LIMIT + 1)
    if len(data) > LIMIT:
        raise StateError("Native GitHub configuration exceeds size limit")
    return data


def check_stage(stage, token):
    # Even if a stale matching keyring item exists, reject plaintext fallback
    # from this invocation. Never copy or publish an arbitrary staged file.
    for path in stage.iterdir():
        raw = read_file(path)
        if token in raw or re.search(rb"(?i)\boauth_token\b|\brefresh_token\b", raw):
            raise NativeCredentialError("UNSAFE_STORAGE")


def keyring_items(login):
    """Inspect only Secret Service item paths, never values."""
    # A busy native provider can temporarily refuse a metadata read. Retry
    # only this read-only call, never a credential write or a mismatched
    # result. The enclosing verifier still requires the original bus and
    # provider owners and matching persistent items.
    for attempt in range(3):
        try:
            raw = credentials._bus("call", credentials.SECRET, credentials.ROOT,
                                   "org.freedesktop.Secret.Service", "SearchItems", "a{ss}", "2",
                                   "service", SERVICE, "username", login)
            break
        except StateError:
            if attempt == 2:
                raise
            time.sleep(0.15 * (attempt + 1))
    try:
        parts = shlex.split(raw.decode("ascii"))
        if parts.pop(0) != "aoao":
            raise ValueError()
        n = int(parts.pop(0))
        unlocked, rest = parts[:n], parts[n:]
        m = int(rest.pop(0))
        if n < 0 or m < 0 or len(unlocked) != n or len(rest) != m:
            raise ValueError()
        if any(not re.fullmatch(r"/org/freedesktop/secrets/collection/[A-Za-z0-9_]+/[A-Za-z0-9_]+", item)
               for item in unlocked + rest):
            raise ValueError()
        return unlocked, rest
    except (ValueError, IndexError, UnicodeError):
        raise StateError("Cannot verify native GitHub credential item metadata") from None


def verify_secure(account, token, env, provider, runner=quiet):
    native_provider(env, provider, prompt=False)
    # gh's installed secure-storage-only read bypasses config/environment.
    # Check both its per-user and active slots, with persistent collection
    # paths independently observed through Secret Service metadata.
    for login in (account.login, ""):
        args = [GH, "auth", "token", "--hostname", HOST, "--secure-storage"]
        if login:
            args += ["--user", login]
        found = runner(args, env).rstrip(b"\r\n")
        if not hmac.compare_digest(found, token):
            raise StateError("GitHub CLI did not confirm the expected native secure credential")
        unlocked, locked = keyring_items(login)
        if (len(unlocked) != 1 or locked
                or "/collection/session/" in unlocked[0]):
            raise StateError("GitHub credential is not uniquely stored in an unlocked persistent collection")
    found = runner([GH, "auth", "token", "--hostname", HOST], env).rstrip(b"\r\n")
    if not hmac.compare_digest(found, token):
        raise StateError("GitHub CLI active credential differs from the verified secure credential")
    credentials.verify_local(*provider)


def native_collection_state(provider):
    # GNOME Keyring can transiently return an absent default alias even
    # immediately after a successful persistent credential read. Retry only
    # read-only metadata, never a secret operation or owner mismatch.
    for attempt in range(3):
        credentials.verify_local(*provider)
        state = credentials.collection_status()
        credentials.verify_local(*provider)
        if state not in ("UNAVAILABLE", "UNINITIALIZED") or attempt == 2:
            return state
        time.sleep(0.15 * (attempt + 1))


def native_provider(env, provider, *, prompt=True):
    state = native_collection_state(provider)
    if state != "UNLOCKED" and prompt:
        # The existing P09 readiness path invokes only the native GCR
        # collection dialog; neither manager nor gh handles its password.
        if credentials.prepare_collection(env) != provider:
            raise StateError("Private credential provider changed during unlock")
        state = native_collection_state(provider)
    if state != "UNLOCKED":
        raise NativeCredentialError(state)


def permanent_dir(env):
    home = Path(env["HOME"])
    private_dir(home, exact=True)
    config = home / ".config"
    private_dir(config, create=True)
    target = config / "gh"
    private_dir(target, create=True)
    target.chmod(0o700)
    private_dir(target, exact=True)
    return target


def check_existing(target, login):
    try:
        old = read_file(target / "hosts.yml")
    except FileNotFoundError:
        return
    if not known_host_document(old, login):
        raise StateError("Unexpected existing GitHub account configuration; preserve it and resolve before refresh")


def publish_hosts(target, login):
    # Called as the actual box UID, not root. The file is non-secret, but
    # keep private permissions and atomic replacement for all config.
    fd, filename = tempfile.mkstemp(prefix=".agy-hosts-", dir=target)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(host_document(login))
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(filename, target / "hosts.yml")
        parent = os.open(target, os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(parent)
        finally:
            os.close(parent)
    finally:
        if os.path.lexists(filename):
            os.unlink(filename)


def configure_git(account, env, token, runner=quiet):
    runner([GH, "auth", "setup-git", "--hostname", HOST], env)
    for key, value in (("user.name", account.name), ("user.email", account.email)):
        runner([GIT, "config", "--global", "--replace-all", key, value], env)
    key = "url.https://github.com/.insteadOf"
    values = runner([GIT, "config", "--global", "--null", "--get-all", key],
                    env, allowed=(0, 1)).split(b"\0")
    for alias in ("git@github.com:", "ssh://git@github.com/"):
        if alias.encode("ascii") not in values:
            runner([GIT, "config", "--global", "--add", key, alias], env)
    # Test the actual native Git credential helper, not just its settings.
    raw = runner([GIT, "credential", "fill"], env,
                 data=b"protocol=https\nhost=github.com\n\n")
    values = dict(row.split(b"=", 1) for row in raw.splitlines() if b"=" in row)
    if not hmac.compare_digest(values.get(b"password", b""), token):
        raise StateError("Native Git credential helper did not return the verified account credential")


def provision_local(account, token, provider, *, runner=quiet, prompt=True):
    """Fixed worker inside the verified execution boundary, never as root."""
    from .browser import environment
    with stage("INPUT"):
        env = clean_env(environment())
        token_bytes(token)
        if any(token in value.encode("utf-8") for value in (account.login, account.name, account.email)):
            raise StateError("Invalid credential metadata")
    with stage("PROVIDER"):
        native_provider(env, provider, prompt=prompt)
        state = credentials.settled_collection(provider)
        if state != "UNLOCKED":
            raise NativeCredentialError(state)
    with stage("CONFIG"):
        target = permanent_dir(env)
        check_existing(target, account.login)
        root = Path(env["XDG_RUNTIME_DIR"])
        private_dir(root, exact=True)
    # Only the ephemeral stage is writable by native login; even fallback
    # plaintext is confined here and deleted on failure. No swap guarantee.
    with tempfile.TemporaryDirectory(prefix="github-auth-", dir=root) as directory:
        temporary = Path(directory)
        staged = dict(env, GH_CONFIG_DIR=str(temporary),
                      GIT_CONFIG_GLOBAL=str(temporary / "gitconfig"))
        with stage("LOGIN"):
            runner([GH, "auth", "login", "--hostname", HOST, "--git-protocol", "https",
                    "--with-token"], staged, data=token + b"\n", timeout=60)
        with stage("STORAGE"):
            check_stage(temporary, token)
            if not known_host_document(read_file(temporary / "hosts.yml"), account.login):
                raise StateError("Native GitHub CLI staged unexpected account configuration")
            verify_secure(account, token, staged, provider, runner)
        with stage("ACCOUNT"):
            login, _, _ = api_identity(runner([GH, "api", "--hostname", HOST, "user", "--jq",
                                               "{login,id}"], staged))
            if login.casefold() != account.login.casefold():
                raise StateError("Destination GitHub identity differs from authorized administrator account")
        with stage("STORAGE"):
            check_stage(temporary, token)
            # Reconstruct only allowed metadata, never copy the native config.
            publish_hosts(target, account.login)
            final = dict(env, GH_CONFIG_DIR=str(target))
            verify_secure(account, token, final, provider, runner)
        with stage("GIT"):
            configure_git(account, final, token, runner)
        with stage("PROVIDER"):
            native_provider(final, provider, prompt=False)


def remove_local(login, provider, *, runner=quiet, prompt=False):
    """Remove only the exact copied slots; never call a remote-revoking CLI."""
    from .browser import environment
    with stage("INPUT"):
        login_name(login)
        env = clean_env(environment())
    with stage("PROVIDER"):
        native_provider(env, provider, prompt=prompt)
        state = credentials.settled_collection(provider)
        if state != "UNLOCKED":
            raise NativeCredentialError(state)
    with stage("CONFIG"):
        target = permanent_dir(env)
        check_existing(target, login)
    # gh versions vary in logout behavior. Both exact native keyring slots
    # are already independently verified during provisioning. Inspect them
    # first; delete locally once, then verify absence. A failed operation
    # is reported, not automatically repeated or sent to GitHub.
    with stage("REMOVE"):
        for user in (login, ""):
            credentials.verify_local(*provider)
            unlocked, locked = keyring_items(user)
            if len(unlocked) > 1 or locked or any("/collection/session/" in item for item in unlocked):
                raise NativeCredentialError("UNSAFE_STORAGE")
            if unlocked:
                runner([Tool.SECRET_TOOL.value, "clear", "service", SERVICE, "username", user],
                       env, allowed=(0, 1))
    with stage("VERIFY_REMOVAL"):
        if any(any(keyring_items(user)) for user in (login, "")):
            raise StateError("Native local GitHub credential removal not confirmed")
        credentials.verify_local(*provider)
        (target / "hosts.yml").unlink(missing_ok=True)
        fd = os.open(target, os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def worker_main(provider, *, runner=quiet, action="provision"):
    try:
        os.umask(0o077)
        with stage("INPUT"):
            raw = sys.stdin.buffer.read(LIMIT + 1)
            if action == "provision":
                account, token = read_payload(raw)
            elif action == "remove":
                if len(raw) > 40:
                    raise StateError("Invalid local credential removal input")
                login = login_name(raw.decode("ascii"))
            else:
                raise StateError("Invalid private GitHub operation")
        if action == "provision":
            provision_local(account, token, provider, runner=runner)
        else:
            remove_local(login, provider, runner=runner, prompt=True)
        print("OK", flush=True)
        return 0
    except StageError as error:
        print("REFUSED " + error.stage + " " + error.reason, flush=True)
        return 3
    except (StateError, OSError, ValueError, UnicodeError):
        print("REFUSED INPUT REFUSED", flush=True)
        return 3


def provision_locked(box, config, *, source_result=None):
    """Only nonsecret provisioning metadata is durable."""
    from . import execution
    previous = record(box.id)
    previous_login = previous.login if previous else ""
    account, token, kind, expiry = source(config) if source_result is None else source_result
    if previous_login and previous_login.casefold() != account.login.casefold():
        raise SourceError("IDENTITY_MISMATCH")
    save(box.id, account.login, "INCOMPLETE")
    print("GitHub source format: " + kind + "; provider expiration: " +
          (expiry if expiry else "not reported") +
          ". Native destination login verifies scope compatibility.", flush=True)
    execution.github_locked(box, config, payload(account, token))
    save(box.id, account.login, "PROVISIONED")
    return account.login


def remove_locked(box, config):
    """Future delete lifecycle hook: never revoke the shared credential."""
    from . import execution, management
    previous = record(box.id)
    if previous is None or not previous.login:
        return
    execution.github_locked(box, config, previous.login.encode("ascii"), action="remove")
    management._remove(STATE_DIR, "github-" + box.id + ".toml")


def main():
    if len(sys.argv) != 4 or sys.argv[1] not in ("provision", "remove"):
        return 3
    try:
        pids = tuple(int(value) for value in sys.argv[2:])
        if any(value <= 0 for value in pids):
            return 3
        return worker_main(pids, action=sys.argv[1])
    except ValueError:
        return 3


if __name__ == "__main__":
    raise SystemExit(main())
