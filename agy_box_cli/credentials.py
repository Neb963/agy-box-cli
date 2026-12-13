"""Private native D-Bus and GNOME Keyring, shared by a box's workloads.

No unlock password or secret is handled by the manager. All bus calls run
under the box identity in its own runtime; ordinary status reads only the
default collection's alias and Locked property, never items or values.
"""

import fcntl
import os
from pathlib import Path
import pwd
import re
import secrets
import socket
import stat
import struct
import subprocess
import sys
import time

from .config import positive_id, validate_box_id
from .native import NativeError, Tool, run_tool
from .state import StateError

DIRECTORY = "agy-box-credentials"
CONFIG = "/run/" + DIRECTORY + "/session.conf"
SERVICES = "/run/" + DIRECTORY + "/services"
DBUS = "org.freedesktop.DBus"
SECRET = "org.freedesktop.secrets"
ROOT = "/org/freedesktop/secrets"
PROMPTERS = ("org.gnome.keyring.PrivatePrompter", "org.gnome.keyring.SystemPrompter")
KINDS = ("bus", "keyring")


class ProviderError(StateError):
    """Fixed nonsecret native failure category preserved across worker stages."""

    def __init__(self, reason):
        self.reason = reason
        super().__init__("Private credential service: " + reason)


def address(uid):
    return f"unix:path=/run/user/{positive_id(uid)}/bus"


def environment(uid):
    return {"DBUS_SESSION_BUS_ADDRESS": address(uid),
            "GNOME_KEYRING_CONTROL": f"/run/user/{uid}/keyring"}


def bus_configuration(box):
    # A private, pathname-only session bus. No standard session service
    # directories (including user-written ones), systemd activation,
    # TCP/abstract listeners or host bus bridges.
    return (f"""<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <type>session</type>
  <listen>{address(box.uid)}</listen>
  <auth>EXTERNAL</auth>
  <servicedir>{SERVICES}</servicedir>
  <policy context="default">
    <deny user="*"/>
    <allow user="{box.account}"/>
    <allow send_destination="*" eavesdrop="true"/>
    <allow eavesdrop="true"/>
    <allow own="*"/>
  </policy>
  <limit name="service_start_timeout">10000</limit>
</busconfig>
""").encode("ascii")


def prompt_service(name):
    if name not in PROMPTERS:
        raise ValueError("Unsupported private bus activation")
    return f"[D-BUS Service]\nName={name}\nExec={Tool.GCR_PROMPTER.value}\n".encode("ascii")


def unit_name(box_id, kind):
    if kind not in KINDS:
        raise ValueError("Invalid credential service kind")
    return f"agy-box-cli-{kind}-{validate_box_id(box_id)}.service"


def description(box_id, kind):
    unit_name(box_id, kind)
    return f"agy-box-cli {kind} {box_id}"


def kind_for(box, unit):
    return next((kind for kind in KINDS if unit == unit_name(box.id, kind)), None)


def native_failure(stderr, returncode=None):
    """Classify native failures without returning untrusted output or values."""
    if returncode is not None and returncode < 0:
        return "NATIVE_SIGNAL"
    text = stderr.lower()[:65536]
    for code, fragments in (
        ("BUS_LIMIT", (b"too many", b"limits exceeded", b"limitsexceeded")),
        ("OBJECT_MISSING", (b"unknownobject", b"no such object", b"no such interface",
                            b"object does not exist", b"not a valid object path", b"no such secret")),
        ("CRYPTO", (b"cryptographic", b"encryption", b"decrypt", b"invalid session", b"crypto error",
                    b"invalid or unencryptable secret", b"encrypted in an invalid way",
                    b"invalid secret from the secret storage")),
        ("LOCKED", (b"locked", b"unlock", b"dismissed", b"cancelled", b"canceled")),
        ("DENIED", (b"access denied", b"permission denied", b"not authorized")),
        ("TIMEOUT", (b"timed out", b"timeout", b"no reply")),
        ("UNAVAILABLE", (b"connection reset", b"connection refused", b"serviceunknown",
                         b"not provided", b"no such file", b"disconnected")),
        ("NETWORK", (b"could not resolve", b"network is unreachable", b"connection failed")),
    ):
        if any(fragment in text for fragment in fragments):
            return code
    return "REFUSED" if text.strip() else "NO_DIAGNOSTIC"


def _bus(*args):
    # Explicit address even when the process environment has been changed.
    # No D-Bus autolaunch or activation of a missing Secret Service.
    uid = os.getuid()
    positive_id(uid)
    try:
        result = subprocess.run(
            [Tool.BUSCTL.value, "--address=" + address(uid), "--timeout=2s",
             "--auto-start=no", "--no-pager", *args],
            env={"PATH": "/usr/bin:/usr/sbin", "LANG": "C.UTF-8",
                 "LC_ALL": "C.UTF-8", "HOME": os.environ.get("HOME", "/")},
            cwd="/", stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, timeout=4, check=False,
        )
    except subprocess.TimeoutExpired:
        raise ProviderError("TIMEOUT") from None
    except OSError:
        raise ProviderError("UNAVAILABLE") from None
    if result.returncode:
        # Never forward native output. Classify only known transport errors
        # so a failed read is distinguishable from a policy refusal.
        raise ProviderError(native_failure(result.stderr, result.returncode))
    return result.stdout.strip()


def _daemon(*args):
    return _bus("call", DBUS, "/org/freedesktop/DBus", DBUS, *args)


def provider_pid():
    raw = _daemon("GetConnectionUnixProcessID", "s", SECRET)
    if not re.fullmatch(rb"u [1-9][0-9]*", raw):
        raise StateError("Cannot verify private Secret Service owner")
    return int(raw.split()[1])


def bus_peer():
    uid = os.getuid()
    positive_id(uid)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.settimeout(2)
        conn.connect(address(uid).removeprefix("unix:path="))
        pid, owner, _ = struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
    if owner != uid or pid <= 0:
        raise StateError("Unexpected private bus socket peer")
    return pid


def verify_local(bus_pid, keyring_pid):
    if bus_peer() != bus_pid or provider_pid() != keyring_pid:
        raise StateError("Private credential service owner changed; stop and reopen")


# The native metadata client has a fixed, nonsecret result contract. Do
# not expose native D-Bus error text or returned object paths.
METADATA_STATES = frozenset(("UNAVAILABLE", "UNINITIALIZED", "LOCKED", "UNLOCKED"))
METADATA_STAGES = ("CONNECT", "OWNER", "ALIAS", "LOCKED")
METADATA_ERRORS = ("INVALID", "UNAVAILABLE", "TIMEOUT", "OBJECT_MISSING",
                   "DENIED", "BUS_LIMIT", "LOCKED", "REFUSED")
METADATA_FAILURES = frozenset(("WORKER_UNAVAILABLE", "WORKER_TIMEOUT", "WORKER_INVALID",
                               "OWNER_CHANGED", "BUS_CHANGED",
                               *(stage + "_" + reason for stage in METADATA_STAGES
                                 for reason in METADATA_ERRORS)))


def _metadata_error(error):
    # The native exception name, not arbitrary exception text, selects a
    # fixed diagnostic category.
    name = error.get_dbus_name() or ""
    suffix = name.removeprefix("org.freedesktop.DBus.Error.")
    if suffix in ("NoReply", "Timeout", "TimedOut"):
        return "TIMEOUT"
    if suffix in ("NameHasNoOwner", "ServiceUnknown", "Disconnected", "NoServer"):
        return "UNAVAILABLE"
    if suffix in ("UnknownObject", "UnknownInterface", "UnknownMethod", "UnknownProperty"):
        return "OBJECT_MISSING"
    if suffix in ("AccessDenied", "AuthFailed"):
        return "DENIED"
    if suffix == "LimitsExceeded":
        return "BUS_LIMIT"
    if name == "org.freedesktop.Secret.Error.IsLocked":
        return "LOCKED"
    return "REFUSED"


def _read_collection(connection, dbus):
    """One native connection, one unique provider owner, metadata only.

    GNOME Keyring initializes a caller record on the incoming method.
    Separate one-shot busctl processes for ReadAlias and Properties.Get
    force the property getter to race a newly registered client again.
    Await the alias reply before using the same client's Locked call.
    Never use a proxy that implicitly introspects or reads all properties.
    """
    def call(destination, path, interface, method, signature, args):
        return connection.call_blocking(destination, path, interface, method,
                                        signature, args, timeout=2.0)

    def owner():
        return call(DBUS, "/org/freedesktop/DBus", DBUS, "GetNameOwner", "s", (SECRET,))

    stage = "OWNER"
    try:
        first = owner()
        if not isinstance(first, dbus.String) or re.fullmatch(r":[0-9]+\.[0-9]+", first) is None:
            return "UNAVAILABLE", "OWNER_INVALID"
        # Unique destination names cannot auto-start a missing provider.
        stage = "ALIAS"
        alias = call(first, ROOT, "org.freedesktop.Secret.Service", "ReadAlias", "s", ("default",))
        if not isinstance(alias, dbus.ObjectPath):
            return "UNAVAILABLE", "ALIAS_INVALID"
        if alias in ("/", ROOT + "/collection/session"):
            state = "UNINITIALIZED"
        else:
            if re.fullmatch(re.escape(ROOT) + r"/collection/[A-Za-z0-9_]+", alias) is None:
                return "UNAVAILABLE", "ALIAS_INVALID"
            stage = "LOCKED"
            locked = call(first, alias, "org.freedesktop.DBus.Properties", "Get", "ss",
                          ("org.freedesktop.Secret.Collection", "Locked"))
            if not isinstance(locked, dbus.Boolean):
                return "UNAVAILABLE", "LOCKED_INVALID"
            state = "LOCKED" if locked else "UNLOCKED"
        stage = "OWNER"
        if owner() != first:
            return "UNAVAILABLE", "OWNER_CHANGED"
        return state, "OK"
    except dbus.DBusException as error:
        return "UNAVAILABLE", stage + "_" + _metadata_error(error)


def _metadata_worker():
    # Fedora's native libdbus binding is loaded only in this bounded
    # unprivileged worker. No session/system-bus lookup or environment
    # override is used. A subprocess deadline also covers authentication
    # and connection setup, which have no per-call D-Bus deadline.
    try:
        import dbus
        from dbus.bus import BusConnection
    except ImportError:
        return "UNAVAILABLE", "WORKER_UNAVAILABLE"
    try:
        before = bus_peer()
        connection = BusConnection(address(os.getuid()))
        try:
            result = _read_collection(connection, dbus)
        finally:
            connection.close()
        if bus_peer() != before:
            return "UNAVAILABLE", "BUS_CHANGED"
        return result
    except dbus.DBusException as error:
        return "UNAVAILABLE", "CONNECT_" + _metadata_error(error)
    except (StateError, OSError, ValueError):
        return "UNAVAILABLE", "CONNECT_UNAVAILABLE"


def collection_metadata():
    """Read only the native default alias and Locked state; fixed diagnostics."""
    try:
        positive_id(os.getuid())
        result = subprocess.run(
            ["/usr/bin/python3", "-I", "-m", "agy_box_cli.credentials", "metadata"],
            env={"PATH": "/usr/bin:/usr/sbin", "LANG": "C.UTF-8"},
            cwd="/", stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, timeout=12, check=False)
    except subprocess.TimeoutExpired:
        return "UNAVAILABLE", "WORKER_TIMEOUT"
    except (StateError, OSError, ValueError):
        return "UNAVAILABLE", "WORKER_UNAVAILABLE"
    try:
        state, reason = result.stdout.decode("ascii").strip().split(" ")
    except (UnicodeError, ValueError):
        return "UNAVAILABLE", "WORKER_INVALID"
    if (result.returncode or state not in METADATA_STATES
            or (state == "UNAVAILABLE" and reason not in METADATA_FAILURES)
            or (state != "UNAVAILABLE" and reason != "OK")):
        return "UNAVAILABLE", "WORKER_INVALID"
    return state, reason


def collection_status():
    """Only alias and lock metadata; never enumerate or retrieve secrets."""
    return collection_metadata()[0]


def require_unlocked():
    """For manager-controlled secure-storage consumers (P09/P10).

    No fallback to a transient collection, unencrypted file or another bus.
    The caller must still check its application's actual backend and result.
    """
    state = collection_status()
    if state != "UNLOCKED":
        raise StateError("Persistent private credential collection is " + state.lower()
                         + "; initialize or unlock it with the native provider")


def settled_collection(provider):
    """Bounded read-only readiness; never retry a secret write or unlock."""
    consecutive = 0
    state = "UNAVAILABLE"
    for attempt in range(5):
        verify_local(*provider)
        state = collection_status()
        verify_local(*provider)
        if state == "LOCKED":
            return state
        consecutive = consecutive + 1 if state == "UNLOCKED" else 0
        if consecutive >= 2:
            return state
        if attempt != 4:
            time.sleep(0.2 * (attempt + 1))
    return "UNAVAILABLE" if state == "UNLOCKED" else state


def _prompt_for_collection(env, provider):
    from . import display

    display.verify_local()
    configure_prompt(display.BOX_DISPLAY)
    # secret-tool is libsecret's packaged native client. The random item has
    # no account data; a locked/missing default collection invokes the normal
    # GCR prompt. The password entered there never traverses this process.
    attrs = ("agy-box-cli-purpose", "collection-readiness", "probe", secrets.token_hex(16))
    stored = False
    try:
        result = subprocess.run([Tool.SECRET_TOOL.value, "store",
                                 "--label=AGY box local credential readiness", *attrs],
                                input=b"disposable-readiness-probe", stdout=subprocess.DEVNULL,
                                stderr=subprocess.PIPE, env=env, cwd="/", timeout=180, check=False)
        if result.returncode:
            raise StateError("Native credential initialization or unlock refused: "
                             + native_failure(result.stderr, result.returncode))
        stored = True
        verify_local(*provider)
        if settled_collection(provider) != "UNLOCKED":
            raise StateError("Persistent private collection did not become ready after native unlock")
    except subprocess.TimeoutExpired:
        raise StateError("Native credential prompt timed out") from None
    finally:
        if stored:
            result = subprocess.run([Tool.SECRET_TOOL.value, "clear", *attrs],
                                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL, env=env, cwd="/", timeout=10, check=False)
            if result.returncode:
                raise StateError("Could not remove disposable credential readiness item")


def prepare_collection(env):
    """Use native prompts only when required; one prompt at a time per box."""
    provider = bus_peer(), provider_pid()
    try:
        if any(not os.path.samefile(f"/proc/{pid}/exe", tool.value)
               for pid, tool in zip(provider, (Tool.DBUS_DAEMON, Tool.KEYRING))):
            raise StateError("Unexpected private credential provider")
    except OSError:
        raise StateError("Private credential provider unavailable") from None
    lock_path = Path(f"/run/user/{positive_id(os.getuid())}/agy-collection.lock")
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW
                 | os.O_CLOEXEC | os.O_NONBLOCK, 0o600)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600):
            raise StateError("Unsafe private credential readiness lock")
        deadline = time.monotonic() + 195
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise StateError("Another tab is waiting for native unlock. Finish its prompt and retry.") from None
                time.sleep(0.2)
        verify_local(*provider)
        state, reason = collection_metadata()
        verify_local(*provider)
        if state == "UNAVAILABLE":
            raise StateError("Private credential provider unavailable: " + reason)
        if state != "UNLOCKED":
            _prompt_for_collection(env, provider)
        verify_local(*provider)
        return provider
    finally:
        os.close(fd)


def launch_agy(args):
    """Preserve native arguments, working directory, terminal and exit status."""
    from .agy_binary import BINARY, BIN_DIR
    from .display import BOX_DISPLAY

    uid = positive_id(os.getuid())
    account = pwd.getpwuid(uid)
    if os.geteuid() != uid or not account.pw_name.startswith("agy-box-"):
        raise StateError("Run the managed AGY command from a box terminal")
    validate_box_id(account.pw_name.removeprefix("agy-box-"))
    if args not in (["-h"], ["--help"], ["--version"]):
        env = {"HOME": account.pw_dir, "PATH": "/usr/bin:/usr/sbin", "LANG": "C.UTF-8",
               "USER": account.pw_name, "XDG_RUNTIME_DIR": f"/run/user/{uid}",
               "WAYLAND_DISPLAY": BOX_DISPLAY, "GDK_BACKEND": "wayland",
               "XDG_SESSION_TYPE": "wayland", **environment(uid)}
        prepare_collection(env)
    binary = BIN_DIR + "/" + BINARY
    os.execv(binary, (binary, *args))


def configure_prompt(display):
    """P09 hook, called only inside the box after its restricted socket exists.

    Do not copy the host environment. Only these native Wayland variables
    are published to the private bus's activation environment.
    """
    from .display import BOX_DISPLAY
    if display == BOX_DISPLAY:
        path = Path(BOX_DISPLAY)
    elif isinstance(display, str) and re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_.-]{0,63}", display):
        path = Path(f"/run/user/{positive_id(os.getuid())}") / display
    else:
        raise StateError("Invalid restricted Wayland socket name")
    if not stat.S_ISSOCK(path.lstat().st_mode):
        raise StateError("Restricted Wayland socket is unavailable")
    _daemon("UpdateActivationEnvironment", "a{ss}", "3",
            "WAYLAND_DISPLAY", display, "GDK_BACKEND", "wayland",
            "XDG_SESSION_TYPE", "wayland")


def _ready(kind):
    # ExecStartPost of the native services runs as the box, with the same
    # mount/network/cgroup boundary. MAINPID is supplied by systemd.
    pid = int(os.environ.get("MAINPID", "0"))
    if pid <= 0 or kind not in KINDS:
        raise StateError("Missing native credential service identity")
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        try:
            if kind == "bus":
                if bus_peer() == pid and re.fullmatch(rb's "[a-f0-9]{32}"', _daemon("GetId")):
                    return
            elif provider_pid() == pid:
                return
        except (StateError, OSError, ValueError):
            pass
        time.sleep(0.1)
    raise StateError("Private " + kind + " readiness failed")


def _service_arguments(box, record, intent, kind, *, auth=False):
    from . import execution, gateway, runtime
    env = execution.clean_environment(box)
    command = (Tool.DBUS_DAEMON.value, "--nofork", "--nopidfile", "--config-file=" + CONFIG)
    dependencies = ()
    if kind == "keyring":
        command = (Tool.KEYRING.value, "--foreground", "--components=secrets",
                   "--control-directory=" + env["GNOME_KEYRING_CONTROL"])
        bus = unit_name(box.id, "bus")
        dependencies = ("--property=BindsTo=" + bus, "--property=After=" + bus)
    elif kind != "bus":
        raise ValueError("Invalid credential service kind")
    return ("--quiet", "--collect", "--unit=" + unit_name(box.id, kind),
            "--description=" + description(box.id, kind),
            "--slice=" + execution.slice_name(box.id), "--service-type=exec",
            "--uid=" + str(box.uid), "--gid=" + str(box.gid),
            "--working-directory=" + box.home,
            "--property=NetworkNamespacePath=" + gateway.NETNS_DIR + "/" + record.link.namespace,
            "--property=KillMode=control-group", "--property=Restart=no",
            "--property=TimeoutStartSec=20s", "--property=TimeoutStopSec=5s",
            "--property=UMask=0077", "--property=NoNewPrivileges=yes",
            "--property=LimitCORE=0",
            "--property=StandardOutput=null", "--property=StandardError=null",
            "--property=ExecStartPre=+/usr/bin/python3 -I -m agy_box_cli.execution "
            + ("check-auth " if auth else "check-start ") + intent.id + " " + intent.nonce,
            "--property=ExecStartPost=/usr/bin/python3 -I -m agy_box_cli.credentials ready " + kind,
            *dependencies, *runtime.mount_properties(box),
            "/usr/bin/env", "-i", *(f"{k}={v}" for k, v in env.items()), *command)


def _pids(box, owned):
    """Only native main processes from verified manager-owned services."""
    from . import execution, gateway
    info = dict(owned)
    pids = []
    namespace = os.stat(gateway.NETNS_DIR + "/agy-box-cli-" + box.id).st_ino
    for kind, tool in (("bus", Tool.DBUS_DAEMON), ("keyring", Tool.KEYRING)):
        unit = unit_name(box.id, kind)
        row = info.get(unit, {})
        pid = int(row.get("MainPID", "0"))
        if row.get("ActiveState") != "active" or pid <= 0:
            raise StateError("Private credential service unavailable; stop and reopen")
        proc = Path(f"/proc/{pid}")
        if not os.path.samefile(proc / "exe", tool.value):
            raise StateError("Unexpected private credential executable")
        uid_line = next((line for line in (proc / "status").read_text().splitlines()
                         if line.startswith("Uid:")), "")
        if (os.stat(proc / "ns/net").st_ino != namespace
                or execution._proc_group(pid) != execution.cgroup(box.id) + "/" + unit
                or uid_line.split()[1:] != [str(box.uid)] * 4):
            raise StateError("Private credential process outside owned boundary")
        pids.append(pid)
    return tuple(pids)


def status(box, owned):
    if not owned:
        return "STOPPED"
    try:
        _pids(box, owned)
        return "READY"
    except (StateError, OSError, ValueError):
        return "UNAVAILABLE"


def ensure(box, record, intent, owned, *, auth=False):
    """Called under the launch mutation lock; no silent service adoption."""
    from . import execution, runtime
    if not owned:
        base = Path(runtime.path(box)) / "run/user" / str(box.uid)
        if any(os.path.lexists(base / name) for name in ("bus", "keyring")):
            raise StateError("Stale private credential runtime; stop and reopen")
        for kind in KINDS:
            try:
                run_tool(Tool.SYSTEMD_RUN, _service_arguments(box, record, intent, kind, auth=auth), timeout=30)
            except NativeError:
                raise StateError("Private " + kind + " failed to start; run stop before retrying") from None
        owned = execution.units(box)
    return _pids(box, owned)


def main():
    try:
        if len(sys.argv) == 3 and sys.argv[1] == "ready":
            _ready(sys.argv[2])
        elif len(sys.argv) == 4 and sys.argv[1] == "shell":
            verify_local(int(sys.argv[2]), int(sys.argv[3]))
            from .display import BOX_DISPLAY
            try:
                if stat.S_ISSOCK(Path(BOX_DISPLAY).lstat().st_mode):
                    configure_prompt(BOX_DISPLAY)
            except FileNotFoundError:
                pass  # An intentionally headless isolated shell is valid.
            state, reason = collection_metadata()
            if state == "UNAVAILABLE":
                raise StateError("Private credential backend unavailable: " + reason)
            print("Private credentials: " + state
                  + (" (use the native provider to initialize/unlock)"
                     if state != "UNLOCKED" else ""), flush=True)
            os.execv("/bin/bash", ("/bin/bash", "--noprofile", "--rcfile",
                                   "/usr/libexec/agy-box-cli/shell.bashrc", "-i"))
        elif len(sys.argv) == 2 and sys.argv[1] == "metadata":
            print(*_metadata_worker(), flush=True)
        elif len(sys.argv) == 2 and sys.argv[1] == "status":
            print(collection_status())
        elif len(sys.argv) == 4 and sys.argv[1] == "observe":
            provider = int(sys.argv[2]), int(sys.argv[3])
            verify_local(*provider)
            collection = collection_status()
            verify_local(*provider)
            print(collection)
        else:
            raise StateError("Invalid internal credential operation")
    except (StateError, OSError, ValueError) as error:
        print("Private credentials: " + (str(error) if isinstance(error, StateError) else "unavailable"),
              file=sys.stderr)
        raise SystemExit(3) from None


if __name__ == "__main__":
    main()
