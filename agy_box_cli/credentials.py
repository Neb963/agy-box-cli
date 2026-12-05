"""Private native D-Bus and GNOME Keyring, shared by a box's workloads.

No unlock password or secret is handled by the manager. All bus calls run
under the box identity in its own runtime; ordinary status reads only the
default collection's alias and Locked property, never items or values.
"""

import os
from pathlib import Path
import re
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


def collection_status():
    """Only alias and lock metadata; never enumerate or retrieve secrets."""
    try:
        provider_pid()
        alias = _bus("call", SECRET, ROOT, "org.freedesktop.Secret.Service",
                     "ReadAlias", "s", "default")
        match = re.fullmatch(rb'o "(/[A-Za-z0-9_/]*)"', alias)
        if not match:
            return "UNAVAILABLE"
        path = match[1].decode("ascii")
        if path in ("/", ROOT + "/collection/session"):
            return "UNINITIALIZED"
        if not path.startswith(ROOT + "/collection/"):
            return "UNAVAILABLE"
        locked = _bus("get-property", SECRET, path, "org.freedesktop.Secret.Collection", "Locked")
        return {b"b true": "LOCKED", b"b false": "UNLOCKED"}.get(locked, "UNAVAILABLE")
    except (StateError, OSError, ValueError):
        return "UNAVAILABLE"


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
            state = collection_status()
            if state == "UNAVAILABLE":
                raise StateError("Private credential backend unavailable")
            print("Private credentials: " + state
                  + (" (use the native provider to initialize/unlock)"
                     if state != "UNLOCKED" else ""), flush=True)
            os.execv("/bin/bash", ("/bin/bash", "--noprofile", "--norc", "-i"))
        elif len(sys.argv) == 2 and sys.argv[1] == "status":
            print(collection_status())
        else:
            raise StateError("Invalid internal credential operation")
    except (StateError, OSError, ValueError) as error:
        print("Private credentials: " + (str(error) if isinstance(error, StateError) else "unavailable"),
              file=sys.stderr)
        raise SystemExit(3) from None


if __name__ == "__main__":
    main()
