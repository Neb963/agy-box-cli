"""Per-box nested Weston. Only its client socket crosses the mount boundary.

Weston runs as the designated operator, with its own network namespace, and
is an ordinary Wayland client of KWin. Konsole and Chromium share the nested
display for ordinary clipboard operations; the box never sees the parent
socket, bus, portals, Xauthority, or another box's display.
"""

from contextlib import contextmanager
from dataclasses import dataclass
import os
from pathlib import Path
import re
import socket
import stat
import struct
import subprocess
import time

from . import management
from .config import ConfigError, RUNTIME_DIR, validate_box_id, positive_id
from .identity import operator_account
from .native import NativeError, Tool, run_tool
from .state import StateError, open_trusted_directory

ROOT = "/run/agy-box-cli-displays"
SOCKET = "wayland-agy"
MOUNT = "/run/agy-box-display"
BOX_DISPLAY = MOUNT + "/" + SOCKET
WESTON = "/usr/bin/weston"
WESTON_CONFIG = "/usr/libexec/agy-box-cli/weston.ini"
CLIPBOARD_PREFIX = "agy-box-cli-clipboard-"
KWIN = "/usr/bin/kwin_wayland"
KWIN_WRAPPER = "/usr/bin/kwin_wayland_wrapper"
INFO = "/usr/bin/wayland-info"
FLAGS = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_RDONLY
PARENT_NAME = re.compile(r"wayland-[0-9]{1,6}")
# Reject parent capture/input/window-management interfaces, including new
# variants of the known families. Weston 14's standard nested desktop
# advertises a few exact local interfaces: its shell and input-method bind
# only their compositor-launched clients, its output-capture authorization
# defaults to deny without --debug, and input-panel is a local surface role,
# not a keyboard injection or parent-display interface. The enforcing guest
# checks native bind/capture denial independently. Never allow these
# exceptions for a direct or unknown compositor.
SENSITIVE = ("capture", "screencast", "screencopy", "screenshooter",
             "virtual_keyboard", "virtual_pointer", "fake_input",
             "input_method", "input_panel", "keyboard_grab", "window_management",
             "foreign_toplevel", "security_context", "session_lock",
             "lockscreen", "weston_desktop_shell", "output_management",
             "output_manager", "virtual_desktop_management", "data_control",
             "weston_debug", "weston_test", "export_dmabuf")
WESTON_LOCAL = frozenset(("weston_desktop_shell", "zwp_input_method_v1",
                          "zwp_input_panel_v1", "weston_capture_v1"))
# xdg-output only reports logical position, size, name and description.
# It cannot reconfigure outputs, unlike the wlr/KDE management protocols.
READ_ONLY = frozenset(("zxdg_output_manager_v1",))


def sensitive_globals(interfaces, *, nested=False):
    return sorted(interface for interface in interfaces
                  if interface not in READ_ONLY
                  and any(fragment in interface for fragment in SENSITIVE)
                  and not (nested and interface in WESTON_LOCAL))


@dataclass(frozen=True)
class Parent:
    name: str
    device: int
    inode: int
    pid: int

    def __post_init__(self):
        if not isinstance(self.name, str) or PARENT_NAME.fullmatch(self.name) is None:
            raise ConfigError("Invalid parent Wayland socket name")
        if any(type(n) is not int or n <= 0 for n in (self.device, self.inode, self.pid)):
            raise ConfigError("Invalid parent Wayland socket identity")


def path(box_id):
    return ROOT + "/" + validate_box_id(box_id)


def unit(box_id):
    return "agy-box-cli-display-" + validate_box_id(box_id) + ".service"


def clipboard_directory(box_id):
    return CLIPBOARD_PREFIX + validate_box_id(box_id)


def _configured(pid):
    # A previous RPM's live default shell must not be reused after upgrade.
    try:
        args = Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\x00")
        return ("--config=" + WESTON_CONFIG).encode() in args and b"--no-config" not in args
    except OSError:
        return False


def _record_name(box_id):
    return "display-" + validate_box_id(box_id) + ".toml"


def _peer(pathname):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.settimeout(1)
        conn.connect(pathname)
        return struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))


def _kwin_pid(peer, uid):
    """Resolve the actual compositor, not merely the listener's creator.

    Plasma's native wrapper creates the socket and passes its listening FD
    to its KWin child. SO_PEERCRED consequently identifies the wrapper,
    which survives compositor restarts. Accept only the fixed packaged
    executables and a unique direct KWin child of the same operator.
    """
    if os.path.samefile(f"/proc/{peer}/exe", KWIN):
        return peer
    if not os.path.samefile(f"/proc/{peer}/exe", KWIN_WRAPPER):
        return None
    children = Path(f"/proc/{peer}/task/{peer}/children").read_text().split()
    matches = []
    for child in children:
        if not child.isdecimal() or int(child) <= 0:
            continue
        try:
            if not os.path.samefile(f"/proc/{child}/exe", KWIN):
                continue
            fields = dict(line.split(":", 1) for line in
                          Path(f"/proc/{child}/status").read_text().splitlines() if ":" in line)
            if (fields.get("PPid", "").split() == [str(peer)]
                    and fields.get("Uid", "").split()[:2] == [str(uid), str(uid)]):
                matches.append(int(child))
        except (OSError, ValueError):
            continue  # Native child exited during discovery.
    return matches[0] if len(matches) == 1 else None


def _process_start(pid, uid, *, parent=None):
    """Native process lifetime/UID, including nondumpable capability-bearing KWin.

    The comm field can contain spaces and parentheses. The fields after its
    final closing parenthesis begin with state (3), PPid (4), starttime (22).
    None of these fields require ptrace access to the executable link.
    """
    if type(pid) is not int or pid <= 0:
        raise StateError("Invalid parent display process")
    proc = Path(f"/proc/{pid}")
    raw = (proc / "stat").read_bytes()
    prefix, sep, tail = raw.rpartition(b") ")
    fields = tail.split()
    if (not sep or not prefix.startswith(str(pid).encode() + b" (")
            or len(fields) < 20 or fields[0] in (b"Z", b"X", b"x")
            or not fields[1].isdigit() or not fields[19].isdigit()
            or (parent is not None and int(fields[1]) != parent)):
        raise StateError("Parent display process changed")
    owners = next((line.split()[1:] for line in (proc / "status").read_text().splitlines()
                   if line.startswith("Uid:")), [])
    start = int(fields[19])
    if owners != [str(uid)] * 4 or start <= 0:
        raise StateError("Parent display process changed")
    return start


def _parent_anchor(parent, uid):
    """Privileged launch validation binds the exact listener and KWin lifetime."""
    pathname = f"/run/user/{uid}/" + parent.name
    def snapshot():
        info = Path(pathname).lstat()
        peer, owner, _ = _peer(pathname)
        if (not stat.S_ISSOCK(info.st_mode) or info.st_uid != uid or owner != uid
                or (info.st_dev, info.st_ino) != (parent.device, parent.inode)):
            raise StateError("Parent Wayland session changed")
        return (peer, _process_start(peer, uid),
                _process_start(parent.pid, uid, parent=peer if peer != parent.pid else None))
    before = snapshot()
    if _kwin_pid(before[0], uid) != parent.pid or snapshot() != before:
        raise StateError("Parent Wayland session changed")
    return dict(zip(("AGY_BOX_PARENT_PEER", "AGY_BOX_PARENT_PEER_START",
                     "AGY_BOX_PARENT_START"), map(str, before)))


def _anchor_matches(pid, anchor):
    # A previous live display with only the old PID/socket metadata must be
    # recreated; never silently reuse it without the lifetime binding.
    try:
        values = Path(f"/proc/{pid}/environ").read_bytes().split(b"\0")
        return all(f"{key}={value}".encode() in values for key, value in anchor.items())
    except OSError:
        return False


def _parent_query(operator, socket_path):
    # A wrapper may still listen while its compositor is absent or starting.
    # A bounded native Wayland round trip as the operator distinguishes a
    # responding compositor from a listening but unserviced socket. Do not
    # inherit caller environment or expose the parent socket to a box.
    result = subprocess.run([INFO], user=operator.pw_uid, group=operator.pw_gid,
                            extra_groups=[], env={"PATH": "/usr/bin:/usr/sbin", "LANG": "C",
                                                 "XDG_RUNTIME_DIR": "/run/user/" + str(operator.pw_uid),
                                                 "WAYLAND_DISPLAY": socket_path},
                            cwd="/", stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, timeout=5, check=False)
    return result.stdout if result.returncode == 0 and len(result.stdout) <= 65536 else None


def _parent_ready(operator, socket_path):
    return _parent_query(operator, socket_path) is not None


def parent_clipboard_available(operator, parent):
    output = _parent_query(operator, f"/run/user/{operator.pw_uid}/{parent.name}")
    if output is None:
        return False
    globals_ = set(re.findall(rb"(?m)^\s*interface: '([A-Za-z0-9_]+)',", output))
    return {b"ext_data_control_manager_v1", b"wl_seat"} <= globals_


def parent_session(operator):
    root = Path("/run/user") / str(positive_id(operator.pw_uid))
    try:
        info = root.lstat()
    except FileNotFoundError:
        return None
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != operator.pw_uid or stat.S_IMODE(info.st_mode) != 0o700:
        raise StateError("Unsafe operator desktop runtime")
    candidates = []
    for entry in root.iterdir():
        if PARENT_NAME.fullmatch(entry.name) is None:
            continue
        try:
            info = entry.lstat()
            if not stat.S_ISSOCK(info.st_mode) or info.st_uid != operator.pw_uid:
                continue
            peer, uid, _ = _peer(str(entry))
            if uid != operator.pw_uid or peer <= 0:
                continue
            pid = _kwin_pid(peer, uid)
            if pid is None or not _parent_ready(operator, str(entry)):
                continue
            # Recheck the pathname and the actual compositor after the
            # round trip. A restarted child changes Parent even when the
            # wrapper and listening socket survive.
            current = entry.lstat()
            if (stat.S_ISSOCK(current.st_mode) and current.st_uid == uid
                    and (current.st_dev, current.st_ino) == (info.st_dev, info.st_ino)
                    and _kwin_pid(peer, uid) == pid):
                candidates.append(Parent(entry.name, info.st_dev, info.st_ino, pid))
        except (OSError, ValueError, subprocess.TimeoutExpired):
            continue
    if len(candidates) > 1:
        raise StateError("Multiple live KWin sessions; select one operator desktop session")
    return candidates[0] if candidates else None


@contextmanager
def _directory(box, operator, *, create=False):
    with open_trusted_directory("/run", private=False) as run:
        if create:
            try:
                os.mkdir(Path(ROOT).name, 0o711, dir_fd=run)
                os.chmod(Path(ROOT).name, 0o711, dir_fd=run)
            except FileExistsError:
                pass
        try:
            root = os.open(Path(ROOT).name, FLAGS, dir_fd=run)
        except FileNotFoundError:
            if not create:
                yield None
                return
            raise
        try:
            info = os.fstat(root)
            if info.st_uid != 0 or info.st_gid != 0 or stat.S_IMODE(info.st_mode) != 0o711:
                raise StateError("Unsafe display directory root")
            made = False
            if create:
                try:
                    os.mkdir(box.id, 0o700, dir_fd=root)
                    made = True
                except FileExistsError:
                    pass
            try:
                fd = os.open(box.id, FLAGS, dir_fd=root)
            except FileNotFoundError:
                if not create:
                    yield None
                    return
                raise
            try:
                before = os.fstat(fd)
                if made or (before.st_uid, before.st_gid, stat.S_IMODE(before.st_mode)) == (0, 0, 0o700) and not os.listdir(fd):
                    os.fchown(fd, operator.pw_uid, box.gid)
                    os.fchmod(fd, 0o2750)
                    os.fsync(root)
                info = os.fstat(fd)
                if (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) != (
                        operator.pw_uid, box.gid, 0o2750):
                    raise StateError("Unsafe per-box display directory")
                if set(os.listdir(fd)) - {SOCKET, SOCKET + ".lock"}:
                    raise StateError("Unexpected resource in per-box display directory")
                yield fd
            finally:
                os.close(fd)
        finally:
            os.close(root)


def _info(box, operator):
    name = unit(box.id)
    output = run_tool(Tool.SYSTEMCTL, ("show", name,
        "--property=LoadState,ActiveState,Description,User,Group,Transient,MainPID,PrivateNetwork,ControlGroup"),
        allow_missing_unit=True).decode()
    info = dict(line.split("=", 1) for line in output.splitlines() if "=" in line)
    if info.get("LoadState") == "not-found":
        return None
    if (info.get("Transient") != "yes"
            or info.get("Description") != "agy-box-cli nested display " + box.id
            or info.get("User") != str(operator.pw_uid)
            or info.get("Group") != str(operator.pw_gid)
            or info.get("PrivateNetwork") != "yes"
            or info.get("ControlGroup") not in ("", "/system.slice/" + name)):
        raise StateError("Unexpected nested display service ownership")
    return info


def _socket(box, operator, fd, info):
    try:
        socket_info = os.stat(SOCKET, dir_fd=fd, follow_symlinks=False)
        if (not stat.S_ISSOCK(socket_info.st_mode) or socket_info.st_uid != operator.pw_uid
                or socket_info.st_gid != box.gid):
            raise StateError("Unsafe nested Wayland socket")
        pid, uid, _ = _peer(path(box.id) + "/" + SOCKET)
        if (info is None or info.get("ActiveState") != "active"
                or uid != operator.pw_uid or pid != int(info.get("MainPID", "0"))
                or not os.path.samefile(f"/proc/{pid}/exe", WESTON)):
            raise StateError("Unexpected nested Wayland socket peer")
        return pid
    except (OSError, ValueError):
        return None


def _clean_stale(box, operator, fd):
    # Never follow links or remove a live foreign socket. The directory
    # remains stable while old box service mount namespaces may exist.
    for name in (SOCKET, SOCKET + ".lock"):
        try:
            info = os.stat(name, dir_fd=fd, follow_symlinks=False)
        except FileNotFoundError:
            continue
        if (info.st_uid != operator.pw_uid or info.st_gid != box.gid
                or (name == SOCKET and not stat.S_ISSOCK(info.st_mode))
                or (name != SOCKET and (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1))):
            raise StateError("Refusing to remove unexpected display resource")
        if name == SOCKET:
            try:
                _peer(path(box.id) + "/" + SOCKET)
            except (FileNotFoundError, ConnectionRefusedError):
                pass
            else:
                raise StateError("Refusing to remove a live display socket")
        os.unlink(name, dir_fd=fd)


def _stop(box, operator, fd):
    if _info(box, operator) is not None:
        try:
            run_tool(Tool.SYSTEMCTL, ("stop", unit(box.id)), timeout=20)
        except NativeError:
            info = _info(box, operator)
            if info is not None and info.get("ActiveState") not in ("inactive", "failed"):
                raise
        info = _info(box, operator)
        if info is not None and info.get("ActiveState") not in ("inactive", "failed"):
            raise StateError("Nested display still running")
    _clean_stale(box, operator, fd)
    if management._read(RUNTIME_DIR, _record_name(box.id), Parent, optional=True) is not None:
        management._remove(RUNTIME_DIR, _record_name(box.id))


def globals_from_info(output, *, nested=False):
    interfaces = set(re.findall(r"(?m)^\s*interface: '([A-Za-z0-9_]+)',", output))
    if not {"wl_compositor", "xdg_wm_base", "wl_data_device_manager"} <= interfaces:
        raise StateError("Display lacks required Wayland globals")
    prohibited = sensitive_globals(interfaces, nested=nested)
    if prohibited:
        raise StateError("Display exposes prohibited Wayland globals: " + ", ".join(prohibited))
    return interfaces


def _verify_nested(operator, socket_path):
    # This fixed probe runs as the trusted operator, never as an unmanaged
    # box UID. The browser independently probes inside the actual boundary.
    result = subprocess.run([INFO], user=operator.pw_uid, group=operator.pw_gid, extra_groups=[],
                            env={"PATH": "/usr/bin:/usr/sbin", "LANG": "C",
                                 "XDG_RUNTIME_DIR": "/run/user/" + str(operator.pw_uid),
                                 "WAYLAND_DISPLAY": socket_path},
                            cwd="/", stdin=subprocess.DEVNULL, capture_output=True,
                            timeout=5, check=False)
    if result.returncode:
        raise StateError("Cannot connect to the restricted nested display")
    globals_from_info(result.stdout.decode("utf-8", errors="replace"), nested=True)


def ensure_locked(box, config, *, required=False):
    """Prepare a stable isolated display directory, optionally start Weston.

    Called only under the global mutation lock. A headless shell is legal;
    a desktop launcher must never fall back to the raw parent socket.
    """
    operator = operator_account(config.operator, config.operator_uid)
    parent = parent_session(operator)
    anchor = None
    if parent is not None:
        try:
            anchor = _parent_anchor(parent, operator.pw_uid)
        except (StateError, OSError, ValueError):
            parent = None  # Session changed during validation; headless is still legal.
    with _directory(box, operator, create=True) as fd:
        info = _info(box, operator)
        saved = management._read(RUNTIME_DIR, _record_name(box.id), Parent, optional=True)
        pid = _socket(box, operator, fd, info) if parent is not None and saved == parent else None
        if pid and _configured(pid) and _anchor_matches(pid, anchor):
            mode = stat.S_IMODE(os.stat(SOCKET, dir_fd=fd, follow_symlinks=False).st_mode)
            if mode != 0o660:
                raise StateError("Unexpected nested Wayland socket permissions")
            _verify_nested(operator, path(box.id) + "/" + SOCKET)
            return True
        _stop(box, operator, fd)
        if parent is None:
            if required:
                raise StateError("No suitable live KWin Wayland session for nested display")
            return False
        # Weston is a native trusted host-side display broker, not a box
        # workload. Its network is private and its only explicit upstream
        # relationship is the verified operator KWin pathname socket.
        runtime = "/run/user/" + str(operator.pw_uid)
        args = (
            "--quiet", "--collect", "--unit=" + unit(box.id),
            "--description=agy-box-cli nested display " + box.id,
            "--service-type=exec", "--uid=" + str(operator.pw_uid),
            "--gid=" + str(operator.pw_gid), "--working-directory=" + operator.pw_dir,
            "--property=PrivateNetwork=yes", "--property=NoNewPrivileges=yes",
            "--property=KillMode=control-group", "--property=Restart=no",
            "--property=TimeoutStopSec=5s", "--property=UMask=0007",
            "--property=LimitCORE=0",
            "--property=RuntimeDirectory=" + clipboard_directory(box.id),
            "--property=RuntimeDirectoryMode=0700",
            # wl-copy 2.2.1 hardcodes /tmp despite TMPDIR. Keep its native
            # temporary clipboard backing entirely in this service's tmpfs.
            "--property=TemporaryFileSystem=/tmp:rw,nosuid,nodev,noexec,mode=1777",
            "--property=InaccessiblePaths=-/usr/bin/weston-terminal",
            "--property=StandardOutput=null", "--property=StandardError=null",
            "/usr/bin/env", "-i", "PATH=/usr/bin:/usr/sbin", "LANG=C.UTF-8",
            "HOME=" + operator.pw_dir, "XDG_RUNTIME_DIR=" + runtime,
            "WAYLAND_DISPLAY=" + parent.name,
            "AGY_BOX_ID=" + box.id, "AGY_BOX_PARENT_DISPLAY=" + parent.name,
            "AGY_BOX_PARENT_PID=" + str(parent.pid),
            "AGY_BOX_PARENT_DEVICE=" + str(parent.device),
            "AGY_BOX_PARENT_INODE=" + str(parent.inode),
            *(f"{key}={value}" for key, value in anchor.items()),
            WESTON, "--backend=wayland", "--renderer=pixman", "--config=" + WESTON_CONFIG,
            "--shell=desktop-shell.so",
            "--socket=" + path(box.id) + "/" + SOCKET, "--idle-time=0",
        )
        try:
            run_tool(Tool.SYSTEMD_RUN, args, timeout=20)
            deadline = time.monotonic() + 12
            while time.monotonic() < deadline:
                info = _info(box, operator)
                if info is not None and info.get("ActiveState") in ("failed", "inactive"):
                    break
                pid = _socket(box, operator, fd, info)
                if pid:
                    os.chmod(SOCKET, 0o660, dir_fd=fd)
                    if (parent_session(operator) != parent
                            or _parent_anchor(parent, operator.pw_uid) != anchor):
                        raise StateError("Parent Wayland session changed during display startup")
                    _verify_nested(operator, path(box.id) + "/" + SOCKET)
                    management._write(RUNTIME_DIR, _record_name(box.id), parent)
                    return True
                time.sleep(0.1)
            raise StateError("Nested Weston did not become ready")
        except (StateError, NativeError, OSError, subprocess.TimeoutExpired) as error:
            _stop(box, operator, fd)
            if required:
                detail = str(error) if isinstance(error, StateError) else type(error).__name__
                raise StateError("Restricted nested display unavailable: " + detail) from error
            return False


def stop_locked(box):
    config = management.load_config()
    operator = operator_account(config.operator, config.operator_uid)
    with _directory(box, operator) as fd:
        if fd is None:
            if _info(box, operator) is not None:
                raise StateError("Display service exists without its managed directory")
            return
        _stop(box, operator, fd)
    # This runs only after every box workload/mount namespace is stopped.
    os.rmdir(path(box.id))


def verify_local():
    """Called as box UID in the actual private execution/mount boundary."""
    if os.getuid() == 0:
        raise StateError("Display verification must run as a box user")
    try:
        if not stat.S_ISSOCK(Path(BOX_DISPLAY).lstat().st_mode):
            raise StateError("Restricted nested display is unavailable")
        result = subprocess.run([INFO], env={"PATH": "/usr/bin:/usr/sbin", "LANG": "C",
            "XDG_RUNTIME_DIR": "/run/user/" + str(os.getuid()), "WAYLAND_DISPLAY": BOX_DISPLAY},
            cwd="/", stdin=subprocess.DEVNULL, capture_output=True, timeout=5, check=False)
    except (OSError, subprocess.TimeoutExpired):
        raise StateError("Restricted nested display is unavailable; reopen from its desktop shortcut") from None
    if result.returncode:
        raise StateError("Restricted nested display is unavailable; reopen from its desktop shortcut")
    return globals_from_info(result.stdout.decode("utf-8", errors="replace"), nested=True)


def open_desktop(box_id):
    """Run only as operator; the sudo action authorizes just a fixed display."""
    box_id = validate_box_id(box_id)
    if os.geteuid() == 0:
        raise StateError("Launch the desktop shortcut as the designated operator")
    from .authorization import LAUNCHER
    from .desktop import PREFIX
    result = subprocess.run(["/usr/bin/sudo", "-n", "--", LAUNCHER, "desktop", box_id],
                            timeout=45, check=False)
    if result.returncode:
        raise StateError("Cannot prepare the restricted nested display")
    env = dict(os.environ)
    for key in ("DISPLAY", "XAUTHORITY", "WAYLAND_SOCKET"):
        env.pop(key, None)
    env.update(WAYLAND_DISPLAY=path(box_id) + "/" + SOCKET, QT_QPA_PLATFORM="wayland")
    os.execve("/usr/bin/konsole", ("konsole", "--separate", "--profile", PREFIX + box_id), env)
