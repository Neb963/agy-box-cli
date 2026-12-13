"""Explicit operator-side clipboard transfer between two verified Wayland displays.

Only the native Weston panel starts this helper. The box cannot connect to
the parent socket or invoke the bridge in its own cgroup. Native nested wl-clipboard and host data-control
clients move text through a bounded anonymous FD; Python never reads the
clipboard bytes. No automatic synchronization, log, persistent file, or
clipboard history is maintained by the manager.
"""

from dataclasses import dataclass
import fcntl
import os
from pathlib import Path
import resource
import signal
import socket
import struct
import stat
import subprocess
import sys

from . import display
from .config import ConfigError, validate_box_id
from .state import StateError

LIMIT = 4 * 1024 * 1024
PASTE = "/usr/bin/wl-paste"
COPY = "/usr/bin/wl-copy"
DIALOG = "/usr/bin/kdialog"
HOST = "/usr/libexec/agy-box-cli/host-clipboard"
DIRECTIONS = ("from-system", "to-system")
RESULT = "transfer.result"
RESULTS = frozenset(("START", "CONTEXT_REFUSED", "SOURCE_REFUSED",
                     "EMPTY_OR_LIMIT", "DISPLAY_CHANGED", "TARGET_REFUSED",
                     "PARENT_REFUSED", "BUFFER_REFUSED", "SOURCE_ERROR", "TARGET_ERROR",
                     "SOURCE_TIMEOUT", "TARGET_TIMEOUT", "SOURCE_UNAVAILABLE", "NO_TEXT",
                     "OVERSIZE", "NATIVE_ERROR", "OK"))


def status(box, config):
    """Fixed capability and last-result metadata; never query a selection."""
    from . import management
    from .config import RUNTIME_DIR
    from .identity import operator_account
    from .state import open_trusted_directory

    try:
        operator = operator_account(config.operator, config.operator_uid)
        info = display._info(box, operator)
        if info is None or info["ActiveState"] != "active":
            return "NOT_RUNNING", "-", "-"
        parent = management._read(RUNTIME_DIR, display._record_name(box.id), display.Parent, optional=True)
        if parent is None or display.parent_session(operator) != parent:
            return "PARENT_CHANGED", "-", "-"
        ready = "AVAILABLE" if display.parent_clipboard_available(operator, parent) else "PROTOCOL_UNAVAILABLE"
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        return "UNAVAILABLE", "-", "-"
    try:
        with open_trusted_directory("/run", private=False) as parent_dir:
            directory = os.open(display.clipboard_directory(box.id), os.O_RDONLY | os.O_DIRECTORY
                                | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent_dir)
            try:
                scope = os.fstat(directory)
                if scope.st_uid != operator.pw_uid or stat.S_IMODE(scope.st_mode) != 0o700:
                    return ready, "-", "-"
                fd = os.open(RESULT, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
                             | os.O_CLOEXEC, dir_fd=directory)
                with os.fdopen(fd, "rb") as stream:
                    info = os.fstat(stream.fileno())
                    if (not stat.S_ISREG(info.st_mode) or info.st_uid != operator.pw_uid
                            or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600
                            or info.st_size > 80):
                        return ready, "-", "-"
                    direction, result = stream.read(80).decode("ascii").split()
                    if direction in DIRECTIONS and result in RESULTS:
                        return ready, direction + " " + result, str(int(info.st_mtime))
            finally:
                os.close(directory)
    except (OSError, ValueError, RuntimeError):
        pass
    return ready, "-", "-"


class ClipboardError(StateError):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class Endpoint:
    path: str
    device: int
    inode: int
    pid: int
    peer: int = 0
    peer_start: int = 0
    start: int = 0


def _group(pid):
    groups = Path(f"/proc/{pid}/cgroup").read_text().splitlines()
    if len(groups) != 1 or not groups[0].startswith("0::"):
        raise StateError("Clipboard requires the managed display service")
    return groups[0][3:]


def _endpoint(path, uid, *, service):
    info = Path(path).lstat()
    if not stat.S_ISSOCK(info.st_mode) or info.st_uid != uid:
        raise StateError("Clipboard display identity changed; reopen the box")
    peer, owner, _ = display._peer(path)
    if peer <= 0 or owner != uid:
        raise StateError("Clipboard display identity changed; reopen the box")
    if (_group(peer) != service or not os.path.samefile(f"/proc/{peer}/exe", display.WESTON)
            or not display._configured(peer)):
        raise StateError("Clipboard requires the managed nested display")
    return Endpoint(path, info.st_dev, info.st_ino, peer)


def panel_runtime(env):
    uid = os.getuid()
    if uid <= 0 or os.geteuid() != uid:
        raise StateError("Clipboard transfer requires the ordinary display operator")
    box_id = validate_box_id(env.get("AGY_BOX_ID", ""))
    service = "/system.slice/" + display.unit(box_id)
    if _group(os.getpid()) != service:
        raise StateError("Use the clipboard buttons in the box display")
    temporary = "/run/" + display.clipboard_directory(box_id)
    info = Path(temporary).lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != uid or stat.S_IMODE(info.st_mode) != 0o700:
        raise StateError("Clipboard private runtime unavailable; reopen the box")
    return box_id, service, temporary


def panel_context(env):
    box_id, service, temporary = panel_runtime(env)
    # Derive the exact nested endpoint from the verified service, not the
    # shell's inherited WAYLAND_DISPLAY or privileged WAYLAND_SOCKET.
    # Both native clients always receive explicitly reconstructed environments.
    nested = _endpoint(display.path(box_id) + "/" + display.SOCKET,
                       os.getuid(), service=service)
    return nested, temporary


def _result(temporary, direction, result):
    # A single fixed outcome, in the private volatile runtime directory,
    # written only while holding the transfer lock. No payload, native
    # stderr, size, timing history or arbitrary exception text is recorded.
    if direction not in DIRECTIONS or result not in RESULTS:
        raise ValueError("Invalid clipboard result")
    path = temporary + "/" + RESULT
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW
                 | os.O_CLOEXEC, 0o600)
    try:
        os.write(fd, (direction + " " + result + "\n").encode("ascii"))
    finally:
        os.close(fd)



def _verify_parent(endpoint, uid, peer, owner):
    # The privileged display launcher verified both packaged executables,
    # their relationship, and the socket. KWin's file capabilities can
    # prevent ordinary same-UID /proc/exe access. Retain the root-verified
    # PID/starttime/UID/parent binding, rather than trust names or add ptrace.
    def lifetimes():
        return (display._process_start(peer, uid),
                display._process_start(endpoint.pid, uid,
                                       parent=peer if peer != endpoint.pid else None))
    try:
        info = Path(endpoint.path).lstat()
        expected = (endpoint.peer_start, endpoint.start)
        if (owner != uid or peer != endpoint.peer or peer <= 0
                or not stat.S_ISSOCK(info.st_mode) or info.st_uid != uid
                or (info.st_dev, info.st_ino) != (endpoint.device, endpoint.inode)
                or lifetimes() != expected):
            raise StateError("Parent display identity changed")
        processes = ((endpoint.pid, display.KWIN),) if peer == endpoint.pid else (
            (peer, display.KWIN_WRAPPER), (endpoint.pid, display.KWIN))
        for pid, executable in processes:
            try:
                if not os.path.samefile(f"/proc/{pid}/exe", executable):
                    raise StateError("Parent display executable changed")
            except PermissionError:
                # The exact lifetime was already authenticated at launch.
                pass
        if lifetimes() != expected:
            raise StateError("Parent display identity changed")
    except (StateError, OSError, ValueError):
        raise ClipboardError("PARENT_REFUSED", "System desktop changed; reopen the box") from None


def endpoints(env):
    nested, temporary = panel_context(env)
    uid = os.getuid()
    try:
        parent_name = env["AGY_BOX_PARENT_DISPLAY"]
        if display.PARENT_NAME.fullmatch(parent_name) is None:
            raise ValueError("Invalid display name")
        numbers = tuple(int(env["AGY_BOX_PARENT_" + key]) for key in
                        ("DEVICE", "INODE", "PID", "PEER", "PEER_START", "START"))
        if any(n <= 0 for n in numbers):
            raise ValueError("Invalid display identity")
        parent = Endpoint(f"/run/user/{uid}/" + parent_name, *numbers)
        peer, owner, _ = display._peer(parent.path)
    except (KeyError, OSError, ValueError):
        raise ClipboardError("PARENT_REFUSED", "System desktop changed; reopen the box") from None
    _verify_parent(parent, uid, peer, owner)
    return parent, nested, temporary


def _environment(endpoint, temporary):
    # Never inherit the shell's privileged WAYLAND_SOCKET descriptor, host
    # D-Bus address, X11, tokens or configuration overrides.
    return {"PATH": "/usr/bin:/usr/sbin", "LANG": "C.UTF-8",
            "XDG_RUNTIME_DIR": f"/run/user/{os.getuid()}",
            "WAYLAND_DISPLAY": endpoint.path, "TMPDIR": temporary,
            "QT_QPA_PLATFORM": "wayland",
            "DBUS_SESSION_BUS_ADDRESS": "unix:path=/nonexistent"}


def _run(args, endpoint, temporary, *, source=subprocess.DEVNULL,
         target=subprocess.DEVNULL, timeout=8, pass_fds=()):
    process = subprocess.Popen(args, env=_environment(endpoint, temporary), cwd="/",
                               stdin=source, stdout=target, stderr=subprocess.DEVNULL,
                               close_fds=True, pass_fds=pass_fds, start_new_session=True, umask=0o077)
    try:
        status = process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        status = None
    if status != 0:
        # wl-paste may spawn a native cat; never leave a hung child.
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        process.wait(timeout=3)
    return status


def _run_host(action, endpoint, temporary, **kwargs):
    # Stock Fedora 43 wl-clipboard predates KWin's standardized ext
    # data-control protocol. A popup/focus fallback is not reliable.
    # Give the native host client only an already verified connection.
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.settimeout(1)
        conn.connect(endpoint.path)
        peer, uid, _ = struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        _verify_parent(endpoint, os.getuid(), peer, uid)
        conn.setblocking(True)
        return _run([HOST, action, str(conn.fileno())], endpoint, temporary,
                    pass_fds=(conn.fileno(),), **kwargs)


def transfer(direction, env):
    if direction not in DIRECTIONS:
        raise StateError("Invalid clipboard direction")
    pair = endpoints(env)
    parent, nested, temporary = pair
    source, target = (parent, nested) if direction == "from-system" else (nested, parent)
    # Native tools own the bytes. A successful read must complete before
    # replacing the destination selection; empty/non-text/oversized or
    # failed reads never clear the destination.
    try:
        fd = os.memfd_create("agy-clipboard", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    except OSError:
        raise ClipboardError("BUFFER_REFUSED", "Cannot prepare private clipboard buffer") from None
    try:
        try:
            read = (_run_host("read", source, temporary, target=fd) if source == parent
                    else _run([PASTE, "--type", "text", "--no-newline"], source, temporary, target=fd))
        except (OSError, ValueError, subprocess.SubprocessError):
            raise ClipboardError("SOURCE_ERROR", "Cannot read native source clipboard") from None
        if read is None:
            raise ClipboardError("SOURCE_TIMEOUT", "Reading the source clipboard timed out. Copy again and retry.")
        if source == parent and read == 4:
            raise ClipboardError("NO_TEXT", "The system clipboard has no supported text selection.")
        if source == parent and read == 5:
            raise ClipboardError("SOURCE_UNAVAILABLE", "System clipboard protocol unavailable. Reopen the desktop.")
        if read != 0:
            raise ClipboardError("SOURCE_ERROR", "The native source clipboard could not be read.")
        size = os.fstat(fd).st_size
        if not size:
            raise ClipboardError("NO_TEXT", "Copy nonempty text and retry.")
        if size > LIMIT:
            raise ClipboardError("OVERSIZE", "Copy text up to 4 MiB.")
        if endpoints(env) != pair:
            raise ClipboardError("DISPLAY_CHANGED", "Desktop changed; reopen the box")
        try:
            fcntl.fcntl(fd, fcntl.F_ADD_SEALS,
                        fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL)
            os.lseek(fd, 0, os.SEEK_SET)
        except OSError:
            raise ClipboardError("BUFFER_REFUSED", "Cannot seal private clipboard buffer") from None
        try:
            written = (_run_host("write", target, temporary, source=fd) if target == parent
                       else _run([COPY, "--type", "text/plain;charset=utf-8"], target, temporary, source=fd))
        except (OSError, ValueError, subprocess.SubprocessError):
            raise ClipboardError("TARGET_ERROR", "Cannot write native destination clipboard") from None
        if written is None:
            raise ClipboardError("TARGET_TIMEOUT", "Submitting the destination clipboard timed out. Retry the transfer.")
        if written != 0:
            raise ClipboardError("TARGET_REFUSED", "Clipboard destination refused the text; retry")
    finally:
        os.close(fd)


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in DIRECTIONS:
        return 3
    env = os.environ
    direction = sys.argv[1]
    try:
        _, _, temporary = panel_runtime(env)
    except (StateError, ConfigError, ValueError, OSError):
        return 3
    # Bounded native writers, including wl-paste's subprocess and wl-copy's
    # own temporary file. wl-copy 2.2.1 ignores TMPDIR and uses /tmp;
    # the display service gives it a dedicated tmpfs. The scratch directory
    # and native memory-backed files disappear with the service.
    os.umask(0o077)
    lock = None
    locked = False
    nested = None
    try:
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        resource.setrlimit(resource.RLIMIT_FSIZE, (LIMIT + 1, LIMIT + 1))
        lock = os.open(temporary + "/transfer.lock", os.O_CREAT | os.O_RDWR
                       | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise StateError("Clipboard transfer already running; retry") from None
        locked = True
        _result(temporary, direction, "START")
        nested, _ = panel_context(env)
        transfer(direction, env)
        _result(temporary, direction, "OK")
        return 0
    except (StateError, ConfigError, ValueError, OSError, subprocess.SubprocessError) as error:
        # Fixed messages only; never disclose clipboard bytes/native stderr.
        if locked:
            result = (error.code if isinstance(error, ClipboardError) else
                      "CONTEXT_REFUSED" if nested is None else "NATIVE_ERROR")
            try:
                _result(temporary, direction, result)
            except OSError:
                pass
        message = str(error) if isinstance(error, StateError) else "Clipboard unavailable; reopen the box and retry"
        try:
            if nested is None:
                nested, _ = panel_context(env)
            _run([DIALOG, "--title", "AGY box clipboard", "--error", message],
                 nested, temporary, timeout=45)
        except (StateError, ConfigError, ValueError, OSError, subprocess.SubprocessError):
            pass
        return 3
    finally:
        if lock is not None:
            os.close(lock)


if __name__ == "__main__":
    raise SystemExit(main())
