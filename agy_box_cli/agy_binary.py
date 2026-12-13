"""Manual shared AGY promotion. Never execute a candidate with privilege."""

from dataclasses import dataclass
import hashlib
import os
import re
import selectors
import stat
import subprocess
import time

from . import management
from .config import STATE_DIR, ConfigError
from .identity import check_box_identity, operator_account
from .native import Tool, run_tool
from .state import StateError, atomic_write, mutation_lock, open_trusted_directory, read_private_file

BIN_DIR = "/usr/local/bin"
BINARY = "agy"
STAGE = ".agy-box-cli-candidate"
BACKUP = "agy.previous"
BACKUP_STAGE = ".agy-previous-new"
INTENT = "agy-update.toml"
APPROVED = "agy-approved.sha256"
MAX_BINARY = 1024 * 1024 * 1024
FLAGS = os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK

# Open the source only after dropping root and all supplementary groups.
# Only bytes cross the pipe; the operator process never receives the
# privileged staging descriptor. The approved digest authenticates the copy.
_COPY_OPERATOR = """
import os, stat, sys
limit = int(sys.argv[2])
fd = os.open(sys.argv[1], os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
with os.fdopen(fd, 'rb') as source:
    info = os.fstat(source.fileno())
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
            or info.st_mode & 0o6022 or not info.st_mode & 0o100
            or not 0 < info.st_size <= limit):
        raise SystemExit(3)
    remaining = info.st_size
    while remaining:
        data = source.read(min(1024 * 1024, remaining))
        if not data:
            raise SystemExit(3)
        sys.stdout.buffer.write(data)
        remaining -= len(data)
    if source.read(1):
        raise SystemExit(3)
"""


def validate_digest(value):
    if not isinstance(value, str) or re.fullmatch(r"[a-f0-9]{64}", value) is None:
        raise ConfigError("Expected lowercase SHA-256 digest")
    return value


@dataclass(frozen=True)
class Update:
    previous: str
    candidate: str

    def __post_init__(self):
        if self.previous != "":
            validate_digest(self.previous)
        validate_digest(self.candidate)
        if self.previous == self.candidate:
            raise ConfigError("Invalid AGY update intent")


def pending():
    return management._read(STATE_DIR, INTENT, Update, optional=True)


def require_clear():
    if pending() is not None:
        raise StateError("Interrupted AGY update; run sudo agy-box-cli agy-binary resume")


def _open(directory, name, modes, *, optional=False, empty=False):
    try:
        fd = os.open(name, os.O_RDONLY | FLAGS, dir_fd=directory)
    except FileNotFoundError:
        if optional:
            return None
        raise StateError("Required protected AGY executable is missing") from None
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
                or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) not in modes
                or not (0 if empty else 1) <= info.st_size <= MAX_BINARY):
            raise StateError("Unsafe protected AGY executable or staging file")
        return fd
    except BaseException:
        os.close(fd)
        raise


def _digest(fd):
    os.lseek(fd, 0, os.SEEK_SET)
    with os.fdopen(os.dup(fd), "rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _hash(directory, name, mode):
    fd = _open(directory, name, (mode,), optional=True)
    if fd is None:
        return ""
    try:
        return _digest(fd)
    finally:
        os.close(fd)


def _discard(directory, name, modes):
    fd = _open(directory, name, modes, optional=True, empty=True)
    if fd is not None:
        os.close(fd)
        os.unlink(name, dir_fd=directory)
        os.fsync(directory)


def _new(directory, name):
    fd = os.open(name, os.O_RDWR | os.O_CREAT | os.O_EXCL | FLAGS,
                 0o600, dir_fd=directory)
    os.fchown(fd, 0, 0)
    os.fchmod(fd, 0o600)
    return fd


def _copy(fd, output):
    os.lseek(fd, 0, os.SEEK_SET)
    with os.fdopen(os.dup(fd), "rb") as source, os.fdopen(os.dup(output), "wb") as target:
        while data := source.read(1024 * 1024):
            target.write(data)


def _label(fd):
    # The canonical destination (not the temporary filename) determines the
    # expected SELinux label. Apply it before publication, not after rename.
    if os.path.exists("/sys/fs/selinux/enforce"):
        context = run_tool(Tool.MATCHPATHCON, ("-n", BIN_DIR + "/" + BINARY)).strip()
        if not context or b"\n" in context:
            raise StateError("Cannot determine canonical AGY SELinux context")
        os.setxattr(fd, "security.selinux", context + b"\0")
        if os.getxattr(fd, "security.selinux").rstrip(b"\0") != context:
            raise StateError("Cannot verify staged AGY SELinux context")


def _read_operator(operator, output):
    args = ["/usr/bin/python3", "-I", "-c", _COPY_OPERATOR,
            operator.pw_dir + "/.local/bin/agy", str(MAX_BINARY)]
    deadline = time.monotonic() + 120
    with subprocess.Popen(
        args, user=operator.pw_uid, group=operator.pw_gid, extra_groups=[],
        cwd="/", env={"PATH": "/usr/bin:/usr/sbin", "HOME": operator.pw_dir,
                      "LANG": "C.UTF-8"},
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        close_fds=True,
    ) as child:
        try:
            total = 0
            with selectors.DefaultSelector() as selector, \
                    os.fdopen(os.dup(output), "wb") as target:
                selector.register(child.stdout, selectors.EVENT_READ)
                while True:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0 or not selector.select(remaining):
                        raise StateError("Administrator-local AGY staging timed out")
                    data = os.read(child.stdout.fileno(), 1024 * 1024)
                    if not data:
                        break
                    total += len(data)
                    if total > MAX_BINARY:
                        raise StateError("Administrator-local AGY exceeds size limit")
                    target.write(data)
            if child.wait(timeout=max(0.1, deadline - time.monotonic())):
                raise StateError("Cannot read administrator-local AGY as the operator")
        finally:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=5)


def _stage(directory, state, operator, expected, rollback):
    _discard(directory, STAGE, (0o600, 0o755))
    fd = _new(directory, STAGE)
    try:
        if rollback:
            source = _open(state, BACKUP, (0o600,))
            try:
                _copy(source, fd)
            finally:
                os.close(source)
        else:
            _read_operator(operator, fd)
        if not 0 < os.fstat(fd).st_size <= MAX_BINARY or _digest(fd) != expected:
            raise StateError("Candidate bytes do not match approved SHA-256")
        _label(fd)
        os.fchmod(fd, 0o755)
        os.fsync(fd)
        os.fsync(directory)
    except BaseException:
        os.close(fd)
        _discard(directory, STAGE, (0o600, 0o755))
        raise
    else:
        os.close(fd)


def _retain(directory, state, expected):
    if _hash(state, BACKUP, 0o600) == expected:
        return
    _discard(state, BACKUP_STAGE, (0o600,))
    source = _open(directory, BINARY, (0o755,))
    try:
        output = _new(state, BACKUP_STAGE)
        try:
            _copy(source, output)
            if _digest(output) != expected:
                raise StateError("Previous AGY bytes changed during backup")
            os.fsync(output)
        finally:
            os.close(output)
        os.replace(BACKUP_STAGE, BACKUP, src_dir_fd=state, dst_dir_fd=state)
        os.fsync(state)
    finally:
        os.close(source)


def _finish(directory, state, intent):
    current = _hash(directory, BINARY, 0o755)
    if current == intent.previous:
        if _hash(directory, STAGE, 0o755) != intent.candidate:
            raise StateError("Staged AGY candidate no longer matches update intent")
        if intent.previous:
            _retain(directory, state, intent.previous)
        elif _hash(state, BACKUP, 0o600):
            raise StateError("Unexpected previous AGY binary during initial adoption")
        os.replace(STAGE, BINARY, src_dir_fd=directory, dst_dir_fd=directory)
        os.fsync(directory)
    elif current != intent.candidate:
        raise StateError("Installed AGY differs from both sides of interrupted update")
    # Handles a crash after atomic rename but before the intent was removed.
    if (_hash(directory, BINARY, 0o755) != intent.candidate
            or _hash(state, BACKUP, 0o600) != intent.previous):
        raise StateError("Cannot verify AGY promotion and protected rollback copy")
    os.fsync(directory)
    os.fsync(state)
    _discard(state, BACKUP_STAGE, (0o600,))
    atomic_write(state, APPROVED, intent.candidate.encode("ascii"))
    management._remove(STATE_DIR, INTENT)


def _quiescent(config):
    from . import activation, display, execution, host_guard, runtime

    from .transfer import pending as transfer_pending
    if transfer_pending() is not None:
        raise StateError("Recover conversation transfer with copy --recover before changing shared AGY")
    from .lifecycle import require_no_pending
    require_no_pending()
    boxes, creating = management._all_records()
    if creating:
        raise StateError("Finish incomplete box creation before changing shared AGY")
    for box in boxes.values():
        if check_box_identity(box, config.project_gid) != box:
            raise StateError("Box identity differs from canonical configuration")
        if execution.excluded(box.id):
            raise StateError("Recover interrupted box operation with stop before changing shared AGY")
        owned = execution.units(box) if host_guard.running_systemd() else []
        if (owned or activation._runtime(box.id) is not None or os.path.lexists(runtime.path(box))
                or os.path.lexists(display.path(box.id))):
            raise StateError("Stop all box runtimes before changing shared AGY")
        execution.verify_processes(box, [])


def verify_installed():
    """Check the fixed executable's trust boundary; do not invoke AGY."""
    with open_trusted_directory(BIN_DIR, private=False) as directory:
        fd = _open(directory, BINARY, (0o755,), optional=True)
        if fd is None:
            raise StateError("Shared AGY not installed; use sudo agy-box-cli agy-binary promote")
        os.close(fd)


def verify_usable(config):
    """Verify approved bytes and supported native version as an isolated non-root user."""
    from .conversations import parse_version

    with open_trusted_directory(STATE_DIR) as state, open_trusted_directory(BIN_DIR, private=False) as directory:
        try:
            approved = read_private_file(state, APPROVED, 64).decode("ascii")
        except FileNotFoundError:
            raise StateError("Legacy AGY install has no approved digest. Reconcile it using Install.") from None
        if _hash(directory, BINARY, 0o755) != validate_digest(approved):
            raise StateError("Shared AGY does not match the approved digest")
    operator = operator_account(config.operator, config.operator_uid)
    args = (Tool.SYSTEMD_RUN.value, "--quiet", "--wait", "--pipe", "--collect",
            "--uid=" + str(operator.pw_uid), "--gid=" + str(operator.pw_gid),
            "--working-directory=/", "--property=PrivateNetwork=yes", "--property=PrivateIPC=yes",
            "--property=PrivateTmp=yes", "--property=ProtectHome=yes", "--property=NoNewPrivileges=yes",
            "--property=ProtectSystem=strict", "--property=RestrictAddressFamilies=AF_UNSPEC",
            "--property=InaccessiblePaths=-/dev/shm",
            "--property=LimitFSIZE=4096", "--property=TimeoutStartSec=5s", "--property=RuntimeMaxSec=12s",
            "/usr/bin/env", "-i", "HOME=/tmp", "PATH=/usr/bin:/usr/sbin", "LANG=C.UTF-8",
            "/usr/bin/python3", "-I", "-c",
            "from agy_box_cli.conversations import native_version; print(native_version())")
    try:
        completed = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                   stderr=subprocess.DEVNULL, timeout=18, check=False)
        version = parse_version(completed.stdout)
    except (OSError, ValueError, subprocess.TimeoutExpired):
        raise StateError("Cannot run approved AGY in the unprivileged version check") from None
    if completed.returncode:
        raise StateError(f"Approved AGY version worker refused (exit {completed.returncode})")
    if version is None:
        raise StateError("Approved AGY did not report a supported version")
    return version


def update(action, expected=None, *, compatible=False):
    management._root()
    if action not in ("promote", "rollback", "resume"):
        raise ConfigError("Unknown AGY binary action")
    if action == "resume":
        if expected is not None or compatible:
            raise ConfigError("Resume accepts no new candidate or rollback authorization")
    else:
        validate_digest(expected)
        if action == "rollback" and not compatible:
            raise StateError("Rollback requires --compatible-state after verifying or restoring compatible data")
    with mutation_lock():
        config = management.ensure_initialized()
        with open_trusted_directory(BIN_DIR, private=False) as directory, \
                open_trusted_directory(STATE_DIR) as state:
            intent = pending()
            if action == "resume":
                if intent is None:
                    raise StateError("No interrupted AGY update to resume")
                _quiescent(config)
                _finish(directory, state, intent)
                return intent.candidate
            require_clear()
            previous = _hash(directory, BINARY, 0o755)
            if action == "promote" and previous == expected:
                # Legacy installations may have pending boxes and no approved
                # receipt. Record approval only for the already installed bytes.
                atomic_write(state, APPROVED, expected.encode("ascii"))
                return expected
            _quiescent(config)
            backup = _hash(state, BACKUP, 0o600)
            if action == "rollback" and (not previous or backup != expected):
                raise StateError("Protected rollback binary does not match approved SHA-256")
            if previous == expected:
                _discard(directory, STAGE, (0o600, 0o755))
                _discard(state, BACKUP_STAGE, (0o600,))
                atomic_write(state, APPROVED, expected.encode("ascii"))
                return expected
            if not previous and backup:
                raise StateError("Previous AGY binary exists without an installed executable")
            operator = operator_account(config.operator, config.operator_uid)
            try:
                _stage(directory, state, operator, expected, action == "rollback")
            except subprocess.TimeoutExpired:
                raise StateError("Administrator-local AGY staging timed out") from None
            intent = Update(previous, expected)
            management._write(STATE_DIR, INTENT, intent)
            _finish(directory, state, intent)
            return expected
