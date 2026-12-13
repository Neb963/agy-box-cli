"""Root-owned file primitives. Callers must hold the mutation lock for writes."""

from contextlib import contextmanager
import errno
import fcntl
import os
import secrets
import stat
import time

from .config import RUNTIME_DIR

_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_FILE_FLAGS = os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
LOCK_NAME = "mutation.lock"


class StateError(RuntimeError):
    """Unsafe or unavailable state."""


def _check_directory(fd, owner, *, system_root=False):
    info = os.fstat(fd)
    forbidden = 0o022
    # Fedora Cloud may ship / as root:root 0775. GID 0 is a trusted
    # system group; box identities must never receive it. This exception
    # applies only to /, not to any managed directory or other ancestor.
    if (system_root and owner == 0 and info.st_uid == info.st_gid == 0
            and stat.S_ISDIR(info.st_mode) and info.st_mode & 0o020
            and not info.st_mode & 0o002):
        # Group mode bits may instead be an extended POSIX ACL mask.
        # Do not accept an ACL that could delegate root-directory write.
        try:
            os.getxattr(fd, "system.posix_acl_access")
        except OSError as error:
            if error.errno not in (errno.ENODATA, errno.ENOTSUP):
                raise StateError("Cannot verify system-root access ACL") from None
        else:
            raise StateError("Group-writable system root has an extended access ACL")
        forbidden = 0o002
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != owner or info.st_mode & forbidden:
        raise StateError(
            f"Untrusted management directory (uid={info.st_uid}, gid={info.st_gid}, "
            f"mode={stat.S_IMODE(info.st_mode):04o})"
        )


@contextmanager
def open_trusted_directory(path, *, private=True):
    """Open an absolute path through system-owned ancestors without symlinks."""
    if not isinstance(path, str) or not path.startswith("/") or os.path.normpath(path) != path:
        raise StateError("Invalid management directory path")
    fd = os.open("/", _DIR_FLAGS)
    try:
        _check_directory(fd, 0, system_root=True)
        for part in path.split("/")[1:]:
            if not part:
                raise StateError("Invalid management directory component")
            child = os.open(part, _DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = child
            _check_directory(fd, 0)
        if private and stat.S_IMODE(os.fstat(fd).st_mode) != 0o700:
            raise StateError("Management directory must have mode 0700")
        yield fd
    finally:
        os.close(fd)


def _check_name(name):
    if (not isinstance(name, str) or name in {"", ".", ".."}
            or "/" in name or "\x00" in name):
        raise StateError("Invalid management file name")


def _check_file(fd, owner, mode=0o600):
    info = os.fstat(fd)
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != owner or info.st_nlink != 1
            or (owner == 0 and info.st_gid != 0) or stat.S_IMODE(info.st_mode) != mode):
        raise StateError("Management file must be private, regular and singly linked")


def _open_existing(directory, name, owner, access=os.O_RDONLY, *, mode=0o600):
    fd = os.open(name, access | _FILE_FLAGS, dir_fd=directory)
    try:
        _check_file(fd, owner, mode)
    except BaseException:
        os.close(fd)
        raise
    return fd


def read_private_file(directory, name, limit, *, owner=0, mode=0o600):
    _check_directory(directory, owner)
    _check_name(name)
    if type(limit) is not int or limit <= 0:
        raise ValueError("Invalid read limit")
    fd = _open_existing(directory, name, owner, mode=mode)
    with os.fdopen(fd, "rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise StateError("Management file exceeds size limit")
    return data


def atomic_write(directory, name, data, *, owner=0, mode=0o600):
    """Flush file, atomically replace, then flush directory; never follow links."""
    _check_directory(directory, owner)
    _check_name(name)
    if name == LOCK_NAME:
        raise StateError("The mutation lock inode must never be replaced")
    # Non-secret resolver overlays are read-only bind mounts for unprivileged services.
    if mode not in (0o600, 0o440, 0o644) or (mode != 0o600 and owner != 0):
        raise StateError("Invalid protected file mode")
    if not isinstance(data, bytes):
        raise TypeError("Management file content must be bytes")
    try:
        existing = _open_existing(directory, name, owner, mode=mode)
    except FileNotFoundError:
        pass
    else:
        os.close(existing)
    temporary = ".new-" + secrets.token_hex(16)
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _FILE_FLAGS,
                 0o600, dir_fd=directory)
    try:
        with os.fdopen(fd, "wb") as stream:
            if owner == 0:
                os.fchown(stream.fileno(), 0, 0)
            os.fchmod(stream.fileno(), mode)
            _check_file(stream.fileno(), owner, mode)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, name, src_dir_fd=directory, dst_dir_fd=directory)
        os.fsync(directory)
    finally:
        try:
            os.unlink(temporary, dir_fd=directory)
        except FileNotFoundError:
            pass


@contextmanager
def _lock(directory, *, owner=0, timeout=30, operation="management"):
    _check_directory(directory, owner)
    if not isinstance(timeout, (int, float)) or not 0 <= timeout <= 300:
        raise ValueError("Invalid mutation lock timeout")
    try:
        fd = os.open(LOCK_NAME, os.O_RDWR | os.O_CREAT | os.O_EXCL | _FILE_FLAGS,
                     0o600, dir_fd=directory)
        try:
            os.fchmod(fd, 0o600)
        except BaseException:
            os.close(fd)
            raise
    except FileExistsError:
        fd = _open_existing(directory, LOCK_NAME, owner, os.O_RDWR)
    try:
        _check_file(fd, owner)
        deadline = time.monotonic() + timeout
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError as error:
                if error.errno not in (errno.EACCES, errno.EAGAIN):
                    raise
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    active = os.pread(fd, 64, 0).decode("ascii", errors="ignore").strip()
                    from .audit import ACTIONS
                    if active not in ACTIONS | {"management", "package maintenance"}:
                        active = "management"
                    raise StateError(f"Busy with {active}. Retry this command when the current operation finishes.") from None
                time.sleep(min(0.05, remaining))
        data = (operation + "\n").encode("ascii")
        os.pwrite(fd, data, 0)
        os.ftruncate(fd, len(data))
        yield
    finally:
        # Closing releases flock. Never unlink the shared lock inode.
        os.close(fd)


@contextmanager
def mutation_lock(*, timeout=30, operation=None):
    from .audit import ACTIONS, current_action

    operation = operation or current_action() or "management"
    if operation not in ACTIONS | {"management", "package maintenance"}:
        raise ValueError("Invalid management lock operation")
    with open_trusted_directory(RUNTIME_DIR) as directory:
        with _lock(directory, timeout=timeout, operation=operation):
            yield


def remove_private_file(directory, name, *, mode=0o600):
    """Remove only a verified protected regular file; never remove the lock."""
    _check_directory(directory, 0)
    _check_name(name)
    if name == LOCK_NAME:
        raise StateError("The mutation lock inode must never be removed")
    fd = _open_existing(directory, name, 0, mode=mode)
    os.close(fd)
    os.unlink(name, dir_fd=directory)
    os.fsync(directory)
