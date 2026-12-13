"""Approved, scoped POSIX ACL changes; no symlink or mount traversal."""

from contextlib import contextmanager
import os
import pwd
import stat

from .config import validate_workspace_path, validate_workdir
from .native import Tool, run_tool
from .state import StateError, _check_directory

_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_SYSTEM_TREES = ("/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/boot",
                 "/dev", "/proc", "/sys", "/run", "/root", "/tmp", "/var/tmp",
                 "/var/lib", "/var/log", "/var/cache", "/var/spool", "/var/run")
_SYSTEM_ROOTS = {"/home", "/srv", "/opt", "/mnt", "/media", "/var"}


def validate_project_root(path, operator):
    validate_workspace_path(path)
    if path in _SYSTEM_ROOTS or any(
        path == tree or path.startswith(tree + "/") for tree in _SYSTEM_TREES
    ):
        raise StateError("Select a dedicated project directory, not a system tree")
    if (path == operator.pw_dir or operator.pw_dir.startswith(path + "/")
            or path.startswith("/home/agy-box-")):
        raise StateError("Workspace must not contain a private account home")
    return path


def _acl(fd):
    result = run_tool(Tool.GETFACL, ("-c", "-n", "-p", f"/proc/self/fd/{fd}"),
                      pass_fds=(fd,))
    entries = {}
    for raw in result.decode("ascii").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        key, sep, permissions = line.rpartition(":")
        if not sep or len(permissions) != 3 or any(
            char not in (expected, "-") for char, expected in zip(permissions, "rwx")
        ):
            raise StateError("Unexpected POSIX ACL format")
        if key in entries:
            raise StateError("Duplicate POSIX ACL entry")
        entries[key] = sum(bit for char, bit in zip(permissions, (4, 2, 1)) if char != "-")
    if not {"user:", "group:", "other:"} <= entries.keys():
        raise StateError("Incomplete POSIX ACL")
    return entries


def _permissions(bits):
    return "".join(char if bits & bit else "-" for char, bit in zip("rwx", (4, 2, 1)))


def _effective(entries, key, prefix=""):
    return entries.get(prefix + key, 0) & entries.get(prefix + "mask:", 7)


def _group_bits(entries, info, gid):
    bits = _effective(entries, f"group:{gid}")
    if info.st_gid == gid:
        bits |= _effective(entries, "group:")
    if info.st_gid != gid and f"group:{gid}" not in entries:
        bits = entries["other:"]
    return bits


def _operator_bits(entries, info, operator):
    if info.st_uid == operator.pw_uid:
        return entries["user:"]
    if f"user:{operator.pw_uid}" in entries:
        return _effective(entries, f"user:{operator.pw_uid}")
    groups = set(os.getgrouplist(operator.pw_name, operator.pw_gid))
    matched = info.st_gid in groups
    bits = _effective(entries, "group:") if matched else 0
    for gid in groups:
        key = f"group:{gid}"
        if key in entries:
            matched = True
            bits |= _effective(entries, key)
    return bits if matched else entries["other:"]


def _ancestor_traversable(fd, operator, project_gid):
    entries = _acl(fd)
    info = os.fstat(fd)
    bits = entries["other:"] if project_gid is None else _group_bits(entries, info, project_gid)
    return bool(bits & 1 and _operator_bits(entries, info, operator) & 1)


@contextmanager
def _project_parent(path, operator, project_gid=None, *, box_user=None):
    validate_project_root(path, operator)
    parts = path.split("/")[1:]
    fd = os.open("/", _FLAGS)
    try:
        _check_directory(fd, 0, system_root=True)
        for part in parts[:-1]:
            child = os.open(part, _FLAGS, dir_fd=fd)
            os.close(fd)
            fd = child
            info = os.fstat(fd)
            if info.st_uid not in (0, operator.pw_uid) or info.st_mode & 0o022:
                raise StateError("Workspace ancestor is not root/operator-controlled")
            if not _ancestor_traversable(fd, operator, project_gid):
                raise StateError("Workspace ancestor blocks box traversal; choose an accessible dedicated directory")
            if box_user is not None and not _operator_bits(_acl(fd), info, box_user) & 1:
                raise StateError("Workspace ancestor blocks the assigned box account")
        yield fd, parts[-1]
    finally:
        os.close(fd)


def preflight_workspace(request, operator, project_gid=None):
    with _project_parent(request.workspace_root, operator, project_gid) as (parent, name):
        try:
            fd = os.open(name, _FLAGS, dir_fd=parent)
        except FileNotFoundError:
            return False
        try:
            if os.fstat(fd).st_uid not in (0, operator.pw_uid):
                raise StateError("Workspace root must be owned by root or the designated operator")
            if not request.approved:
                raise StateError("Existing workspace permission changes require --approve-workspace")
            if request.repair_existing:
                _repair_tree(fd)
            return True
        finally:
            os.close(fd)


def _merged_acl(entries, info, operator_uid, project_gid, directory):
    result = dict(entries)
    wanted = 7 if directory or info.st_mode & 0o111 else 6
    prefixes = ("", "default:") if directory else ("",)
    for prefix in prefixes:
        exists = prefix + "user:" in entries
        if not exists:
            result.update({prefix + "user:": 7, prefix + "group:": 7, prefix + "other:": 0})
        # Preserve effective access of unrelated existing ACL entries when
        # raising the mask; never unmask previously ineffective permissions.
        if exists:
            old_mask = entries.get(prefix + "mask:", 7)
            for key in list(result):
                if key.startswith(prefix) and (prefix or not key.startswith("default:")):
                    suffix = key[len(prefix):]
                    if suffix == "group:" or suffix.startswith("group:") or (
                        suffix.startswith("user:") and suffix != "user:"
                    ):
                        result[key] &= old_mask
        if directory and exists and info.st_gid != project_gid:
            previous = prefix + f"group:{info.st_gid}"
            result[previous] = result.get(previous, 0) | result[prefix + "group:"]
        result[prefix + "user:"] |= wanted
        if directory or info.st_gid == project_gid:
            result[prefix + "group:"] |= wanted
        result[prefix + f"user:{operator_uid}"] = wanted
        result[prefix + f"group:{project_gid}"] = wanted
        mask = result[prefix + "group:"]
        for key, bits in result.items():
            if key.startswith(prefix) and (prefix or not key.startswith("default:")):
                suffix = key[len(prefix):]
                if (suffix.startswith("group:") or suffix.startswith("user:")) and suffix not in ("group:", "user:"):
                    mask |= bits
        result[prefix + "mask:"] = mask
    return result


def _validate_repair_entry(info):
    directory = stat.S_ISDIR(info.st_mode)
    if not directory and (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1):
        raise StateError("Workspace repair refuses special or multiply linked files")
    if info.st_mode & (stat.S_ISUID | stat.S_ISVTX) or (
        not directory and info.st_mode & stat.S_ISGID
    ):
        raise StateError("Workspace repair refuses set-ID or sticky entries")
    return directory


def _apply(fd, operator_uid, project_gid):
    info = os.fstat(fd)
    directory = _validate_repair_entry(info)
    acl = _merged_acl(_acl(fd), info, operator_uid, project_gid, directory)
    if directory:
        if info.st_gid != project_gid:
            os.fchown(fd, -1, project_gid)
        os.fchmod(fd, stat.S_IMODE(info.st_mode) | stat.S_ISGID)
    spec = ",".join(key + ":" + _permissions(bits) for key, bits in acl.items())
    run_tool(Tool.SETFACL, ("--no-mask", "--set", spec, "--", f"/proc/self/fd/{fd}"),
             pass_fds=(fd,))
    actual = _acl(fd)
    if actual != acl:
        raise StateError("Workspace ACL did not match approved permissions")
    if directory and (os.fstat(fd).st_gid != project_gid or not os.fstat(fd).st_mode & stat.S_ISGID):
        raise StateError("Workspace directory did not retain collaboration group and setgid")
    os.fsync(fd)


def _mount_id(fd):
    with open(f"/proc/self/fdinfo/{fd}", encoding="ascii") as stream:
        for line in stream:
            if line.startswith("mnt_id:"):
                return int(line.split()[1])
    raise StateError("Cannot verify workspace mount boundary")


def _repair_tree(root, *, operator_uid=None, project_gid=None):
    """One explicitly approved tree only; links are not traversed or modified."""
    mount = _mount_id(root)
    _validate_repair_entry(os.fstat(root))
    def visit(directory):
        for name in sorted(os.listdir(directory)):
            entry = os.open(name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory)
            try:
                info = os.fstat(entry)
                if stat.S_ISLNK(info.st_mode):
                    continue
                if _mount_id(entry) != mount:
                    raise StateError("Workspace repair refuses nested mount points")
                _validate_repair_entry(info)
                flags = os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC
                if stat.S_ISDIR(info.st_mode):
                    flags |= os.O_DIRECTORY
                child = os.open(f"/proc/self/fd/{entry}", flags)
                try:
                    current = os.fstat(child)
                    if (current.st_dev, current.st_ino) != (info.st_dev, info.st_ino):
                        raise StateError("Workspace entry changed during repair")
                    if stat.S_ISDIR(info.st_mode):
                        visit(child)
                    if operator_uid is not None:
                        _apply(child, operator_uid, project_gid)
                finally:
                    os.close(child)
            finally:
                os.close(entry)
    visit(root)


def configure_workspace(request, operator, project_gid, *, resumed=False):
    with _project_parent(request.workspace_root, operator, project_gid) as (parent, name):
        try:
            fd = os.open(name, _FLAGS, dir_fd=parent)
        except FileNotFoundError:
            os.mkdir(name, 0o700, dir_fd=parent)
            os.fsync(parent)
            fd = os.open(name, _FLAGS, dir_fd=parent)
        else:
            if not request.approved and not resumed:
                os.close(fd)
                raise StateError("Existing workspace permission changes require --approve-workspace")
        try:
            if os.fstat(fd).st_uid not in (0, operator.pw_uid):
                raise StateError("Workspace root must be owned by root or the designated operator")
            if request.repair_existing:
                _repair_tree(fd)
                _repair_tree(fd, operator_uid=operator.pw_uid, project_gid=project_gid)
            _apply(fd, operator.pw_uid, project_gid)
        finally:
            os.close(fd)


def verify_workdir(config, path, *, box=None):
    from .identity import operator_account

    root = config.workspace_root
    validate_workdir(root, path)
    operator = operator_account(config.operator, config.operator_uid)
    box_user = pwd.getpwuid(box.uid) if box is not None else None
    relative = [] if path == root else path[len(root) + 1:].split("/")
    with _project_parent(root, operator, config.project_gid, box_user=box_user) as (parent, name):
        fd = os.open(name, _FLAGS, dir_fd=parent)
        try:
            mount = _mount_id(fd)
            for index in range(len(relative) + 1):
                info = os.fstat(fd)
                entries = _acl(fd)
                needed = 7 if index == len(relative) else 1
                if (_group_bits(entries, info, config.project_gid) & needed != needed
                        or _operator_bits(entries, info, operator) & needed != needed):
                    raise StateError("Working directory is not accessible to the operator and boxes; approve scoped repair")
                if box_user is not None and _operator_bits(entries, info, box_user) & needed != needed:
                    raise StateError("Working directory denies access to the assigned box account")
                if _mount_id(fd) != mount:
                    raise StateError("Working directory crosses a nested mount")
                if index < len(relative):
                    child = os.open(relative[index], _FLAGS, dir_fd=fd)
                    os.close(fd)
                    fd = child
        finally:
            os.close(fd)
    return path
