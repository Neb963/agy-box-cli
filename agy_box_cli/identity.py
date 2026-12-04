"""Persistent Linux identity provisioning. No box process is launched here."""

import grp
import os
import pwd
import stat

from .config import MAX_ID, PROJECT_GROUP, SUBID_COUNT, Box, positive_id
from .native import Tool, run_tool
from .state import StateError, open_trusted_directory

NOLOGIN = "/usr/sbin/nologin"


def lookup(getter, value):
    try:
        return getter(value)
    except KeyError:
        return None


def operator_account(name, uid=None):
    account = lookup(pwd.getpwnam, name)
    if (account is None or account.pw_uid == 0 or account.pw_gid == 0
            or account.pw_name.startswith("agy-box-")
            or uid is not None and account.pw_uid != uid):
        raise StateError("Designated operator must be an existing non-root, non-box account")
    if sum(user.pw_uid == account.pw_uid for user in pwd.getpwall()) != 1:
        raise StateError("Designated operator UID is not unique")
    return account


def locked_shadow(name):
    fd = os.open("/etc/shadow", os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    with os.fdopen(fd, "r", encoding="utf-8") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise StateError("Unsafe shadow account database")
        matches = [line.rstrip("\n").split(":") for line in stream if line.startswith(name + ":")]
    return (len(matches) == 1 and len(matches[0]) == 9
            and matches[0][1].startswith(("!", "*")) and matches[0][7] == "1")


def read_subids(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    with os.fdopen(fd, "r", encoding="ascii") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise StateError("Unsafe subordinate ID allocation file")
        rows = []
        for line in stream:
            if not line.strip() or line.startswith("#"):
                continue
            parts = line.rstrip("\n").split(":")
            if len(parts) != 3 or not parts[0]:
                raise StateError("Invalid subordinate ID allocation")
            try:
                start, count = map(int, parts[1:])
                positive_id(start)
                positive_id(count)
            except ValueError:
                raise StateError("Invalid subordinate ID allocation") from None
            if start + count - 1 > MAX_ID:
                raise StateError("Subordinate ID range overflows")
            rows.append((parts[0], start, count))
    return rows


def verify_range(rows, name, uid, real_ids):
    own = [row for row in rows if row[0] in (name, str(uid))]
    if len(own) != 1 or own[0][2] != SUBID_COUNT:
        raise StateError("Expected one native 65536-ID subordinate allocation")
    _, start, count = own[0]
    end = start + count
    if any(start <= value < end for value in real_ids):
        raise StateError("Subordinate range overlaps a real identity")
    for row in rows:
        if row is own[0]:
            continue
        _, other, size = row
        if start < other + size and other < end:
            raise StateError("Subordinate range overlaps another allocation")
    return start


def verify_real_id(rows, value):
    positive_id(value)
    if any(start <= value < start + count for _, start, count in rows):
        raise StateError("Real identity overlaps a subordinate allocation")


def verify_project_group(gid):
    group = lookup(grp.getgrnam, PROJECT_GROUP)
    if group is None or group.gr_gid != gid or gid == 0:
        raise StateError("Shared collaboration group does not match canonical configuration")
    if sum(g.gr_gid == gid for g in grp.getgrall()) != 1:
        raise StateError("Shared collaboration group ID is not unique")
    verify_real_id(read_subids("/etc/subgid"), gid)
    return group


def provision_project_group(operator):
    group = lookup(grp.getgrnam, PROJECT_GROUP)
    if group is None:
        run_tool(Tool.GROUPADD, ("--system", "--", PROJECT_GROUP))
        group = grp.getgrnam(PROJECT_GROUP)
    verify_project_group(group.gr_gid)
    if any(member != operator.pw_name for member in group.gr_mem):
        raise StateError("Unexpected member of initializing collaboration group")
    if any(user.pw_gid == group.gr_gid for user in pwd.getpwall()):
        raise StateError("Unexpected primary membership of initializing collaboration group")
    if operator.pw_name not in group.gr_mem:
        run_tool(Tool.USERMOD, ("--append", "--groups", PROJECT_GROUP, "--", operator.pw_name))
    return group.gr_gid


def check_box_identity(request, project_gid, *, require_home=True):
    account = lookup(pwd.getpwnam, request.account)
    group = lookup(grp.getgrnam, request.account)
    if account is None or group is None:
        raise StateError("Box identity is incomplete")
    if (account.pw_uid == 0 or account.pw_gid == 0 or account.pw_gid != group.gr_gid
            or group.gr_gid == project_gid or group.gr_mem
            or account.pw_dir != request.home or account.pw_shell != NOLOGIN
            or set(os.getgrouplist(account.pw_name, account.pw_gid)) != {group.gr_gid, project_gid}):
        raise StateError("Box account or group does not match locked identity policy")
    users = pwd.getpwall()
    groups = grp.getgrall()
    if (sum(user.pw_uid == account.pw_uid for user in users) != 1
            or sum(user.pw_gid == group.gr_gid for user in users) != 1
            or sum(g.gr_gid == group.gr_gid for g in groups) != 1):
        raise StateError("Box UID/GID is not dedicated")
    shadow = locked_shadow(request.account)
    if not shadow:
        raise StateError("Box account must remain locked and expired until safe execution exists")
    uid_rows = read_subids("/etc/subuid")
    gid_rows = read_subids("/etc/subgid")
    verify_real_id(uid_rows, account.pw_uid)
    verify_real_id(gid_rows, account.pw_gid)
    subuid = verify_range(uid_rows, account.pw_name, account.pw_uid, [u.pw_uid for u in users])
    subgid = verify_range(gid_rows, account.pw_name, account.pw_uid, [g.gr_gid for g in groups])
    if require_home:
        with open_trusted_directory("/home", private=False) as parent:
            fd = os.open(request.account, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                         dir_fd=parent)
            try:
                info = os.fstat(fd)
                if (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) != (
                    account.pw_uid, account.pw_gid, 0o700
                ):
                    raise StateError("Box home ownership or permissions are unsafe")
            finally:
                os.close(fd)
    return Box(request.id, request.name, request.color, request.relay, request.workdir,
               account.pw_uid, group.gr_gid, subuid, subgid,
               relay_hostname=request.relay_hostname, relay_endpoint=request.relay_endpoint)


def reserve_box_identity(request, project_gid):
    """Only call after persisting the creation intent under the global lock."""
    verify_project_group(project_gid)
    account = lookup(pwd.getpwnam, request.account)
    group = lookup(grp.getgrnam, request.account)
    if account is None:
        if group is None:
            run_tool(Tool.GROUPADD, ("--", request.account))
            group = grp.getgrnam(request.account)
        if (group.gr_gid in (0, project_gid) or group.gr_mem
                or any(u.pw_gid == group.gr_gid for u in pwd.getpwall())
                or sum(g.gr_gid == group.gr_gid for g in grp.getgrall()) != 1):
            raise StateError("Reserved box group is not dedicated")
        verify_real_id(read_subids("/etc/subgid"), group.gr_gid)
        run_tool(Tool.USERADD, (
            "--no-create-home", "--no-log-init", "--no-user-group", "--gid", str(group.gr_gid),
            "--groups", PROJECT_GROUP, "--home-dir", request.home,
            "--shell", NOLOGIN, "--expiredate", "1970-01-02", "--password", "!",
            "--key", "SUB_UID_COUNT=65536", "--key", "SUB_GID_COUNT=65536",
            "--", request.account,
        ), timeout=90)
    box = check_box_identity(request, project_gid, require_home=False)
    with open_trusted_directory("/home", private=False) as parent:
        try:
            os.mkdir(request.account, 0o700, dir_fd=parent)
            os.fsync(parent)
        except FileExistsError:
            pass
        fd = os.open(request.account, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                     dir_fd=parent)
        try:
            info = os.fstat(fd)
            if info.st_uid == info.st_gid == 0 and not os.listdir(fd):
                # Newly created, or interrupted before ownership publication.
                os.fchmod(fd, 0o700)
                os.fchown(fd, box.uid, box.gid)
                os.fsync(fd)
                os.fsync(parent)
            elif (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) != (
                box.uid, box.gid, 0o700
            ):
                raise StateError("Refusing to adopt an unexpected box home")
        finally:
            os.close(fd)
    return check_box_identity(request, project_gid)
