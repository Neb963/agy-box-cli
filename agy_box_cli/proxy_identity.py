"""Reserve a dedicated non-login service UID per box; never reuse it implicitly."""

from dataclasses import dataclass
import grp
import os
import pwd

from .config import STATE_DIR, MAX_CONFIG_BYTES, encode_record, parse_record, positive_id, validate_box_id
from .identity import lookup, locked_shadow, read_subids, verify_real_id
from .native import Tool, run_tool
from .state import StateError, atomic_write, open_trusted_directory, read_private_file


@dataclass(frozen=True)
class Worker:
    id: str
    uid: int = 0
    gid: int = 0

    def __post_init__(self):
        validate_box_id(self.id)
        if (self.uid, self.gid) != (0, 0):
            positive_id(self.uid)
            positive_id(self.gid)

    @property
    def name(self):
        return "agy-rs-" + self.id


class ResolverWorker(Worker):
    @property
    def name(self):
        return "agy-dns-" + self.id


def _verify_worker(worker, *, pending=False):
    if worker.uid == 0:
        raise StateError("Proxy service identity reservation is incomplete")
    user = lookup(pwd.getpwnam, worker.name)
    group = lookup(grp.getgrnam, worker.name)
    if (user is None or group is None or user.pw_uid != worker.uid
            or user.pw_gid != worker.gid or group.gr_gid != worker.gid or group.gr_mem
            or user.pw_shell != "/usr/sbin/nologin" or user.pw_dir != "/nonexistent"
            or set(os.getgrouplist(worker.name, worker.gid)) != {worker.gid}
            or sum(u.pw_uid == worker.uid for u in pwd.getpwall()) != 1
            or sum(u.pw_gid == worker.gid for u in pwd.getpwall()) != 1
            or sum(g.gr_gid == worker.gid for g in grp.getgrall()) != 1
):
        raise StateError("Proxy service identity is not dedicated and locked")
    if not pending and not locked_shadow(worker.name):
        raise StateError("Proxy service account is not locked and expired")
    for path, number in (("/etc/subuid", worker.uid), ("/etc/subgid", worker.gid)):
        rows = read_subids(path)
        verify_real_id(rows, number)
        if any(owner in (worker.name, str(worker.uid)) for owner, _, _ in rows):
            raise StateError("Proxy service identity must not have subordinate IDs")
    return worker


def verify_worker(worker):
    return _verify_worker(worker)


def load_worker(box_id, *, resolver=False):
    """Read and verify an existing reservation without allocating or repairing it."""
    kind = ResolverWorker if resolver else Worker
    filename = ("resolver-" if resolver else "proxy-") + validate_box_id(box_id) + ".toml"
    with open_trusted_directory(STATE_DIR) as directory:
        record = parse_record(read_private_file(directory, filename, MAX_CONFIG_BYTES), kind)
    if record.id != box_id:
        raise StateError("Proxy identity reservation ID mismatch")
    return verify_worker(record)


def reserve_worker(box_id, *, resolver=False):
    """Caller holds global mutation lock; persist reservation before native changes."""
    kind = ResolverWorker if resolver else Worker
    request = kind(box_id)
    filename = ("resolver-" if resolver else "proxy-") + box_id + ".toml"
    with open_trusted_directory(STATE_DIR) as directory:
        try:
            record = parse_record(read_private_file(directory, filename, MAX_CONFIG_BYTES), kind)
        except FileNotFoundError:
            if (lookup(pwd.getpwnam, request.name) is not None
                    or lookup(grp.getgrnam, request.name) is not None):
                raise StateError("Unexpected proxy identity collision")
            atomic_write(directory, filename, encode_record(request))
            record = request
        if record.id != box_id:
            raise StateError("Proxy identity reservation ID mismatch")
        if record.uid:
            return verify_worker(record)
        group = lookup(grp.getgrnam, request.name)
        if group is None:
            run_tool(Tool.GROUPADD, ("--system", "--", request.name))
            group = grp.getgrnam(request.name)
        if (group.gr_gid == 0 or group.gr_mem
                or sum(g.gr_gid == group.gr_gid for g in grp.getgrall()) != 1):
            raise StateError("Unexpected reserved proxy group")
        user = lookup(pwd.getpwnam, request.name)
        if user is None:
            if any(u.pw_gid == group.gr_gid for u in pwd.getpwall()):
                raise StateError("Reserved proxy group already has a primary member")
            verify_real_id(read_subids("/etc/subgid"), group.gr_gid)
            run_tool(Tool.USERADD, ("--system", "--no-create-home", "--no-user-group",
                                   "--gid", str(group.gr_gid), "--home-dir", "/nonexistent",
                                   "--shell", "/usr/sbin/nologin", "--expiredate", "1970-01-02",
                                   "--password", "!", "--", request.name), timeout=30)
            user = pwd.getpwnam(request.name)
        # Shadow's system-account creation can omit account aging fields,
        # even with --expiredate. Verify the reserved identity before setting
        # its explicit expiry using usermod, then verify the real shadow row.
        record = _verify_worker(kind(box_id, user.pw_uid, group.gr_gid), pending=True)
        if not locked_shadow(record.name):
            run_tool(Tool.USERMOD, ("--lock", "--expiredate", "1970-01-02", "--", record.name),
                     timeout=30)
        verify_worker(record)
        atomic_write(directory, filename, encode_record(record))
        return record
