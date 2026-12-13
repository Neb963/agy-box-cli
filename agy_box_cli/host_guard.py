"""Initial-host-namespace egress denial and persistent user-manager masks."""

import hashlib
import json
import os
import pwd
import stat

from .config import CONFIG_DIR, CONFIG_NAME, RUNTIME_DIR, SUBID_COUNT, Box, Config, positive_id
from .identity import check_box_identity
from .native import Tool, run_tool
from .state import StateError, atomic_write, mutation_lock, open_trusted_directory, read_private_file

TABLE = "agy_box_host"
OWNER = "agy-box-cli managed initial-host UID guard"
DIGEST = "host-guard.sha256"
SYSTEM_UNITS = "/etc/systemd/system"


def running_systemd():
    return os.path.isdir("/run/systemd/system")


def ranges():
    """Cover reserved accounts even while stopped, retained or partly created."""
    from . import management

    active, creating, retired = management.inventory()
    reserved = {**creating, **active, **{key: item.box for key, item in retired.items()}}
    if not reserved:
        return [], ()
    config = management._read(CONFIG_DIR, CONFIG_NAME, Config, optional=True)
    if config is None:
        raise StateError("Cannot verify reserved guard identities without the canonical installation")
    accounts, intervals = [], []
    for request in reserved.values():
        try:
            account = pwd.getpwnam(request.account)
        except KeyError:
            if not isinstance(request, Box):
                continue  # The creation has not yet allocated a native user.
            raise StateError(f"Missing native reservation for box {request.id}") from None
        verified = check_box_identity(request, config.project_gid, require_home=False)
        if isinstance(request, Box) and verified != request:
            raise StateError(f"Native reservation changed for box {request.id}")
        if account.pw_uid != verified.uid:
            raise StateError(f"Native account changed for box {request.id}")
        accounts.append(account)
        intervals.extend(((verified.uid, verified.uid),
                          (verified.subuid, verified.subuid + SUBID_COUNT - 1)))
    return accounts, merge(intervals)


def merge(intervals):
    result = []
    for start, end in sorted(intervals):
        positive_id(start)
        positive_id(end)
        if start > end:
            raise StateError("Invalid host guard interval")
        if result and start <= result[-1][1] + 1:
            result[-1] = (result[-1][0], max(end, result[-1][1]))
        else:
            result.append((start, end))
    return tuple(result)


def policy(intervals, *, replace=False):
    lines = [f"delete table inet {TABLE}"] if replace else []
    lines += [f"table inet {TABLE} {{", f' comment "{OWNER}"',
              " chain output { type filter hook output priority -150; policy accept;"]
    if intervals:
        values = ", ".join(str(a) if a == b else f"{a}-{b}" for a, b in merge(intervals))
        lines.append("  meta skuid { " + values + " } counter drop")
    lines += [" }", "}"]
    return ("\n".join(lines) + "\n").encode("ascii")


def _entries():
    tables = json.loads(run_tool(Tool.NFT, ("-j", "list", "tables")))["nftables"]
    if not any(item.get("table", {}).get("family") == "inet" and
               item.get("table", {}).get("name") == TABLE for item in tables):
        return None
    entries = json.loads(run_tool(Tool.NFT, ("-s", "-j", "list", "table", "inet", TABLE)))["nftables"]
    table = next((item["table"] for item in entries if "table" in item), None)
    if table is None or table.get("comment") != OWNER:
        raise StateError("Unexpected host firewall table ownership")
    return [item for item in entries if "metainfo" not in item]


def _digest(entries):
    if entries is None:
        raise StateError("Missing initial-host egress guard")
    return hashlib.sha256(json.dumps(entries, sort_keys=True, separators=(",", ":")).encode()).hexdigest().encode()


def verify():
    with open_trusted_directory(RUNTIME_DIR) as fd:
        expected = read_private_file(fd, DIGEST, 64)
    if _digest(_entries()) != expected:
        raise StateError("Initial-host egress guard differs from installed policy")


def _unit_info(name):
    result = run_tool(Tool.SYSTEMCTL, ("show", name, "--property=LoadState,ActiveState"),
                      allow_missing_unit=True)
    return dict(line.split("=", 1) for line in result.decode().splitlines() if "=" in line)


def mask_accounts(accounts):
    """No PAM/logind user manager may start outside the box boundary."""
    changed = False
    names = [name for user in accounts for name in
             (f"user@{user.pw_uid}.service", f"user-runtime-dir@{user.pw_uid}.service")]
    with open_trusted_directory(SYSTEM_UNITS, private=False) as fd:
        for name in names:
            try:
                info = os.stat(name, dir_fd=fd, follow_symlinks=False)
            except FileNotFoundError:
                os.symlink("/dev/null", name, dir_fd=fd)
                changed = True
            else:
                if (not stat.S_ISLNK(info.st_mode) or info.st_uid != 0
                        or os.readlink(name, dir_fd=fd) != "/dev/null"):
                    raise StateError("Unexpected per-UID systemd unit override")
        if changed:
            os.fsync(fd)
    if changed:
        run_tool(Tool.SYSTEMCTL, ("daemon-reload",), timeout=30)
    for name in names:
        info = _unit_info(name)
        if info.get("LoadState") != "masked" or info.get("ActiveState") not in ("inactive", "failed"):
            raise StateError("Unmanaged user manager or runtime is active")


def require_host_namespace():
    if os.stat("/proc/self/ns/net").st_ino != os.stat("/proc/1/ns/net").st_ino:
        raise StateError("Host guard must run in the initial network namespace")


def refresh():
    """Caller holds global mutation lock; replace only our own table atomically."""
    require_host_namespace()
    accounts, intervals = ranges()
    exists = _entries() is not None
    run_tool(Tool.NFT, ("-f", "-"), input_data=policy(intervals, replace=exists))
    with open_trusted_directory(RUNTIME_DIR) as fd:
        atomic_write(fd, DIGEST, _digest(_entries()))
    verify()
    mask_accounts(accounts)


def remove():
    """Final package erase after every owned runtime has stopped."""
    require_host_namespace()
    unit = "agy-box-cli-guard.service"
    if _unit_info(unit).get("LoadState") != "not-found":
        run_tool(Tool.SYSTEMCTL, ("stop", unit), timeout=30)
        if _unit_info(unit).get("ActiveState") not in ("inactive", "failed"):
            raise StateError("Host guard service remains active")
    if _entries() is not None:
        run_tool(Tool.NFT, ("delete", "table", "inet", TABLE))
    from .state import remove_private_file
    with open_trusted_directory(RUNTIME_DIR) as fd:
        try:
            remove_private_file(fd, DIGEST)
        except FileNotFoundError:
            pass
    # Keep per-UID masks as denial policy while the locked native IDs are
    # reserved. Never restore an unmanaged user manager during uninstall.


def main():
    if os.geteuid() != 0:
        raise StateError("Host guard requires root")
    with mutation_lock():
        refresh()


if __name__ == "__main__":
    main()
