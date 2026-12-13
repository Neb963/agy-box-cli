"""Durable retirement and data-preserving package removal.

A retired account and its native primary/subordinate allocations remain
reserved indefinitely. No userdel, chown of shared files, remote logout or
numeric ID reclamation. Retirement is written before stopping any service.
"""
from dataclasses import asdict, dataclass, fields, replace
import os
from pathlib import Path
import re
import stat
import sys

from . import management
from .config import BOX_DIR, CONFIG_DIR, CONFIG_NAME, STATE_DIR, RUNTIME_DIR, Box, Config, ConfigError, validate_box_id
from .identity import check_box_identity
from .state import StateError, mutation_lock, open_trusted_directory

PREFIX = "retired-"
UNINSTALL = "uninstall.toml"
PACKAGE_MAINTENANCE = "package-maintenance"
DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
PATH = os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC


@dataclass(frozen=True)
class Retirement(Box):
    decision: str
    phase: str

    def __post_init__(self):
        super().__post_init__()
        if self.decision not in ("retain", "purge") or self.phase not in ("stop", "remove", "done"):
            raise ConfigError("Invalid retirement transaction")

    @property
    def box(self):
        return Box(**{field.name: getattr(self, field.name) for field in fields(Box)})


@dataclass(frozen=True)
class Uninstall:
    phase: str

    def __post_init__(self):
        if self.phase not in ("pending", "complete"):
            raise ConfigError("Invalid package removal intent")


def filename(box_id):
    return PREFIX + validate_box_id(box_id) + ".toml"


def record(box_id):
    saved = management._read(STATE_DIR, filename(box_id), Retirement, optional=True)
    if saved is not None and saved.id != box_id:
        raise StateError("Retirement record ID mismatch")
    return saved


def records():
    with open_trusted_directory(STATE_DIR) as fd:
        names = sorted(name for name in os.listdir(fd)
                       if name.startswith(PREFIX) and name.endswith(".toml"))
    return {entry.id: entry for entry in
            (record(validate_box_id(name[len(PREFIX):-5])) for name in names)}


def uninstall_state():
    return management._read(STATE_DIR, UNINSTALL, Uninstall, optional=True)


def package_maintenance():
    from .state import read_private_file
    with open_trusted_directory(STATE_DIR) as directory:
        try:
            data = read_private_file(directory, PACKAGE_MAINTENANCE, 160)
        except FileNotFoundError:
            return None
    if not re.fullmatch(rb"[0-9]+\.[a-f0-9]{40}\.fc(?:43|44) [a-f0-9]{64}\n", data):
        raise StateError("Unknown package maintenance intent; inspect installation state")
    return data.decode("ascii").split()[0]


def require_no_package_maintenance():
    if package_maintenance() is not None:
        raise StateError("Package maintenance pending. Repeat Install or Update with the same qualified bundle.")


def require_installed(*, for_stop=False):
    if not for_stop:
        require_no_package_maintenance()
    state = uninstall_state()
    if state is not None:
        if state.phase == "pending":
            raise StateError("Package removal incomplete; repeat the package removal")
        raise StateError("Installation inactive after removal; run init with the original operator and workspace")


def excluded(box_id):
    return uninstall_state() is not None or record(box_id) is not None


def require_available(box_id):
    require_installed()
    saved = record(box_id)
    if saved is not None:
        if saved.phase != "done":
            raise StateError("Box deletion incomplete; repeat delete " + saved.id + " --" + saved.decision
                             + (" --confirm " + saved.id if saved.decision == "purge" else ""))
        raise StateError("Box is retired; numeric identity remains reserved")


def require_no_pending():
    if any(entry.phase != "done" for entry in records().values()):
        raise StateError("Recover incomplete box deletion before shared maintenance")


def verify_reservation(saved, config):
    # Explicit administrator archival may leave no retained home at all;
    # if it is still present, preserve the original private DAC boundary.
    home = saved.decision == "retain" and saved.phase == "done" and os.path.lexists(saved.home)
    if check_box_identity(saved.box, config.project_gid, require_home=home) != saved.box:
        raise StateError("Retired numeric identity reservation differs from canonical state")
    return saved.box


def _save(entry):
    management._write(STATE_DIR, filename(entry.id), entry)


def _resolve(reference):
    active, creating = management._all_records()
    # Completed retirements are addressable only by immutable ID, never by
    # a name that another active box may now use.
    retired = records()
    if reference in retired:
        from .audit import identify
        identify(reference)
        return retired[reference].box, retired[reference]
    box_id = management._resolve(reference, active, creating)
    if box_id not in active:
        raise StateError("Unpublished creation incomplete; run create --resume before deletion")
    return active[box_id], retired.get(box_id)


def describe(reference):
    management._root()
    with mutation_lock():
        management.ensure_initialized()
        return _resolve(reference)[0]


def mount_id(fd):
    with open(f"/proc/self/fdinfo/{fd}", encoding="ascii") as stream:
        values = [line.split()[1] for line in stream if line.startswith("mnt_id:")]
    if len(values) != 1:
        raise StateError("Cannot verify deletion mount identity")
    return int(values[0])


def _identity(fd):
    info = os.fstat(fd)
    return info.st_dev, info.st_ino, mount_id(fd)


def _walk(fd, boundary, *, remove=False, depth=0):
    """Only unlink entries on one verified filesystem/mount.

    Open with O_PATH first: never open device nodes, FIFOs or links as
    ordinary files. A symlink or hardlink is unlinked, not followed or
    mutated. Check every mount again during removal, not just preflight.
    """
    if depth > 128:
        raise StateError("Private tree nesting exceeds safe deletion depth")
    if _identity(fd)[::2] != boundary:
        raise StateError("Unexpected mount or nested filesystem in private home; unmount before retrying")
    for name in os.listdir(fd):
        with_entry = os.open(name, PATH, dir_fd=fd)
        try:
            info = os.fstat(with_entry)
            identity = _identity(with_entry)
            if identity[::2] != boundary:
                raise StateError("Unexpected mount or nested filesystem in private home; unmount before retrying")
            directory = stat.S_ISDIR(info.st_mode)
            if directory:
                child = os.open(name, DIR, dir_fd=fd)
                try:
                    if _identity(child) != identity:
                        raise StateError("Private tree changed during deletion")
                    _walk(child, boundary, remove=remove, depth=depth+1)
                finally:
                    os.close(child)
            if remove:
                # The stopped UID has no writers. Still verify the pathname
                # resolves to the same entry before the destructive syscall.
                current = os.open(name, PATH, dir_fd=fd)
                try:
                    if _identity(current) != identity:
                        raise StateError("Private tree changed during deletion")
                finally:
                    os.close(current)
                if directory:
                    os.rmdir(name, dir_fd=fd)
                else:
                    os.unlink(name, dir_fd=fd)
                os.fsync(fd)
        finally:
            os.close(with_entry)


def purge_home(box, config):
    """No root reads of native private data; only fixed-path unlink/rmdir."""
    if os.path.commonpath((config.workspace_root, box.home)) in (box.home, config.workspace_root):
        raise StateError("Private home overlaps shared workspace; refusing purge")
    with open_trusted_directory("/home", private=False) as parent:
        try:
            fd = os.open(box.account, DIR, dir_fd=parent)
        except FileNotFoundError:
            # Legal only after the durable remove phase was published.
            return
        try:
            info = os.fstat(fd)
            if (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) != (box.uid, box.gid, 0o700):
                raise StateError("Unexpected private home ownership or mode; refusing purge")
            identity = _identity(fd)
            boundary = identity[::2]
            if boundary != _identity(parent)[::2]:
                raise StateError("Private home is a separate mount or subvolume; resolve it explicitly before purge")
            _walk(fd, boundary)
            _walk(fd, boundary, remove=True)
            current = os.open(box.account, DIR, dir_fd=parent)
            try:
                if _identity(current) != identity:
                    raise StateError("Private home changed during deletion")
            finally:
                os.close(current)
            os.rmdir(box.account, dir_fd=parent)
            os.fsync(parent)
        finally:
            os.close(fd)


def _stopped(box):
    from . import activation, display, execution, host_guard, runtime
    if ((host_guard.running_systemd() and any(info.get("ActiveState") not in ("inactive", "failed")
                                              for _, info in execution.units(box)))
            or activation._runtime(box.id) is not None or os.path.lexists(runtime.path(box))
            or os.path.lexists(display.path(box.id))):
        raise StateError("Owned runtime remains; recover stop before deletion")
    execution.verify_processes(box, [])


def _verify_active(box, config, *, home=True):
    if check_box_identity(box, config.project_gid, require_home=home) != box:
        raise StateError("Box identity differs from canonical configuration")


def _finish(entry, config):
    from . import activation, desktop, execution, github
    box = verify_reservation(entry, config)
    published = management.load_box(box.id, optional=True)
    if published is not None and published != box:
        raise StateError("Published box differs from retirement record")
    creating = management.pending_create(box.id)
    if creating is not None and check_box_identity(creating, config.project_gid,
                                                   require_home=False) != box:
        raise StateError("Creation intent differs from retirement record")
    if entry.phase == "stop":
        _verify_active(box, config)
        execution.stop_locked(box)
        _stopped(box)
        desktop.remove(config, box)
        entry = replace(entry, phase="remove")
        _save(entry)
    # A death after the last unlink or active-record removal is recoverable
    # from the saved exact identity and decision, not a guessed pathname.
    _stopped(box)
    if entry.decision == "purge":
        purge_home(box, config)
        if github.record(box.id) is not None:
            management._remove(STATE_DIR, "github-" + box.id + ".toml")
    else:
        _verify_active(box, config)
    observed = management._read(STATE_DIR, activation._filename(box.id), activation.Observation, optional=True)
    if observed is not None:
        if observed.id != box.id:
            raise StateError("Network observation ID mismatch")
        management._remove(STATE_DIR, activation._filename(box.id))
    if creating is not None:
        management._remove(STATE_DIR, management._pending_name(box.id))
    if published is not None:
        management._remove(BOX_DIR, box.id + ".toml")
    entry = replace(entry, phase="done")
    _save(entry)
    execution._log("delete-" + entry.decision, box, "COMPLETE", box.id)
    return entry


def delete(reference, decision, *, confirmation=None):
    management._root()
    if decision not in ("retain", "purge"):
        raise StateError("Choose --retain or --purge; no changes made")
    from .agy_binary import require_clear
    from .transfer import excluded as transfer_excluded
    with mutation_lock():
        config = management.ensure_initialized()
        require_clear()
        require_no_package_maintenance()
        box, previous = _resolve(reference)
        if decision == "purge" and confirmation != box.id:
            raise StateError("Purge requires --confirm " + box.id + " for private home " + box.home + "; no changes made")
        if decision == "retain" and confirmation is not None:
            raise StateError("--confirm is only for purge; no changes made")
        if transfer_excluded(box.id):
            raise StateError("Conversation transfer incomplete; run copy --recover")
        if previous is not None:
            verify_reservation(previous, config)
            if previous.phase != "done":
                if previous.decision != decision:
                    raise StateError("Repeat the exact saved deletion decision; no changes made")
                return _finish(previous, config)
            if previous.decision == decision:
                return previous
            if previous.decision == "purge":
                raise StateError("Purged home cannot be retained")
        _verify_active(box, config)
        entry = Retirement(**asdict(box), decision=decision, phase="stop")
        _save(entry)
        return _finish(entry, config)


def _remove_authorization(config):
    from .authorization import SUDO_DIR, SUDO_NAME, sudoers_rule
    from .config import MAX_CONFIG_BYTES
    from .state import read_private_file, remove_private_file
    with open_trusted_directory(SUDO_DIR, private=False) as fd:
        try:
            current = read_private_file(fd, SUDO_NAME, MAX_CONFIG_BYTES, mode=0o440)
        except FileNotFoundError:
            return
        if config is None or current not in (sudoers_rule(config.operator_uid),
                                               sudoers_rule(config.operator_uid, legacy=True)):
            raise StateError("Unexpected sudoers policy; refusing package removal")
        remove_private_file(fd, SUDO_NAME, mode=0o440)


def _verify_no_orphans():
    """Never adopt or erase a native resource without its ownership record."""
    from . import gateway, host_guard, transport
    from .native import Tool, run_tool
    from .network_policy import WG
    if not host_guard.running_systemd():
        return
    try:
        names = os.listdir(gateway.NETNS_DIR)
    except FileNotFoundError:
        names = []
    if any(name == gateway.GATEWAY or re.fullmatch(r"agy-box-cli-[0-9a-f]{16}", name)
           for name in names):
        raise StateError("Unrecorded managed-name network namespace remains; refusing package removal")
    if WG in gateway._links() or transport._entries(transport.TABLE) is not None:
        raise StateError("Unrecorded managed-name host network resource remains; refusing package removal")
    output = run_tool(Tool.SYSTEMCTL, ("list-units", "--type=service", "--state=active,activating,deactivating",
                      "--plain", "--no-legend", "--no-pager", "agy-box-cli-*.service"))
    if any(line.split()[0] != "agy-box-cli-guard.service" for line in output.decode().splitlines() if line.strip()):
        raise StateError("Unrecorded managed-name running service remains; refusing package removal")


def uninstall():
    """RPM final erase only. Nonzero preun leaves the package installed."""
    management._root()
    from . import desktop, display, execution, gateway, host_guard
    from .agy_binary import require_clear
    from .config import InitRequest
    from .transfer import pending as transfer_pending
    from .wireguard import load_tunnel
    with mutation_lock():
        if host_guard.running_systemd():
            host_guard.require_host_namespace()
        require_no_package_maintenance()
        require_clear()
        require_no_pending()
        if transfer_pending() is not None:
            raise StateError("Recover conversation transfer before package removal")
        config = management._read(CONFIG_DIR, CONFIG_NAME, Config, optional=True)
        repair = management._read(STATE_DIR, management.INIT_PENDING, InitRequest, optional=True)
        if repair is not None and not management.repair_on_existing(repair, config):
            raise StateError("Complete initialization before package removal")
        active, creating = management._all_records()
        retired = records()
        if set(creating) - set(active):
            raise StateError("Resume unpublished identity allocation before package removal; no data was erased")
        for box_id, intent in creating.items():
            if config is None or check_box_identity(intent, config.project_gid) != active[box_id]:
                raise StateError("Resume interrupted creation publication before package removal")
        if config is None and (active or retired):
            raise StateError("Canonical installation missing; refusing package removal")
        if config is not None:
            management._verify_operator_group(config)
            # This intent blocks new/late launch and mutation even if erase
            # is interrupted after some launchers or authorization are gone.
            management._write(STATE_DIR, UNINSTALL, Uninstall("pending"))
            for box in active.values():
                _verify_active(box, config)
                execution.stop_locked(box)
                _stopped(box)
                desktop.remove(config, box)
            for entry in retired.values():
                _stopped(verify_reservation(entry, config))
                desktop.remove(config, entry.box)
        owner = gateway._read(gateway.GATEWAY_RECORD, gateway.GatewayRecord)
        if owner is not None:
            if gateway._boxes(owner):
                raise StateError("Unknown network ownership remains; recover before package removal")
            gateway.Network(load_tunnel()).stop()
        with open_trusted_directory(RUNTIME_DIR) as fd:
            if any(name.startswith(("net-", "exec-", "private-", "display-", "resolver-")) for name in os.listdir(fd)):
                raise StateError("Unknown runtime ownership remains; recover before package removal")
        try:
            with open_trusted_directory(display.ROOT, private=False) as fd:
                info = os.fstat(fd)
                if (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) != (0, 0, 0o711) or os.listdir(fd):
                    raise StateError("Unexpected display resources remain; refusing package removal")
        except FileNotFoundError:
            pass
        else:
            os.rmdir(display.ROOT)
        _verify_no_orphans()
        _remove_authorization(config)
        if host_guard.running_systemd():
            host_guard.remove()
        if config is not None:
            if repair is not None:
                management._remove(STATE_DIR, management.INIT_PENDING)
            management._write(STATE_DIR, UNINSTALL, Uninstall("complete"))
        print("Owned runtimes and launch authorization removed; homes, identities and configuration retained.", flush=True)


def reinstall_locked(config):
    """Explicit init with original operator/workspace, no automatic launch."""
    from . import desktop, host_guard
    from .authorization import install_authorization
    from .workspace import verify_workdir
    state = uninstall_state()
    if state != Uninstall("complete"):
        raise StateError("Repeat incomplete package removal before reinitializing")
    management._verify_operator_group(config)
    active, creating = management._all_records()
    if set(creating) - set(active):
        raise StateError("Unexpected unpublished creation after package removal")
    for box_id, intent in creating.items():
        if check_box_identity(intent, config.project_gid) != active[box_id]:
            raise StateError("Interrupted creation publication must be recovered")
    for box in active.values():
        _verify_active(box, config)
        _stopped(box)
        try:
            verify_workdir(config, box.workdir, box=box)
        except (StateError, ValueError, OSError):
            print(f"Box {box.name} [{box.id}] needs an accessible project directory. "
                  f"Run config {box.id} --workdir PATH before opening it.", flush=True)
    if host_guard.running_systemd():
        host_guard.refresh()
    for box in active.values():
        desktop.publish(config, box)
    install_authorization(config)
    management._remove(STATE_DIR, UNINSTALL)


def main():
    if sys.argv[1:] != ["uninstall"]:
        return 3
    try:
        uninstall()
        return 0
    except (StateError, ValueError, RuntimeError, OSError) as error:
        print("agy-box-cli: package removal refused: "
              + (str(error) if not isinstance(error, OSError) else "protected state or native resource unavailable"),
              file=sys.stderr)
        return 3


if __name__ == "__main__":
    raise SystemExit(main())
