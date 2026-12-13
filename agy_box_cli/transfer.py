"""Root-only conversation transaction coordination, no native data parsing.

One operation marker covers both identities and every worker authorization.
Data crosses a private, anonymous root-owned spool as bytes only. All native
filesystem/SQLite/archive operations run under the corresponding box UID.
"""
import errno
import json
import os
from pathlib import Path
import re
import secrets
import selectors
import subprocess
import sys
import tempfile
import time

from . import activation, display, execution, host_guard, management, runtime
from .agy_binary import require_clear
from .config import STATE_DIR, validate_box_id
from .conversations import validate_id
from .identity import check_box_identity
from .native import NativeError, Tool, run_tool
from .state import StateError, atomic_write, mutation_lock, open_trusted_directory, read_private_file, remove_private_file
from .transfer_worker import (CAPACITY_ERROR, MAX_BYTES, MAX_CONTROL, MAX_FILES, MAX_IDS,
                              components, filesystem_space, ids_valid, stage_name, validate_manifest)

MARKER = "conversation-transfer.json"
PHASES = ("started", "prepared", "committed", "rolledback")
ACTIONS = ("plan", "preflight", "export", "stage", "publish", "rollback", "discard", "finish")
TIMEOUT = 600
# Only exact, nonsecret worker diagnostics may cross the privileged boundary.
REASONS = {
    CAPACITY_ERROR,
    "AGY conversation store is not initialized",
    "Destination AGY conversation directory was not initialized",
    "Requested source conversation does not exist",
    "Unsafe private home",
    "Unsafe transfer ownership, type, link or mount",
    "Unsafe special file or symlink in transfer tree",
    "Unsafe transfer path component",
    "Private transfer filesystem, archive or SQLite operation refused",
    "Invalid SQLite database header",
    "SQLite integrity check failed",
    "Unexpected SQLite rollback journal; recover AGY before copying",
    "SQLite snapshot timed out",
    "Cannot produce self-contained SQLite snapshot",
    "SQLite snapshot retained a sidecar",
    "Destination collision; use --overwrite only after reviewing the transfer set",
    "Transfer dependency count exceeds bound",
    "Transfer exceeds size or entry bound",
    "Transfer tree nesting exceeds bound",
    "Unexpected transfer rename collision",
    "Unexpected destination collision during publication",
    "Invalid transfer database/sidecar manifest",
    "Committed overwrite backup is inconsistent",
    "Committed overwrite backup is missing",
    "Committed overwrite backup is incomplete",
    "Committed destination artifact is inconsistent",
}


def validate_marker(value):
    keys = {"version", "src", "dst", "id", "nonce", "phase", "manifest", "worker"}
    if not isinstance(value, dict) or set(value) != keys or type(value["version"]) is not int or value["version"] != 1:
        raise StateError("Invalid conversation transfer marker")
    for key in ("src", "dst", "nonce"):
        validate_box_id(value[key])
    validate_id(value["id"])
    if value["src"] == value["dst"] or value["phase"] not in PHASES:
        raise StateError("Invalid conversation transfer identities or phase")
    manifest = value["manifest"]
    if value["phase"] == "started":
        if manifest is not None:
            raise StateError("Unexpected unpublished transfer manifest")
    else:
        validate_manifest(manifest)
        if manifest["ids"][0] != value["id"]:
            raise StateError("Conversation transfer manifest root mismatch")
    worker = value["worker"]
    if worker is not None:
        if not isinstance(worker, dict) or set(worker) != {"box", "nonce", "action"}:
            raise StateError("Invalid transfer worker authorization")
        validate_box_id(worker["nonce"])
        action = worker["action"]
        phase = value["phase"]
        allowed = {"started": ("plan", "preflight", "export", "stage", "discard"),
                   "prepared": ("publish", "rollback"),
                   "committed": ("finish",), "rolledback": ("discard",)}[phase]
        if action not in allowed or worker["box"] != value["src" if action in ("plan", "export") else "dst"]:
            raise StateError("Invalid transfer worker phase or identity")
    return value


def pending():
    with open_trusted_directory(STATE_DIR) as fd:
        try:
            raw = read_private_file(fd, MARKER, MAX_CONTROL)
        except FileNotFoundError:
            return None
    try:
        return validate_marker(json.loads(raw))
    except (ValueError, TypeError, KeyError) as error:
        raise StateError("Invalid protected conversation transfer marker") from error


def excluded(box_id):
    validate_box_id(box_id)
    marker = pending()
    return marker is not None and box_id in (marker["src"], marker["dst"])


def save(marker):
    raw = json.dumps(validate_marker(marker), ensure_ascii=True, separators=(",", ":")).encode()
    if len(raw) > MAX_CONTROL:
        raise StateError("Transfer marker exceeds safe bound")
    with open_trusted_directory(STATE_DIR) as fd:
        atomic_write(fd, MARKER, raw)


def clear():
    with open_trusted_directory(STATE_DIR) as fd:
        remove_private_file(fd, MARKER)


def validate_plan(plan, identifier):
    keys = {"ids", "workspace", "unresolved", "generation", "size", "entries", "largest_database", "scratch_space"}
    if not isinstance(plan, dict) or set(plan) != keys:
        raise StateError("Invalid source transfer plan")
    if (not _valid_generation(plan["generation"]) or type(plan["size"]) is not int
            or not 0 <= plan["size"] <= MAX_BYTES or type(plan["entries"]) is not int
            or not 1 <= plan["entries"] <= MAX_FILES or type(plan["largest_database"]) is not int
            or not 0 <= plan["largest_database"] <= plan["size"] or not _valid_space(plan["scratch_space"])):
        raise StateError("Invalid source transfer generation")
    ids = ids_valid(plan["ids"])
    if ids[0] != identifier:
        raise StateError("Source transfer plan root mismatch")
    paths = plan["workspace"]
    if paths is not None and (
            not isinstance(paths, list) or not 1 <= len(paths) <= 64
            or any(not isinstance(path, str) or not path.startswith("/")
                   or len(path) > 16384 or "\x00" in path for path in paths)):
        raise StateError("Invalid source transfer workspace")
    unresolved = plan["unresolved"]
    if not isinstance(unresolved, list) or len(unresolved) > 3 * MAX_IDS:
        raise StateError("Invalid unresolved dependency report")
    for entry in unresolved:
        if not isinstance(entry, str) or ":" not in entry:
            raise StateError("Invalid unresolved dependency")
        kind, identifier = entry.split(":", 1)
        if kind not in ("lineage", "workspace", "cycle", "database", "brain"):
            raise StateError("Invalid unresolved dependency kind")
        validate_id(identifier)
    return plan


def _valid_generation(value):
    return isinstance(value, str) and re.fullmatch(r"[a-f0-9]{64}", value) is not None


def _valid_space(space):
    return (isinstance(space, dict) and set(space) == {"available", "block_size", "filesystem"}
            and all(type(value) is int and value >= 0 for value in space.values())
            and 0 < space["block_size"] <= 1024 * 1024 and space["filesystem"] < 2 ** 64)


def _destination_plan(dst, marker, ids):
    result = run_worker(dst, marker, "preflight", ids)
    if not isinstance(result, dict) or set(result) != {"old", "generation", "space"}:
        raise StateError("Invalid destination preflight response")
    flags = result["old"]
    if (not isinstance(flags, list) or len(flags) != len(components(ids))
            or any(type(flag) is not bool for flag in flags)
            or not _valid_generation(result["generation"])
            or not _valid_space(result["space"])):
        raise StateError("Invalid destination transfer generation")
    return result


def _check_transfer_space(plan, destination, spool):
    # Export overlaps the anonymous tar with one raw SQLite/WAL copy,
    # a snapshot and possible journal. Import overlaps that tar with the
    # new stage. Retained backups are renamed on the destination mount.
    archive = plan["size"] + 8192 * plan["entries"] + 10240
    scratch = 3 * plan["largest_database"] + 128 * 1024
    stage = plan["size"] + (plan["entries"] + 16) * destination["block_size"]
    if archive > spool["available"]:
        raise StateError("Insufficient space for the transfer spool before export")
    for label, required, target in (("source snapshot", scratch, plan["scratch_space"]),
                                    ("destination stage", stage, destination)):
        available = target["available"]
        if target["filesystem"] and target["filesystem"] == spool["filesystem"]:
            required += archive
            available = min(available, spool["available"])
        if required > available:
            raise StateError(f"Insufficient space for the transfer {label} before export")


def check_worker(box_id, nonce, action):
    """Fixed root ExecStartPre; deny late submission after lease revocation."""
    if os.geteuid() != 0:
        raise StateError("Transfer pre-start requires root")
    validate_box_id(box_id)
    validate_box_id(nonce)
    require_clear()
    marker = pending()
    if marker is None or marker["worker"] != {"box": box_id, "nonce": nonce, "action": action}:
        raise StateError("Transfer worker no longer authorized")
    if management.pending_create(box_id) is not None:
        raise StateError("Transfer worker box creation incomplete")
    if any(execution._intent(box_id, kind) is not None for kind in ("start", "stop", "auth", "inspect")):
        raise StateError("Transfer worker execution excluded")
    from .lifecycle import require_available
    require_available(box_id)
    management.load_box(box_id)


def arguments(box, marker, action, payload):
    """No ordinary activation, host IPC, credentials or inherited environment."""
    if action not in ACTIONS:
        raise StateError("Invalid transfer action")
    intent = execution.Intent(box.id, marker["worker"]["nonce"])
    env = execution.clean_environment(box)
    for name in ("DBUS_SESSION_BUS_ADDRESS", "GNOME_KEYRING_CONTROL", "WAYLAND_DISPLAY"):
        env.pop(name, None)
    env["TMPDIR"] = "/tmp"
    raw = json.dumps(payload, ensure_ascii=True, separators=(",", ":"))
    if len(raw) > 65536:
        raise StateError("Transfer worker arguments exceed bound")
    return (Tool.SYSTEMD_RUN.value, "--quiet", "--pipe", "--wait", "--collect",
            "--unit=" + execution.unit_name(intent, "transfer"),
            "--description=" + execution.description(intent, "transfer"),
            "--slice=" + execution.slice_name(box.id), "--service-type=exec",
            "--uid=" + str(box.uid), "--gid=" + str(box.gid), "--working-directory=/",
            "--property=PrivateNetwork=yes", "--property=RestrictAddressFamilies=AF_UNIX",
            "--property=RestrictNamespaces=yes", "--property=NoNewPrivileges=yes",
            "--property=KillMode=control-group", "--property=Restart=no",
            "--property=TimeoutStopSec=5s", "--property=RuntimeMaxSec=" + str(TIMEOUT) + "s",
            "--property=LimitCORE=0", "--property=UMask=0077",
            "--property=LimitFSIZE=" + str(MAX_BYTES + 1024 * 1024 * 1024),
            "--property=ProtectHome=read-only",
            *((("--property=ReadWritePaths=" + box.home),)
              if action not in ("plan", "preflight", "export") else ()),
            "--property=ExecStartPre=+/usr/bin/python3 -I -m agy_box_cli.transfer check-worker "
            + box.id + " " + intent.nonce + " " + action,
            *runtime.mount_properties(box),
            "/usr/bin/env", "-i", *(f"{name}={value}" for name, value in env.items()),
            "/usr/bin/python3", "-I", "-m", "agy_box_cli.transfer_worker",
            action, marker["nonce"], raw)


def check_identity(box, config):
    if check_box_identity(box, config.project_gid) != box:
        raise StateError("Box identity differs from canonical configuration")


def stopped(box):
    """Verify kernel process exclusion, not a native AGY idle flag."""
    if execution.excluded(box.id):
        raise StateError("Box operation incomplete; recover it before transfer")
    if (execution.units(box) or activation._runtime(box.id) is not None
            or os.path.lexists(runtime.path(box)) or os.path.lexists(display.path(box.id))):
        raise StateError("Both boxes must be stopped; explicitly stop running boxes before copying")
    execution.verify_processes(box, [])


def worker_cleanup(box):
    """Revoke authorization before stopping only our verified transfer units."""
    owned = execution.units(box)
    if any(not unit.startswith("agy-box-cli-transfer-" + box.id + "-") for unit, _ in owned):
        raise StateError("Non-transfer execution unit appeared during exclusion")
    execution.verify_processes(box, owned)
    for unit, info in owned:
        if info.get("ActiveState") not in ("inactive", "failed"):
            try:
                run_tool(Tool.SYSTEMCTL, ("stop", unit), timeout=30)
            except NativeError:
                current = execution._info(unit)
                if execution._owned(box, unit, current) and current.get("ActiveState") not in ("inactive", "failed"):
                    raise
    remaining = execution.units(box)
    if any(info.get("ActiveState") not in ("inactive", "failed") for _, info in remaining):
        raise StateError("Transfer worker remains active")
    execution.verify_processes(box, remaining)
    directory = Path("/sys/fs/cgroup" + execution.cgroup(box.id))
    if directory.exists():
        if "populated 0" not in (directory / "cgroup.events").read_text().splitlines():
            raise StateError("Transfer worker cgroup remains populated")
        run_tool(Tool.SYSTEMCTL, ("stop", execution.slice_name(box.id)), timeout=30)
    execution.verify_processes(box, [])
    if activation._runtime(box.id) is not None or os.path.lexists(display.path(box.id)):
        raise StateError("Unexpected runtime during conversation transfer")
    if os.path.lexists(runtime.path(box)):
        runtime.remove(box)


def stream_worker(args, *, input_file=None, output_file=None):
    """Bound and relay opaque bytes through pipes, never pass root spool FDs.

    A systemd service can have a different SELinux domain and mount view.
    Keep the anonymous archive and any control buffers in the coordinator;
    the worker sees only standard streams, as with the auth/list services.
    """
    deadline = time.monotonic() + TIMEOUT + 30
    limit = MAX_BYTES + 1024 * 1024 * 1024 if output_file is not None else MAX_CONTROL
    control, errors = bytearray(), bytearray()
    sent_all = input_file is None
    size = 0
    pending_data = memoryview(b"")
    proc = subprocess.Popen(args, cwd="/", close_fds=True, bufsize=0,
                            stdin=subprocess.PIPE if input_file is not None else subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            env={"PATH": "/usr/sbin:/usr/bin", "LANG": "C.UTF-8"})
    try:
        with selectors.DefaultSelector() as selector:
            for stream, event, role in ((proc.stdout, selectors.EVENT_READ, "output"),
                                        (proc.stderr, selectors.EVENT_READ, "error"),
                                        (proc.stdin, selectors.EVENT_WRITE, "input")):
                if stream is not None:
                    os.set_blocking(stream.fileno(), False)
                    selector.register(stream, event, role)
            while selector.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise subprocess.TimeoutExpired(args, TIMEOUT + 30)
                for key, _ in selector.select(remaining):
                    stream = key.fileobj
                    try:
                        if key.data == "input":
                            if not pending_data:
                                pending_data = memoryview(input_file.read(65536))
                                if not pending_data:
                                    sent_all = True
                                    selector.unregister(stream)
                                    stream.close()
                                    continue
                            try:
                                pending_data = pending_data[os.write(stream.fileno(), pending_data):]
                            except BrokenPipeError:
                                selector.unregister(stream)
                                stream.close()
                            continue
                        chunk = os.read(stream.fileno(), 65536)
                    except BlockingIOError:
                        continue
                    if not chunk:
                        selector.unregister(stream)
                        stream.close()
                    elif key.data == "error":
                        # Only fixed diagnostic messages are used by the caller.
                        errors.extend(chunk[:max(0, 4096 - len(errors))])
                    else:
                        size += len(chunk)
                        if size > limit:
                            raise StateError("Conversation transfer stream exceeds bound")
                        if output_file is None:
                            control.extend(chunk)
                        else:
                            output_file.write(chunk)
            code = proc.wait(timeout=max(0.01, deadline - time.monotonic()))
        if not code and not sent_all:
            raise StateError("Conversation transfer worker closed input early")
        if output_file is not None:
            output_file.flush()
        return code, bytes(control), bytes(errors)
    except subprocess.TimeoutExpired:
        raise StateError("Conversation transfer worker timed out; run copy --recover") from None
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            if stream is not None:
                stream.close()


def run_worker(box, marker, action, payload=None, *, input_file=None, output_file=None):
    """Authorise exactly one transient worker. Revoke before any next action."""
    if marker["worker"] is not None:
        raise StateError("Transfer worker authorization still active")
    worker_cleanup(box)
    marker["worker"] = {"box": box.id, "nonce": secrets.token_hex(8), "action": action}
    save(marker)
    runtime.prepare(box)
    args = arguments(box, marker, action, payload)
    # No raw stderr or conversation content goes into the journal.
    started = time.monotonic()
    try:
        code, data, errors = stream_worker(args, input_file=input_file, output_file=output_file)
    finally:
        elapsed_ms = int((time.monotonic() - started) * 1000)
        execution._log("copy", box, f"{action.upper()}_{elapsed_ms}_MS", marker["nonce"])
    marker["worker"] = None
    save(marker)
    worker_cleanup(box)
    if code:
        lines = errors.decode("ascii", errors="replace").splitlines()
        reason = next((line for line in lines if line in REASONS), None)
        raise StateError(reason or f"Conversation transfer {action} worker refused (exit {code})")
    if output_file is not None:
        return None
    try:
        return json.loads(data)
    except (ValueError, TypeError):
        raise StateError("Invalid transfer worker control response") from None


def boxes_for(marker, config):
    boxes = tuple(management.load_box(marker[key]) for key in ("src", "dst"))
    for box in boxes:
        check_identity(box, config)
        if management.pending_create(box.id) is not None:
            raise StateError("Transfer box creation is incomplete")
    if boxes[0].uid == boxes[1].uid:
        raise StateError("Transfer identities are not distinct")
    return boxes


def recover_locked(config, marker):
    """Before durable commit restore prior paths; after commit keep publication."""
    require_clear()
    if not host_guard.running_systemd():
        raise StateError("Booted systemd host required for transfer recovery")
    src, dst = boxes_for(marker, config)
    host_guard.refresh()
    # Persist revocation before stopping an interrupted service; a delayed
    # ExecStartPre cannot run after the transaction has advanced.
    marker["worker"] = None
    save(marker)
    for box in (src, dst):
        if any(execution._intent(box.id, kind) is not None for kind in ("start", "stop", "auth", "inspect")):
            raise StateError("Unexpected execution intent during transfer recovery")
        worker_cleanup(box)
    phase = marker["phase"]
    if phase == "prepared":
        run_worker(dst, marker, "rollback", marker["manifest"])
        marker["phase"] = "rolledback"
        save(marker)
    if phase == "committed":
        run_worker(dst, marker, "finish", marker["manifest"])
    else:
        run_worker(dst, marker, "discard")
    clear()
    execution._log("copy", dst, "COMMITTED" if phase == "committed" else "ROLLED_BACK", marker["nonce"])
    return {"destination": dst.id, "committed": phase == "committed",
            "backup": (stage_name(marker["nonce"])
                       if phase == "committed" and any(marker["manifest"]["old"]) else None)}


def recovery_message(receipt):
    disposition = "Committed transfer retained" if receipt["committed"] else "Interrupted transfer rolled back"
    message = f"{disposition} for {receipt['destination']}."
    if receipt["backup"]:
        message += "\nPrivate overwrite backup: ~/.gemini/antigravity-cli/" + receipt["backup"]
    return message


def recover():
    management._root()
    with mutation_lock():
        config = management.ensure_initialized()
        marker = pending()
        if marker is None:
            raise StateError("No interrupted conversation transfer to recover")
        return recover_locked(config, marker)


def copy(src_ref, dst_ref, identifier, *, overwrite=False, allow_incomplete=False, review=None, plan_only=False):
    result = _copy_attempt(src_ref, dst_ref, identifier, overwrite=overwrite,
                           allow_incomplete=allow_incomplete, review=review is not None,
                           plan_only=plan_only)
    if plan_only or "scope" not in result:
        return result
    # No durable transfer or global lock remains while the operator reads.
    if review is None or not review(result):
        return None
    return _copy_attempt(result["source"], result["destination"], identifier,
                         overwrite=overwrite or bool(result["collisions"]),
                         allow_incomplete=allow_incomplete or bool(result["unresolved"]),
                         reviewed=result["scope"])


def _copy_attempt(src_ref, dst_ref, identifier, *, overwrite, allow_incomplete,
                  review=False, plan_only=False, reviewed=None):
    management._root()
    validate_id(identifier)
    with mutation_lock():
        config = management.ensure_initialized()
        require_clear()
        if pending() is not None:
            raise StateError("Conversation transfer incomplete; run copy --recover")
        if not host_guard.running_systemd():
            raise StateError("Booted systemd host required for conversation transfer")
        records, creating = management._all_records()
        ids = [management._resolve(reference, records, creating) for reference in (src_ref, dst_ref)]
        if ids[0] == ids[1] or any(value in creating for value in ids):
            raise StateError("Transfer requires two distinct, fully created boxes")
        src, dst = (records[value] for value in ids)
        from .lifecycle import require_available
        for box in (src, dst):
            require_available(box.id)
            check_identity(box, config)
            stopped(box)
        host_guard.refresh()
        marker = {"version": 1, "src": src.id, "dst": dst.id, "id": identifier,
                  "nonce": secrets.token_hex(8), "phase": "started", "manifest": None, "worker": None}
        save(marker)
        try:
            plan = validate_plan(run_worker(src, marker, "plan", identifier), identifier)
            destination = _destination_plan(dst, marker, plan["ids"])
            collisions = ["/".join(path) for present, (path, _) in
                          zip(destination["old"], components(plan["ids"])) if present]
            _check_transfer_space(plan, destination["space"], filesystem_space(STATE_DIR))
            reviewed_plan = {key: value for key, value in plan.items() if key != "scratch_space"}
            scope = (src, dst, reviewed_plan, destination["generation"])
            if reviewed is not None and scope != reviewed:
                raise StateError("Transfer scope changed. Review the current plan again.")
            if plan_only or review and (collisions and not overwrite
                                        or plan["unresolved"] and not allow_incomplete):
                clear()
                return {"source": src.id, "destination": dst.id, "destination_name": dst.name,
                        "ids": plan["ids"], "workspace": plan["workspace"],
                        "unresolved": plan["unresolved"], "collisions": collisions, "scope": scope}
            if plan["unresolved"] and not allow_incomplete:
                raise StateError("Unresolved dependencies: " + ", ".join(plan["unresolved"])
                                 + "; review and use --allow-incomplete to acknowledge")
            if collisions and not overwrite:
                raise StateError("Destination collision: " + ", ".join(collisions)
                                 + ". Review the plan before using --overwrite.")
            # Root transports opaque bytes only; anonymous spool cannot
            # survive coordinator death or be opened by either box identity.
            with tempfile.TemporaryFile(dir=STATE_DIR) as archive:
                run_worker(src, marker, "export", plan["ids"], output_file=archive)
                archive.seek(0)
                manifest = validate_manifest(run_worker(dst, marker, "stage",
                    {"ids": plan["ids"], "overwrite": overwrite}, input_file=archive))
            if (manifest["ids"] != plan["ids"] or manifest["old"] != destination["old"]
                    or _destination_plan(dst, marker, plan["ids"])["generation"] != destination["generation"]):
                raise StateError("Destination stage manifest differs from authorized transfer")
            # The root-owned prepared marker contains every old/new pathname
            # (derived from ID + fixed slot order), including absent entries.
            marker["manifest"] = manifest
            marker["phase"] = "prepared"
            save(marker)
            run_worker(dst, marker, "publish", manifest)
            marker["phase"] = "committed"
            save(marker)
            run_worker(dst, marker, "finish", manifest)
            clear()
            execution._log("copy", dst, "COMMITTED", marker["nonce"])
            return {**plan, "backup": stage_name(marker["nonce"]) if any(manifest["old"]) else None}
        except BaseException as error:
            # Reload durable truth; a failed write may have published a new
            # marker before reporting failure. Never guess which phase won.
            current = pending()
            if current is None:
                raise
            try:
                receipt = recover_locked(config, current)
            except BaseException:
                execution._log("copy", dst, "RECOVERY_REQUIRED", marker["nonce"])
                raise StateError("Conversation transfer interrupted; run copy --recover before using either box") from None
            if receipt["committed"]:
                raise StateError(recovery_message(receipt) + "\nInspect the destination before retrying.") from None
            if isinstance(error, OSError) and error.errno in (errno.ENOSPC, errno.EDQUOT):
                raise StateError(CAPACITY_ERROR) from None
            if isinstance(error, (StateError, KeyboardInterrupt, OSError)):
                raise error
            raise StateError("Conversation transfer refused; prior state restored") from None


def main():
    if len(sys.argv) != 5 or sys.argv[1] != "check-worker":
        return 3
    try:
        check_worker(*sys.argv[2:])
        return 0
    except (StateError, OSError, ValueError):
        return 3


if __name__ == "__main__":
    raise SystemExit(main())
