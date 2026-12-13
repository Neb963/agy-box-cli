"""Root-only management transactions, serialized by the global lock."""

from dataclasses import replace
from functools import cache
import grp
import os
import pwd
import secrets
import subprocess

from . import audit
from .authorization import SUDO_DIR, SUDO_NAME, install_authorization, sudoers_rule
from .config import (BOX_DIR, CONFIG_DIR, CONFIG_NAME, MAX_CONFIG_BYTES, PROJECT_GROUP,
                     STATE_DIR, Box, BoxRequest, Config, ConfigError, InitRequest, encode_record,
                     load_config, parse_record, validate_box_id, validate_operator)
from .identity import (check_box_identity, lookup, operator_account,
                       provision_project_group, reserve_box_identity, verify_project_group)
from .native import NativeError
from .state import (StateError, atomic_write, mutation_lock, open_trusted_directory,
                    read_private_file, remove_private_file)
from .workspace import configure_workspace, preflight_workspace, verify_workdir

INIT_PENDING = "init-pending.toml"
CREATE_PREFIX = "create-"


def _root():
    if os.geteuid() != 0:
        raise StateError("Run management commands with sudo")


def _read(directory, name, kind, *, optional=False):
    with open_trusted_directory(directory) as fd:
        try:
            data = read_private_file(fd, name, MAX_CONFIG_BYTES)
        except FileNotFoundError:
            if optional:
                return None
            raise StateError("Requested protected configuration is missing") from None
    return parse_record(data, kind)


def _write(directory, name, record):
    with open_trusted_directory(directory) as fd:
        atomic_write(fd, name, encode_record(record))


def _remove(directory, name):
    with open_trusted_directory(directory) as fd:
        remove_private_file(fd, name)


def _pending_name(box_id):
    return CREATE_PREFIX + validate_box_id(box_id) + ".toml"


def pending_create(box_id):
    request = _read(STATE_DIR, _pending_name(box_id), BoxRequest, optional=True)
    if request is not None and request.id != box_id:
        raise StateError("Creation intent ID does not match its filename")
    return request


def load_box(box_id, *, optional=False):
    box = _read(BOX_DIR, validate_box_id(box_id) + ".toml", Box, optional=optional)
    if box is not None and box.id != box_id:
        raise StateError("Box ID does not match its filename")
    return box


def _verify_operator_group(config):
    operator = operator_account(config.operator, config.operator_uid)
    group = verify_project_group(config.project_gid)
    if config.operator not in group.gr_mem:
        raise StateError("Operator collaboration-group membership is missing")
    records, pending = _all_records()
    from . import lifecycle
    retired = lifecycle.records()
    for entry in retired.values():
        lifecycle.verify_reservation(entry, config)
        if entry.phase == "done" and (entry.id in records or entry.id in pending):
            raise StateError("Completed retirement still has active configuration")
        if entry.id in records and records[entry.id] != entry.box:
            raise StateError("Active box differs from retirement record")
    authorized = {config.operator, *(box.account for box in (*records.values(), *pending.values(),
                                                            *retired.values()))}
    if set(group.gr_mem) - authorized or any(
        user.pw_gid == group.gr_gid for user in pwd.getpwall()
    ):
        raise StateError("Unexpected collaboration-group membership")
    return operator


def _verify_authorization(config):
    with open_trusted_directory(SUDO_DIR, private=False) as fd:
        if read_private_file(fd, SUDO_NAME, MAX_CONFIG_BYTES, mode=0o440) != sudoers_rule(config.operator_uid):
            raise StateError("Launcher authorization differs from canonical operator")


def repair_on_existing(pending, existing):
    return (existing is not None and pending.approved and
            (pending.operator, pending.operator_uid, pending.workspace_root) ==
            (existing.operator, existing.operator_uid, existing.workspace_root))


def ensure_initialized(*, for_stop=False):
    pending = _read(STATE_DIR, INIT_PENDING, InitRequest, optional=True)
    if pending is not None and not (for_stop and repair_on_existing(pending, load_config())):
        raise StateError("Initialization incomplete; repeat the approved init command")
    from .lifecycle import require_installed
    require_installed(for_stop=for_stop)
    config = load_config()
    _verify_operator_group(config)
    _verify_authorization(config)
    return config


def initialize(operator_name, workspace, approved, repair_existing):
    _root()
    operator = operator_account(validate_operator(operator_name))
    with mutation_lock():
        existing = _read(CONFIG_DIR, CONFIG_NAME, Config, optional=True)
        pending = _read(STATE_DIR, INIT_PENDING, InitRequest, optional=True)
        # An omitted workspace resumes the previously approved transaction.
        if workspace is None:
            workspace = (pending or existing).workspace_root if pending or existing else "/srv/projects"
            if pending is not None and not approved and not repair_existing:
                approved, repair_existing = pending.approved, pending.repair_existing
        request = InitRequest(operator.pw_name, operator.pw_uid, workspace, approved, repair_existing)
        if existing is not None and (
            existing.operator, existing.operator_uid, existing.workspace_root
        ) != (request.operator, request.operator_uid, request.workspace_root):
            raise StateError("Already initialized with a different operator or workspace")
        from . import lifecycle
        lifecycle.require_no_package_maintenance()
        if lifecycle.uninstall_state() is not None:
            if existing is None or pending is not None or approved or repair_existing:
                raise StateError("Resume preserved installation with original operator/workspace and no repair flags")
            lifecycle.reinstall_locked(existing)
            return existing
        if pending is not None and pending != request:
            raise StateError("Initialization incomplete; repeat the exact approved init command")
        if existing is not None and pending is None and not approved:
            _verify_operator_group(existing)
            install_authorization(existing)
            verify_workdir(existing, workspace)
            from .host_guard import refresh, running_systemd
            if running_systemd():
                refresh()
            return existing
        if pending is None:
            preflight_workspace(request, operator, existing.project_gid if existing else None)
            if existing is None:
                if lookup(grp.getgrnam, PROJECT_GROUP) is not None:
                    raise StateError("Collaboration group already exists without an initialization record")
                with open_trusted_directory(SUDO_DIR, private=False) as directory:
                    try:
                        read_private_file(directory, SUDO_NAME, MAX_CONFIG_BYTES, mode=0o440)
                    except FileNotFoundError:
                        pass
                    else:
                        raise StateError("Existing launcher authorization is not managed by this initialization")
            _write(STATE_DIR, INIT_PENDING, request)
        project_gid = (existing.project_gid if existing is not None
                       else provision_project_group(operator))
        config = Config(operator.pw_name, operator.pw_uid, workspace, project_gid)
        _verify_operator_group(config)
        configure_workspace(request, operator, project_gid, resumed=pending is not None)
        verify_workdir(config, workspace)
        install_authorization(config)
        _write(CONFIG_DIR, CONFIG_NAME, config)
        from .host_guard import refresh, running_systemd
        if running_systemd():
            refresh()
        _remove(STATE_DIR, INIT_PENDING)
        return config


def _all_records():
    with open_trusted_directory(BOX_DIR) as directory:
        ids = sorted(name[:-5] for name in os.listdir(directory) if name.endswith(".toml"))
    records = {validate_box_id(box_id): load_box(box_id) for box_id in ids}
    with open_trusted_directory(STATE_DIR) as directory:
        names = sorted(name for name in os.listdir(directory)
                       if name.startswith(CREATE_PREFIX) and name.endswith(".toml"))
    pending = {}
    for name in names:
        box_id = validate_box_id(name[len(CREATE_PREFIX):-5])
        pending[box_id] = pending_create(box_id)
    return records, pending


def _unique(request, records, pending):
    for box in (*records.values(), *pending.values()):
        if box.id != request.id:
            if box.name.casefold() == request.name.casefold():
                raise StateError("Box display name is already assigned")
            if box.relay == request.relay:
                raise StateError("Relay identifier is already assigned")
            if request.relay_endpoint and box.relay_endpoint == request.relay_endpoint:
                raise StateError("Numeric SOCKS5 endpoint is already assigned")


def _resolve(reference, records, pending):
    if reference in records or reference in pending:
        audit.identify(reference)
        return reference
    matches = {box.id for box in (*records.values(), *pending.values())
               if box.name.casefold() == reference.casefold()}
    if len(matches) != 1:
        raise StateError("Unknown or ambiguous box name/ID")
    box_id = matches.pop()
    audit.identify(box_id)
    return box_id


def _assign(request, *, require_tunnel=False):
    from .wireguard import load_tunnel
    from .relay import resolve_assignment
    try:
        tunnel = load_tunnel()
    except FileNotFoundError:
        if require_tunnel:
            raise StateError("Import WireGuard configuration before changing an assigned relay") from None
        # P02/P03 identity-only development checkpoint: no network activation.
        return request
    selected = resolve_assignment(request.relay, tunnel)
    return replace(request, relay_hostname=selected.hostname, relay_endpoint=selected.endpoint)


def _create_identity_locked(config, name=None, color=None, relay=None, workdir=None, resume=None,
                            *, require_tunnel=False, confirm=False):
    """Allocate and publish infrastructure, retaining the durable create intent.

    The public creation transaction clears the intent only after GitHub
    provisioning succeeds. Lower-level identity tests can exercise just this
    stage; no public command can bypass the remaining transaction.
    """
    records, pending = _all_records()
    if resume is not None:
        box_id = validate_box_id(resume)
        if any(value is not None for value in (name, color, workdir)) or (relay is not None and not confirm):
            raise ConfigError("Resume accepts only an explicitly confirmed relay correction")
        from .lifecycle import require_available
        require_available(box_id)
        request = pending.get(box_id)
        if request is None:
            raise StateError("No recoverable creation intent for that ID")
        if relay is not None:
            # Validate the new assignment before stopping anything; publish the
            # intent before the new box record. Only relay fields can change.
            selected = _assign(replace(request, relay=relay, relay_hostname="",
                                       relay_endpoint=""), require_tunnel=True)
            _unique(selected, records, pending)
            if box_id in records:
                previous = records[box_id]
                if check_box_identity(previous, config.project_gid) != previous:
                    raise StateError("Published identity differs from recoverable creation intent")
                from .execution import stop_locked
                stop_locked(previous)
            _write(STATE_DIR, _pending_name(box_id), selected)
            request = selected
    else:
        if None in (name, relay):
            raise ConfigError("Create requires --name and --relay")
        from .colors import choose_default, normalize
        color = choose_default({box.color for box in (*records.values(), *pending.values())}) if color is None else normalize(color)
        box_id = secrets.token_hex(8)
        request = BoxRequest(box_id, name, color, relay, workdir or config.workspace_root)
        from .lifecycle import record as retirement_record
        if (box_id in records or box_id in pending or retirement_record(box_id) is not None
                or lookup(pwd.getpwnam, request.account) is not None
                or lookup(grp.getgrnam, request.account) is not None
                or os.path.lexists(request.home)):
            raise StateError("Identity collision; retry creation")
    audit.identify(box_id)
    verify_workdir(config, request.workdir)
    _unique(request, records, pending)
    if resume is not None and require_tunnel and not request.relay_endpoint:
        selected = _assign(request, require_tunnel=True)
        _unique(selected, records, pending)
        if box_id in records:
            previous = check_box_identity(request, config.project_gid)
            if previous != records[box_id]:
                raise StateError("Published identity differs from recoverable creation intent")
            updated = replace(previous, relay_hostname=selected.relay_hostname,
                              relay_endpoint=selected.relay_endpoint)
            # Publish the updated intent first. Recovery of a power loss
            # between the two publications is checked below.
            _write(STATE_DIR, _pending_name(box_id), selected)
            _write(BOX_DIR, box_id + ".toml", updated)
            records[box_id] = updated
        else:
            _write(STATE_DIR, _pending_name(box_id), selected)
        request = selected
    if resume is None:
        request = _assign(request, require_tunnel=require_tunnel)
        _unique(request, records, pending)
        _write(STATE_DIR, _pending_name(box_id), request)
    try:
        if box_id in records:
            box = check_box_identity(request, config.project_gid)
            if records[box_id] != box:
                previous = records[box_id]
                if replace(box, relay=previous.relay, relay_endpoint=previous.relay_endpoint,
                           relay_hostname=previous.relay_hostname) != previous:
                    raise StateError("Published identity differs from recoverable creation intent")
                # A relay-only discrepancy can arise only between durable intent
                # and publication. Recheck that the old runtime is fully stopped.
                from .lifecycle import _stopped
                _stopped(previous)
                _write(BOX_DIR, box_id + ".toml", box)
        else:
            box = reserve_box_identity(request, config.project_gid)
            _write(BOX_DIR, box_id + ".toml", box)
        from .host_guard import refresh, running_systemd
        # A userspace-only identity checkpoint has no booted systemd host.
        # Never publish an assigned executable identity without the guard.
        if running_systemd():
            refresh()
        elif box.relay_endpoint:
            raise StateError("A booted systemd host is required for assigned boxes")
        from .desktop import publish
        publish(config, box)
    except (OSError, ValueError, RuntimeError) as error:
        # No destructive rollback or reuse of partly allocated numeric IDs.
        # The protected intent precedes all external changes.
        raise StateError(f"Creation incomplete; run create --resume {box_id} after resolving: "
                         + (str(error) if not isinstance(error, OSError)
                            else "protected filesystem or native account failure")) from None
    return box


def _github_target_locked(reference):
    from . import github
    from .agy_binary import require_clear
    from .lifecycle import require_available

    config = ensure_initialized()
    require_clear()
    records, pending = _all_records()
    box_id = _resolve(reference, records, pending)
    require_available(box_id)
    box = records.get(box_id)
    if box is None:
        raise StateError("Identity creation incomplete; run create --resume " + box_id)
    if check_box_identity(box, config.project_gid) != box:
        raise StateError("Box identity differs from canonical configuration")
    request = pending.get(box_id)
    if request is not None and (check_box_identity(request, config.project_gid) != box or not box.relay_endpoint):
        raise StateError("Identity creation incomplete; run create --resume " + box_id)
    return config, box, request, github.record(box_id)


def _provision_from_checked_source(target, *, republish=False):
    from . import github

    config, box, request, _ = target
    # Provider/API waits do not require exclusive access to other boxes.
    # The account and token remain in memory and never enter the lock file.
    source = github.source(config)
    with mutation_lock():
        if _github_target_locked(box.id) != target:
            raise StateError("The box or provisioning state changed. Retry with the current identity.")
        if republish and request is not None:
            from .desktop import publish
            publish(config, box)
        github.provision_locked(box, config, source_result=source)
        if request is not None:
            _remove(STATE_DIR, _pending_name(box.id))
        return box


def create(name=None, color=None, relay=None, workdir=None, resume=None, *, confirm=False):
    _root()
    with mutation_lock():
        config = ensure_initialized()
        from .agy_binary import require_clear
        require_clear()
        box = _create_identity_locked(config, name, color, relay, workdir, resume,
                                      require_tunnel=True, confirm=confirm)
        target = _github_target_locked(box.id)
    try:
        _provision_from_checked_source(target)
    except (OSError, ValueError, RuntimeError) as error:
        raise StateError("Creation incomplete; run auth refresh " + box.id +
                         " after resolving: " + (str(error) if not isinstance(error, OSError)
                                                  else "protected state unavailable")) from None
    return box


def refresh_github(reference):
    _root()
    with mutation_lock():
        target = _github_target_locked(reference)
    return _provision_from_checked_source(target, republish=True)


def configure(reference, *, name=None, color=None, relay=None, workdir=None, confirm=False):
    _root()
    with mutation_lock():
        config = ensure_initialized()
        from .agy_binary import require_clear
        require_clear()
        records, pending = _all_records()
        box_id = _resolve(reference, records, pending)
        from .lifecycle import require_available
        require_available(box_id)
        if box_id in pending:
            raise StateError("Resume incomplete creation before editing box metadata")
        box = records[box_id]
        from .execution import excluded
        if excluded(box_id):
            raise StateError("Interrupted execution operation; run stop or copy --recover before configuring")
        if check_box_identity(box, config.project_gid) != box:
            raise StateError("Box identity differs from canonical configuration")
        from .colors import normalize
        color = normalize(color) if color is not None else None
        changes = {key: value for key, value in
                   (("name", name), ("color", color), ("relay", relay), ("workdir", workdir))
                   if value is not None}
        if relay is not None:
            changes.update(relay_hostname="", relay_endpoint="")
        updated = replace(box, **changes)
        if relay is not None:
            updated = _assign(updated, require_tunnel=bool(box.relay_endpoint))
        verify_workdir(config, updated.workdir, box=updated)
        _unique(updated, records, pending)
        changed_relay = (box.relay, box.relay_hostname, box.relay_endpoint) != (
            updated.relay, updated.relay_hostname, updated.relay_endpoint)
        if changed_relay:
            if box.relay_endpoint and not confirm:
                raise StateError("Relay change requires --confirm")
            from .execution import stop_locked
            stop_locked(box)
        if updated != box:
            _write(BOX_DIR, box_id + ".toml", updated)
        from .desktop import publish
        try:
            publish(config, updated)
        except (StateError, NativeError, OSError, subprocess.TimeoutExpired) as error:
            raise StateError(f"Configuration saved. Desktop update pending for {box_id}. "
                             f"Resolve the desktop error and repeat config {box_id}.") from error
        if changed_relay and updated.relay_endpoint:
            from .execution import activate_locked, units, verify_processes
            owned = units(updated)
            verify_processes(updated, owned)
            verdict = activate_locked(updated, owned)
            if verdict is not None:
                print(f"Saved relay {updated.relay}. Network {verdict.state} ({verdict.detail}).",
                      flush=True)
                if verdict.state != "ONLINE":
                    print(f"External traffic is blocked. Run doctor {box_id} and retry open.", flush=True)
        return updated


def _network_status(box, *, fresh=None, check_gateway=None):
    from .activation import status
    from .execution import lifecycle
    try:
        observed = status(box, fresh=fresh, **(
            {"check_gateway": check_gateway} if check_gateway is not None else {}))
        state = lifecycle(box) if isinstance(box, Box) else "STOPPED"
        if state == "TRANSFER_PENDING":
            return ("ERROR", *observed[1:-1], "TRANSFER_PENDING")
        if observed[0] == "ERROR" or state == "RUNNING" and observed[0] == "STOPPED":
            state = "ERROR"
        return (state, *observed[1:])
    except (StateError, ConfigError, NativeError, OSError):
        return ("ERROR", "UNVERIFIED", "-", "-", "-", "no", "ENFORCEMENT")


def _identity_status(box, config):
    try:
        if check_box_identity(box, config.project_gid) != box:
            return "IDENTITY_ERROR"
    except (OSError, ValueError, RuntimeError):
        return "IDENTITY_ERROR"
    try:
        verify_workdir(config, box.workdir, box=box)
    except (OSError, ValueError, RuntimeError):
        return "WORKSPACE_ERROR"
    return "OK"


def inventory():
    """Canonical active, creating and retiring records under the caller's lock."""
    from . import lifecycle as retirement
    records, pending = _all_records()
    return records, pending, retirement.records()


def inventory_boxes(records, creating, retired):
    return {**creating, **records,
            **{box_id: entry.box for box_id, entry in retired.items() if entry.phase != "done"}}


def _gateway_check_for_snapshot():
    from .activation import verified_gateway

    @cache
    def check():
        try:
            return verified_gateway()
        except (StateError, ConfigError, NativeError, OSError):
            return None
    return check


def list_boxes(*, network=False, selection=False):
    _root()
    with mutation_lock():
        config = ensure_initialized()
        records, pending, retired = inventory()
        from .execution import lifecycle
        from .github import status as github_status
        result = []
        check_gateway = _gateway_check_for_snapshot()
        boxes = inventory_boxes(records, pending, retired)
        for box_id, box in sorted(boxes.items()):
            if box_id in retired and retired[box_id].phase != "done":
                provisioning = "DELETE_PENDING"
            elif box_id in pending:
                provisioning = ("GITHUB_INCOMPLETE" if box_id in records
                                and github_status(box_id) == "INCOMPLETE" else "CREATING")
            else:
                verified = _identity_status(box, config)
                provisioning = ({"UNPROVISIONED": "IDENTITY_READY",
                                 "PROVISIONED_UNVERIFIED": "READY",
                                 "INCOMPLETE": "GITHUB_INCOMPLETE"}[github_status(box_id)]
                                if verified == "OK" else verified)
            if selection:
                result.append(dict(id=box.id, name=box.name, color=box.color, relay=box.relay,
                                   provisioning=provisioning, creation_pending=box_id in pending,
                                   runtime=("ERROR" if provisioning == "DELETE_PENDING" else lifecycle(box)
                                            if isinstance(box, Box) else "STOPPED")))
            elif network:
                observed = _network_status(box, check_gateway=check_gateway)
                if provisioning in ("DELETE_PENDING", "IDENTITY_ERROR", "WORKSPACE_ERROR"):
                    observed = ("ERROR", *observed[1:])
                result.append((box, provisioning, observed))
            else:
                result.append((box, provisioning))
        return result


def diagnose(reference=None, *, extra=False):
    _root()
    with mutation_lock():
        config = ensure_initialized()
        records, pending, retired = inventory()
        from . import activation, credentials, execution, agy_binary
        from .github import status as github_status
        from .diagnostics import box_checks
        ids = (sorted(inventory_boxes(records, pending, retired))
               if reference is None else [reference if reference in retired else _resolve(reference, records, pending)])
        fresh = {}
        problems = {}
        # Re-read all observations after probing: a later collision can block
        # a box whose earlier observation in this command was successful.
        for box_id in ids:
            audit.identify(box_id)
            if box_id in retired or box_id not in records:
                continue
            box = records[box_id]
            identity = _identity_status(box, config)
            if identity != "OK":
                problems[box_id] = identity
            elif agy_binary.pending() is not None:
                problems[box_id] = "AGY_UPDATE_PENDING"
            elif execution.excluded(box_id):
                problems[box_id] = "TRANSFER_PENDING" if execution.lifecycle(box) == "TRANSFER_PENDING" else "RECOVERY_PENDING"
            else:
                try:
                    if box_id in pending:
                        problems[box_id] = "GITHUB_INCOMPLETE"
                    fresh[box_id] = activation.diagnose(box, probe=box_id not in pending)
                except (StateError, ConfigError, NativeError, OSError):
                    problems[box_id] = "DIAGNOSTIC_ERROR"
        result = []
        check_gateway = _gateway_check_for_snapshot()
        for box_id in ids:
            if box_id in retired:
                entry = retired[box_id]
                observed = _network_status(entry.box, check_gateway=check_gateway)
                detail = ("REPEAT_DELETE_" + entry.decision.upper() if entry.phase != "done"
                          else ("RETAINED" if entry.decision == "retain" else "PURGED") + "_IDS_RESERVED")
                state = "ERROR" if entry.phase != "done" else "STOPPED"
                extensions = ("NOT_APPLICABLE",) * 3 if extra else ()
                result.append((entry.box, (state, *observed[1:-1], *extensions,
                                            "-", "UNAVAILABLE",
                                            *(("NOT_CHECKED",) if extra else ()), detail)))
                continue
            if box_id not in records:
                extensions = ("NOT_APPLICABLE", "NOT_APPLICABLE", "NOT_APPLICABLE") if extra else ()
                result.append((pending[box_id], ("ERROR", "UNVERIFIED", "-", "-", "-", "no",
                                                *extensions, "UNPROVISIONED", "STOPPED",
                                                *(("NOT_CHECKED",) if extra else ()), "CREATE_PENDING")))
                continue
            box = records[box_id]
            observed = _network_status(box, fresh=fresh.get(box_id), check_gateway=check_gateway)
            problem = problems.get(box_id)
            collection = "NOT_CHECKED"
            credential_state = "UNAVAILABLE"
            unsafe_runtime = observed[-1] in ("RESOLVER_DOMAIN", "RESOLVER_START", "ENFORCEMENT")
            try:
                owned = execution.units(box) if execution.host_guard.running_systemd() else []
                credential_state = credentials.status(box, owned)
                if extra and credential_state == "READY" and not problem and not unsafe_runtime:
                    collection = execution.inspect_locked(box, config, diagnostic=True,
                                                          credential_pids=credentials._pids(box, owned))
            except (StateError, OSError, RuntimeError, ValueError):
                if credential_state == "READY":
                    collection = "UNAVAILABLE"
            # Do not start a new metadata worker against a known invalid
            # resolver runtime (including an old live RPM's mount sources).
            # Its prepare() must reject stale or unexpected private config.
            # Preserve the actual network failure and require stop/reopen.
            extensions = box_checks(box, config, blocked=bool(problem) or unsafe_runtime) if extra else ()
            if extra and not problem and execution.excluded(box_id):
                problem = "RECOVERY_PENDING"
            state = "ERROR" if problem else observed[0]
            # Provisioning state is already reported in GITHUB. Never mask a
            # real offline/enforcement layer with a downstream pending marker.
            detail = problem or observed[-1]
            if problem == "GITHUB_INCOMPLETE" and observed[-1] not in ("STOPPED", "VERIFIED"):
                detail = observed[-1]
            result.append((box, (state, *observed[1:-1], *extensions, github_status(box.id),
                                 credential_state, *((collection,) if extra else ()), detail)))
        return result


def stop(reference):
    _root()
    with mutation_lock():
        config = ensure_initialized(for_stop=True)
        records, pending = _all_records()
        box_id = _resolve(reference, records, pending)
        from .lifecycle import require_available
        require_available(box_id)
        if box_id not in records:
            raise StateError("Identity creation is incomplete; run create --resume " + box_id)
        box = records[box_id]
        if check_box_identity(box, config.project_gid) != box:
            raise StateError("Box identity differs from canonical configuration")
        from .execution import stop_locked
        stop_locked(box)


def conversations(reference):
    _root()
    with mutation_lock():
        config = ensure_initialized()
        records, pending = _all_records()
        box_id = _resolve(reference, records, pending)
        if box_id in pending:
            raise StateError("Box creation is incomplete")
        from .execution import inspect_locked
        return inspect_locked(records[box_id], config)
