"""Authorized PTY workload services, launch exclusion and owned lifecycle."""

from contextlib import contextmanager
from dataclasses import dataclass
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import syslog
import time

from . import activation, credentials, display, gate, gateway, host_guard, management, runtime
from .config import STATE_DIR, SUBID_COUNT, validate_box_id
from .identity import check_box_identity
from .native import NativeError, Tool, run_tool
from .state import StateError, mutation_lock
from .workspace import verify_workdir


@dataclass(frozen=True)
class Intent:
    id: str
    nonce: str

    def __post_init__(self):
        validate_box_id(self.id)
        validate_box_id(self.nonce)


def _intent_name(box_id, kind):
    if kind not in ("start", "stop", "auth", "inspect"):
        raise ValueError("Invalid execution intent")
    return kind + "-" + validate_box_id(box_id) + ".toml"


def _intent(box_id, kind):
    record = management._read(STATE_DIR, _intent_name(box_id, kind), Intent, optional=True)
    if record is not None and record.id != box_id:
        raise StateError("Execution intent ID mismatch")
    return record


def _save(intent, kind):
    management._write(STATE_DIR, _intent_name(intent.id, kind), intent)


def _clear(box_id, kind):
    if _intent(box_id, kind) is not None:
        management._remove(STATE_DIR, _intent_name(box_id, kind))


def excluded(box_id):
    from .transfer import excluded as transfer_excluded
    from .lifecycle import excluded as retirement_excluded
    return (any(_intent(box_id, kind) is not None for kind in ("start", "stop", "auth", "inspect"))
            or transfer_excluded(box_id) or retirement_excluded(box_id))


def require_admission(box_id, action):
    from .lifecycle import require_available
    from .transfer import excluded as transfer_excluded
    require_available(box_id)
    if transfer_excluded(box_id):
        raise StateError("Conversation transfer incomplete. Run copy --recover before " + action)
    if any(_intent(box_id, kind) is not None for kind in ("start", "stop", "auth", "inspect")):
        raise StateError("Interrupted execution operation. Run stop before " + action)


def _log(operation, box, result, nonce, *, stop_details=""):
    syslog.openlog("agy-box-cli")
    syslog.syslog(syslog.LOG_INFO, f"operation={operation} box={box.id} component=execution result={result} "
                 f"correlation={nonce}" + stop_details)


def slice_name(box_id):
    return "agybox-" + validate_box_id(box_id) + ".slice"


def cgroup(box_id):
    return "/agybox.slice/" + slice_name(box_id)


def unit_name(intent, purpose="shell"):
    if purpose not in ("shell", "auth", "inspect", "transfer", "diagnostic"):
        raise ValueError("Invalid execution service purpose")
    return "agy-box-cli-" + purpose + "-" + intent.id + "-" + intent.nonce + ".service"


def description(intent, purpose="shell"):
    unit_name(intent, purpose)
    return "agy-box-cli " + purpose + " " + intent.id + " " + intent.nonce


def _remaining(deadline, maximum=10):
    if deadline is None:
        return maximum
    seconds = deadline - time.monotonic()
    if seconds <= 0:
        raise StateError("Execution shutdown deadline elapsed. Run stop to resume.")
    return min(maximum, seconds)


def _info(unit, deadline=None):
    result = run_tool(Tool.SYSTEMCTL, ("show", unit,
                      "--property=LoadState,ActiveState,Description,User,Group,Slice,NetworkNamespacePath,Transient,"
                      "ControlGroup,FreezerState,MainPID,PrivateNetwork,Result,ExecMainCode,ExecMainStatus,"
                      "TimeoutStopFailureMode,FinalKillSignal"),
                      timeout=_remaining(deadline), allow_missing_unit=True)
    data = dict(line.split("=", 1) for line in result.decode().splitlines() if "=" in line)
    if "LoadState" not in data:
        raise StateError("Cannot determine execution unit state")
    return data


def _owned(box, unit, info):
    if info["LoadState"] == "not-found":
        return False
    kind = credentials.kind_for(box, unit)
    if kind is not None:
        expected = credentials.description(box.id, kind)
    else:
        match = re.fullmatch(r"agy-box-cli-(shell|auth|inspect|transfer|diagnostic)-" + box.id + r"-([0-9a-f]{16})\.service", unit)
        if match is None:
            raise StateError("Unexpected execution unit name")
        expected = description(Intent(box.id, match[2]), match[1])
    offline = unit.startswith(("agy-box-cli-inspect-", "agy-box-cli-transfer-"))
    if (info.get("Transient") != "yes" or info.get("Description") != expected
            or info.get("User") != str(box.uid) or info.get("Group") != str(box.gid)
            or info.get("Slice") != slice_name(box.id)
            or (info.get("NetworkNamespacePath") != ("" if offline
                                                    else gateway.NETNS_DIR + "/agy-box-cli-" + box.id))
            or (offline and info.get("PrivateNetwork") != "yes")
            or info.get("ControlGroup") not in ("", cgroup(box.id) + "/" + unit)):
        raise StateError("Unexpected execution service ownership")
    return True


def units(box, deadline=None):
    pattern = "agy-box-cli-shell-" + box.id + "-*.service"
    result = run_tool(Tool.SYSTEMCTL, ("list-units", "--all", "--type=service", "--plain",
                      "--no-legend", "--no-pager", pattern,
                      "agy-box-cli-auth-" + box.id + "-*.service",
                      "agy-box-cli-inspect-" + box.id + "-*.service",
                      "agy-box-cli-transfer-" + box.id + "-*.service",
                      "agy-box-cli-diagnostic-" + box.id + "-*.service",
                      *(credentials.unit_name(box.id, kind) for kind in credentials.KINDS)),
                      timeout=_remaining(deadline))
    owned = []
    for line in result.decode().splitlines():
        if not line.strip():
            continue
        unit = line.split()[0]
        info = _info(unit, deadline)
        if _owned(box, unit, info):
            owned.append((unit, info))
    return owned


def _proc_group(pid):
    with open(f"/proc/{pid}/cgroup", encoding="ascii") as stream:
        groups = [line.strip().split(":", 2) for line in stream]
    unified = [entry[2] for entry in groups if entry[:2] == ["0", ""]]
    if len(unified) != 1:
        raise StateError("Unified systemd cgroup hierarchy is required")
    return unified[0]


class UnmanagedProcessError(StateError):
    """Fixed refusal plus native exit state for bounded stop-only observation."""

    def __init__(self, pid, exit_state):
        self.pid = pid
        self.exit_state = exit_state
        super().__init__("Unmanaged process with box or subordinate UID; stop it before activation"
                         + " (" + exit_state + ")")


def _process_exit_state(entry):
    # Linux proc stat fields after the final comm parenthesis: state (3),
    # flags (9). PF_EXITING means the kernel exit path has begun. Never
    # exempt these processes from ownership or identity-reuse checks.
    try:
        prefix, separator, fields = (entry / "stat").read_bytes().rpartition(b") ")
        fields = fields.split()
        if not separator or not prefix.startswith(entry.name.encode() + b" (") or len(fields) < 7:
            return "UNKNOWN"
        return "EXITING" if fields[0] in (b"Z", b"X", b"x") or int(fields[6]) & 4 else "LIVE"
    except (FileNotFoundError, ProcessLookupError):
        return "GONE"
    except (OSError, ValueError):
        return "UNKNOWN"


def verify_processes(box, owned, *, quiescent=()):
    """Never adopt or kill an arbitrary same-UID host process."""
    prefixes = [cgroup(box.id) + "/" + unit for unit, _ in owned if unit not in quiescent]
    for entry in Path("/proc").iterdir():
        if not entry.name.isdecimal():
            continue
        try:
            with (entry / "status").open(encoding="utf-8") as stream:
                row = next(line for line in stream if line.startswith("Uid:"))
            ids = [int(value) for value in row.split()[1:]]
            if not any(value == box.uid or box.subuid <= value < box.subuid + SUBID_COUNT for value in ids):
                continue
            group = _proc_group(entry.name)
        except (FileNotFoundError, ProcessLookupError, StopIteration):
            continue
        if not any(group == prefix or group.startswith(prefix + "/") for prefix in prefixes):
            raise UnmanagedProcessError(int(entry.name), _process_exit_state(entry))
    # A delegated service may have children in nested cgroups, but no sibling
    # may be silently adopted as a manager-owned workload.
    directory = Path("/sys/fs/cgroup" + cgroup(box.id))
    if directory.exists():
        known = {unit for unit, _ in owned}
        if any(child.is_dir() and child.name not in known for child in directory.iterdir()):
            raise StateError("Unexpected service or subgroup in managed box slice")


def lifecycle(box):
    if not host_guard.running_systemd():
        return "STOPPED"
    try:
        from .transfer import excluded as transfer_excluded
        if transfer_excluded(box.id):
            return "TRANSFER_PENDING"
        if _intent(box.id, "stop") is not None:
            return "ERROR"
        if any(_intent(box.id, kind) is not None for kind in ("start", "auth", "inspect")):
            return "STARTING"
        owned = units(box)
        verify_processes(box, owned)
        if owned and credentials.status(box, owned) != "READY":
            return "ERROR"
        if any(info.get("ActiveState") == "failed" for _, info in owned):
            return "ERROR"
        return "RUNNING" if any(info.get("ActiveState") in ("active", "activating", "deactivating")
                                for _, info in owned) else "STOPPED"
    except (StateError, NativeError, OSError, ValueError):
        return "ERROR"


def clean_environment(box, term="xterm-256color"):
    if not isinstance(term, str) or re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.+-]{0,63}", term) is None:
        term = "xterm-256color"
    home = box.home
    return {"HOME": home, "USER": box.account, "LOGNAME": box.account, "SHELL": "/bin/bash",
            "PATH": "/usr/local/bin:/usr/libexec/agy-box-cli/bin:" + home + "/.local/bin:/usr/bin:/usr/sbin",
            "LANG": "C.UTF-8", "TERM": term, "XDG_RUNTIME_DIR": f"/run/user/{box.uid}",
            "XDG_CONFIG_HOME": home + "/.config", "XDG_CACHE_HOME": home + "/.cache",
            "XDG_DATA_HOME": home + "/.local/share", "XDG_STATE_HOME": home + "/.local/state",
            "WAYLAND_DISPLAY": display.BOX_DISPLAY, "GDK_BACKEND": "wayland",
            "XDG_SESSION_TYPE": "wayland",
            "AGY_CLI_DISABLE_AUTO_UPDATE": "true",
            "NPM_CONFIG_PREFIX": home + "/.local", "NPM_CONFIG_CACHE": home + "/.cache/npm",
            "PIP_CACHE_DIR": home + "/.cache/pip", "PIP_REQUIRE_VIRTUALENV": "true",
            **credentials.environment(box.uid)}


def shell_arguments(box, record, intent, term, credential_pids):
    environment = clean_environment(box, term)
    environment["PATH"] = "/usr/libexec/agy-box-cli/bin:" + environment["PATH"].replace(":/usr/libexec/agy-box-cli/bin", "")
    environment["CONTAINERS_CONF_OVERRIDE"] = runtime.CONTAINERS_PATH
    return (Tool.SYSTEMD_RUN.value, "--pty", "--wait", "--collect",
            "--unit=" + unit_name(intent), "--description=" + description(intent),
            "--slice=" + slice_name(box.id), "--service-type=exec",
            "--uid=" + str(box.uid), "--gid=" + str(box.gid),
            "--working-directory=" + box.workdir.replace("%", "%%"),
            "--property=NetworkNamespacePath=" + gateway.NETNS_DIR + "/" + record.link.namespace,
            "--property=ExitType=cgroup", "--property=KillMode=control-group",
            "--property=Delegate=yes", "--property=DelegateSubgroup=workloads",
            "--property=Restart=no", "--property=TimeoutStopSec=12s",
            "--property=UMask=0002",
            "--property=ExecStartPre=+/usr/bin/python3 -I -m agy_box_cli.execution check-start "
            + intent.id + " " + intent.nonce,
            *runtime.mount_properties(box, rootless=True),
            "/usr/bin/env", "-i", *(f"{key}={value}" for key, value in environment.items()),
            "/usr/bin/python3", "-I", "-m", "agy_box_cli.credentials", "shell",
            *(str(pid) for pid in credential_pids))


def check_start(intent, *, auth=False, inspect=False):
    """Root-only systemd ExecStartPre: reject late requests after interrupted stop.

    The launcher owns the global lock until the exec start is acknowledged.
    Never take that lock again in this fixed pre-start command.
    """
    kind = "inspect" if inspect else "auth" if auth else "start"
    if (os.geteuid() != 0 or _intent(intent.id, kind) != intent
            or any(_intent(intent.id, other) is not None for other in ("start", "auth", "inspect", "stop") if other != kind)):
        raise StateError("Execution start is excluded or no longer authorized")
    from .transfer import excluded as transfer_excluded
    if transfer_excluded(intent.id):
        raise StateError("Conversation transfer incomplete; run copy --recover")
    from .agy_binary import require_clear
    from .lifecycle import require_available
    require_clear()
    require_available(intent.id)
    if not auth and management.pending_create(intent.id) is not None:
        raise StateError("Box creation is incomplete")
    # This command can already have the service's private mount/network
    # view; never require visibility of host /run or host nftables here.
    # launch_locked verifies both policies while holding the mutation lock.
    # The durable intent is accessible through the protected state directory
    # and prevents a delayed start after that authorization was revoked.
    management.load_box(intent.id)



def activate_locked(box, owned):
    """Exclude running ordinary workloads during trusted re-verification."""
    frozen = any(info.get("ActiveState") in ("active", "activating", "deactivating")
                 for _, info in owned)
    try:
        if frozen:
            run_tool(Tool.SYSTEMCTL, ("freeze", slice_name(box.id)), timeout=20)
            deadline = time.monotonic() + 5
            while _info(slice_name(box.id)).get("FreezerState") != "frozen":
                if time.monotonic() >= deadline:
                    raise StateError("Cannot exclude existing ordinary workloads")
                time.sleep(0.1)
        return activation.activate(box, allow_rebuild=not frozen)
    finally:
        if frozen:
            run_tool(Tool.SYSTEMCTL, ("thaw", slice_name(box.id)), timeout=20)


def launch_locked(box, config, term):
    """Start under the global lock; caller waits for the PTY outside it."""
    from .agy_binary import require_clear, verify_installed
    require_clear()
    require_admission(box.id, "opening")
    if check_box_identity(box, config.project_gid) != box:
        raise StateError("Box identity differs from canonical configuration")
    verify_workdir(config, box.workdir, box=box)
    if not box.relay_endpoint:
        raise StateError("Select a published relay explicitly before network activation")
    verify_installed()
    if not os.isatty(0) or not os.isatty(1):
        raise StateError("Open requires an interactive terminal; no changes made")
    host_guard.refresh()
    owned = units(box)
    verify_processes(box, owned)
    intent = Intent(box.id, secrets.token_hex(8))
    _save(intent, "start")
    proc = None
    try:
        observation = activate_locked(box, owned)
        record = activation._runtime(box.id)
        if record is None or not record.ready or record.gate_mode not in ("offline", "online"):
            raise StateError("Unsafe network; refusing shell")
        runtime.prepare(box)
        graphical = display.ensure_locked(box, config)
        if not graphical:
            print("Restricted display unavailable; shell remains available.", flush=True)
        host_guard.verify()
        owner = gateway._read(gateway.GATEWAY_RECORD, gateway.GatewayRecord)
        if owner is None:
            raise StateError("Missing owned gateway")
        gateway._verify_gateway(owner)
        gate.verify(record)
        credential_pids = credentials.ensure(box, record, intent, owned)
        print(f"{box.name}: {observation.state} ({observation.detail})", flush=True)
        args = shell_arguments(box, record, intent, term, credential_pids)
        proc = subprocess.Popen(args, cwd="/", close_fds=True,
                                env={"PATH": "/usr/sbin:/usr/bin", "LANG": "C.UTF-8",
                                     "TERM": clean_environment(box, term)["TERM"]})
        deadline = time.monotonic() + 25
        unit = unit_name(intent)
        while time.monotonic() < deadline:
            info = _info(unit)
            if _owned(box, unit, info) and info.get("ActiveState") == "active":
                _clear(box.id, "start")
                _log("open", box, observation.state, intent.nonce)
                return proc
            if proc.poll() is not None:
                if proc.returncode == 0:
                    # An immediately exited, successfully started PTY is legal.
                    _clear(box.id, "start")
                    return proc
                raise StateError(f"Interactive systemd service failed to start (exit {proc.returncode}, unit {unit})")
            time.sleep(0.1)
        raise StateError("Interactive systemd service start timed out")
    except BaseException:
        # Keep the durable intent. Stop will deny, invalidate it and recover
        # only owned units; a delayed ExecStartPre cannot launch after stop.
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
        _log("open", box, "ERROR", intent.nonce)
        raise



def auth_arguments(box, record, intent, credential_pids, *, action="provision"):
    if action not in ("provision", "remove"):
        raise ValueError("Invalid GitHub credential service action")
    environment = clean_environment(box)
    # systemd-run --pipe passes the anonymous stdin pipe directly to the
    # workload. No secret in ExecStart, environment, journal or unit state.
    return (Tool.SYSTEMD_RUN.value, "--quiet", "--pipe", "--wait", "--collect",
            "--unit=" + unit_name(intent, "auth"), "--description=" + description(intent, "auth"),
            "--slice=" + slice_name(box.id), "--service-type=exec",
            "--uid=" + str(box.uid), "--gid=" + str(box.gid),
            "--working-directory=" + box.home,
            "--property=NetworkNamespacePath=" + gateway.NETNS_DIR + "/" + record.link.namespace,
            "--property=KillMode=control-group", "--property=Restart=no",
            "--property=TimeoutStopSec=5s", "--property=RuntimeMaxSec=300s",
            "--property=UMask=0077", "--property=NoNewPrivileges=yes",
            "--property=LimitCORE=0",
            "--property=ExecStartPre=+/usr/bin/python3 -I -m agy_box_cli.execution check-auth "
            + intent.id + " " + intent.nonce,
            *runtime.mount_properties(box),
            "/usr/bin/env", "-i", *(f"{key}={value}" for key, value in environment.items()),
            "/usr/bin/python3", "-I", "-m", "agy_box_cli.github", action,
            *(str(pid) for pid in credential_pids))


def github_locked(box, config, data, *, action="provision"):
    """Run only the fixed GitHub worker in the same actual box boundary.

    The auth intent authorizes native private helpers for a still-pending
    identity, but never an ordinary shell. A delayed or interrupted request
    is excluded until owned stop recovery. The caller holds mutation_lock.
    """
    from .agy_binary import require_clear
    require_clear()
    if action not in ("provision", "remove") or not isinstance(data, bytes):
        raise StateError("Invalid GitHub provisioning operation")
    require_admission(box.id, "GitHub refresh")
    if check_box_identity(box, config.project_gid) != box:
        raise StateError("Box identity differs from canonical configuration")
    verify_workdir(config, box.workdir, box=box)
    if not box.relay_endpoint:
        raise StateError("Import WireGuard and select a relay before GitHub provisioning")
    host_guard.refresh()
    owned = units(box)
    verify_processes(box, owned)
    intent = Intent(box.id, secrets.token_hex(8))
    _save(intent, "auth")
    try:
        observation = activate_locked(box, owned)
        record = activation._runtime(box.id)
        if record is None or not record.ready or record.gate_mode not in ("offline", "online"):
            raise StateError("Unsafe network; refusing GitHub provisioning")
        if action == "provision" and observation.state != "ONLINE":
            # No workload start was requested yet. The safe offline state
            # is legal, and a later explicit refresh can reverify.
            _clear(box.id, "auth")
            raise StateError("Box network " + observation.state + "/" + observation.detail +
                             "; resolve the reported network layer and retry auth refresh")
        runtime.prepare(box)
        display.ensure_locked(box, config)
        host_guard.verify()
        owner = gateway._read(gateway.GATEWAY_RECORD, gateway.GatewayRecord)
        if owner is None:
            raise StateError("Missing owned gateway")
        gateway._verify_gateway(owner)
        gate.verify(record)
        pids = credentials.ensure(box, record, intent, owned, auth=True)
        args = auth_arguments(box, record, intent, pids, action=action)
        try:
            result = subprocess.run(args, cwd="/", input=data, stdout=subprocess.PIPE,
                                    stderr=subprocess.DEVNULL, close_fds=True, timeout=320,
                                    env={"PATH": "/usr/sbin:/usr/bin", "LANG": "C.UTF-8"})
        except subprocess.TimeoutExpired:
            raise StateError("GitHub worker timed out; run stop before retrying auth refresh") from None
        # --wait acknowledges termination. If systemd did not start or
        # finish the expected worker, retain durable exclusion for stop.
        unit = unit_name(intent, "auth")
        info = _info(unit)
        if _owned(box, unit, info) and info.get("ActiveState") not in ("inactive", "failed"):
            raise StateError("GitHub worker remains active; run stop before retrying")
        verify_processes(box, units(box))
        if result.returncode == 0 and result.stdout == b"OK\n":
            _clear(box.id, "auth")
            _log("github-" + action, box, "OK", intent.nonce)
            return
        from .github import refusal
        reason = refusal(result.stdout)
        if result.returncode == 3 and reason is not None:
            _clear(box.id, "auth")
            _log("github-" + action, box, "REFUSED_" + reason.replace(" ", "_"), intent.nonce)
            label = "provisioning" if action == "provision" else "local removal"
            raise StateError("GitHub " + label + " refused (" + reason +
                             "); check the reported layer and retry the requested operation")
        raise StateError(f"GitHub {action} worker failed to complete (exit {result.returncode}); "
                         "run stop before retrying the requested operation")
    except BaseException:
        _log("github-" + action, box, "ERROR", intent.nonce)
        raise


def diagnostic_arguments(box, record, intent):
    """Fixed HTTPS check with the same UID, network and mount view as a box."""
    return ("--quiet", "--wait", "--pipe", "--collect",
            "--unit=" + unit_name(intent, "diagnostic"),
            "--description=" + description(intent, "diagnostic"),
            "--slice=" + slice_name(box.id), "--service-type=exec",
            "--uid=" + str(box.uid), "--gid=" + str(box.gid),
            "--working-directory=/",
            "--property=NetworkNamespacePath=" + gateway.NETNS_DIR + "/" + record.link.namespace,
            "--property=ProtectHome=read-only",
            "--property=NoNewPrivileges=yes", "--property=CapabilityBoundingSet=",
            "--property=RestrictAddressFamilies=AF_INET AF_UNIX AF_NETLINK",
            "--property=LimitCORE=0", "--property=RuntimeMaxSec=40s",
            "--property=TimeoutStopSec=3s", "--property=KillMode=control-group",
            "--property=ExecStartPre=+/usr/bin/python3 -I -m agy_box_cli.execution check-inspect "
            + intent.id + " " + intent.nonce,
            *runtime.mount_properties(box),
            "/usr/bin/env", "-i", "PATH=/usr/bin:/usr/sbin", "LANG=C.UTF-8",
            "/usr/bin/python3", "-I", "-m", "agy_box_cli.network_probe")


def diagnostic_probe_locked(box, record):
    """Read-only bounded application-UID probe; caller holds mutation lock."""
    from .agy_binary import require_clear
    require_clear()
    if excluded(box.id):
        raise StateError("Interrupted operation; recover before checking connectivity")
    verify_processes(box, units(box))
    temporary = not os.path.lexists(runtime.path(box))
    intent = Intent(box.id, secrets.token_hex(8))
    _save(intent, "inspect")
    try:
        runtime.prepare(box)
        try:
            raw = run_tool(Tool.SYSTEMD_RUN, diagnostic_arguments(box, record, intent), timeout=50)
        except NativeError:
            raw = b""
        unit = unit_name(intent, "diagnostic")
        info = _info(unit)
        if _owned(box, unit, info) and info.get("ActiveState") not in ("inactive", "failed"):
            raise StateError("Diagnostic worker remains active; run stop before retrying")
        verify_processes(box, units(box))
        if temporary:
            runtime.remove(box)
        _clear(box.id, "inspect")
        result = activation.parse_probe(raw)
        _log("doctor", box, result["result"], intent.nonce)
        return result
    except BaseException:
        _log("doctor", box, "ERROR", intent.nonce)
        raise


def inspection_arguments(box, intent, *, diagnostic=False, credential_pids=None):
    """Fixed offline read-only service. Never activate a stopped runtime."""
    environment = clean_environment(box)
    # No credential service or display activation required for listing.
    for key in ("DBUS_SESSION_BUS_ADDRESS", "GNOME_KEYRING_CONTROL", "WAYLAND_DISPLAY"):
        environment.pop(key, None)
    target = ("agy_box_cli.conversations", *(("diagnose",) if diagnostic else ()))
    if credential_pids is not None:
        target = ("agy_box_cli.credentials", "observe", *(str(pid) for pid in credential_pids))
    return (Tool.SYSTEMD_RUN.value, "--quiet", "--pipe", "--wait", "--collect",
            "--unit=" + unit_name(intent, "inspect"),
            "--description=" + description(intent, "inspect"),
            "--slice=" + slice_name(box.id), "--service-type=exec",
            "--uid=" + str(box.uid), "--gid=" + str(box.gid),
            "--working-directory=/",
            "--property=PrivateNetwork=yes", "--property=ProtectHome=read-only",
            "--property=RestrictAddressFamilies=AF_UNIX",
            "--property=RestrictNamespaces=yes",
            "--property=KillMode=control-group", "--property=Restart=no",
            "--property=TimeoutStartSec=8s", "--property=TimeoutStopSec=5s",
            "--property=RuntimeMaxSec=" + ("18s" if credential_pids is not None else "45s"),
            "--property=UMask=0077", "--property=NoNewPrivileges=yes",
            "--property=LimitCORE=0", "--property=LimitFSIZE=16777216",
            "--property=ExecStartPre=+/usr/bin/python3 -I -m agy_box_cli.execution check-inspect "
            + intent.id + " " + intent.nonce,
            *runtime.mount_properties(box, offline=credential_pids is None),
            "/usr/bin/env", "-i", *(f"{key}={value}" for key, value in environment.items()),
            "/usr/bin/python3", "-I", "-m", *target)


def inspect_locked(box, config, *, diagnostic=False, credential_pids=None):
    """Read-only worker under the global lock, tracked until acknowledged exit."""
    import json
    from .agy_binary import require_clear
    from .conversations import MAX_OUTPUT, refusal_reason, validate_result, validate_diagnostic
    require_clear()
    require_admission(box.id, "listing")
    if check_box_identity(box, config.project_gid) != box:
        raise StateError("Box identity differs from canonical configuration")
    if not host_guard.running_systemd():
        raise StateError("Booted systemd host required for conversation inspection")
    if diagnostic:
        host_guard.verify()
    else:
        host_guard.refresh()
    owned = units(box)
    verify_processes(box, owned)
    temporary = not os.path.lexists(runtime.path(box))
    intent = Intent(box.id, secrets.token_hex(8))
    _save(intent, "inspect")
    try:
        runtime.prepare(box, offline=credential_pids is None)
        args = inspection_arguments(box, intent, diagnostic=diagnostic, credential_pids=credential_pids)
        purpose = "COLLECTION" if credential_pids is not None else "HISTORY"
        _log("doctor" if diagnostic else "conversations", box, purpose + "_START", intent.nonce)
        result = subprocess.run(args, cwd="/", stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                close_fds=True, timeout=30 if credential_pids is not None else 60,
                                env={"PATH": "/usr/sbin:/usr/bin", "LANG": "C.UTF-8"})
        _log("doctor" if diagnostic else "conversations", box, purpose + "_EXIT_" + str(result.returncode),
             intent.nonce)
        unit = unit_name(intent, "inspect")
        info = _info(unit)
        if _owned(box, unit, info) and info.get("ActiveState") not in ("inactive", "failed"):
            raise StateError("Conversation worker remains active; run stop before retrying")
        verify_processes(box, units(box))
        if temporary:
            runtime.remove(box)
        # At this point no owned inspection worker or temporary runtime remains.
        # A diagnostic failure must not create a spurious recovery exclusion.
        if diagnostic:
            _clear(box.id, "inspect")
        if credential_pids is not None:
            collection = result.stdout.decode("ascii", errors="replace").strip()
            return collection if result.returncode == 0 and collection in credentials.METADATA_STATES else "UNAVAILABLE"
        if result.returncode == 3 and result.stdout.startswith(b"REFUSED\t"):
            reason = result.stdout[8:].decode("ascii", errors="replace").removesuffix("\n")
            if refusal_reason(reason):
                _clear(box.id, "inspect")
                raise StateError("Conversation inspection refused: " + reason)
        if result.returncode or len(result.stdout) > MAX_OUTPUT + 1:
            raise StateError("Conversation worker failed; run stop before retrying")
        try:
            data = (validate_diagnostic if diagnostic else validate_result)(json.loads(result.stdout))
        except (StateError, ValueError, TypeError):
            raise StateError("Invalid conversation worker output; run stop before retrying") from None
        if not diagnostic:
            _clear(box.id, "inspect")
        _log("doctor" if diagnostic else "conversations", box, "OK", intent.nonce)
        return data
    except subprocess.TimeoutExpired:
        _log("conversations", box, "ERROR", intent.nonce)
        raise StateError("Conversation worker timed out; run stop before retrying") from None
    except BaseException:
        _log("conversations", box, "ERROR", intent.nonce)
        raise


def _verify_stop_processes(box, owned, deadline, *, quiescent=()):
    # A collected unit can disappear before the kernel reaps a process.
    # Only give explicitly exiting or vanished processes time to disappear.
    while True:
        try:
            verify_processes(box, owned, quiescent=quiescent)
        except UnmanagedProcessError as error:
            if error.exit_state not in ("EXITING", "GONE") or time.monotonic() >= deadline:
                raise
            time.sleep(max(0, min(0.1, deadline - time.monotonic())))
            continue
        return


def _active(info):
    return info.get("ActiveState") not in ("inactive", "failed")


def _wait_stopped(box, timeout=5):
    """Require all reserved-UID processes to disappear, even in an empty cgroup."""
    deadline = time.monotonic() + timeout
    remaining = units(box, deadline)
    if any(_active(info) for _, info in remaining):
        raise StateError("Box execution services are still active. Run stop to resume.")
    _verify_stop_processes(box, remaining, deadline, quiescent={unit for unit, _ in remaining})
    return remaining


def _cgroup_empty(box, unit=""):
    group = Path("/sys/fs/cgroup" + cgroup(box.id)) / unit
    try:
        return "populated 0" in (group / "cgroup.events").read_text().splitlines()
    except FileNotFoundError:
        return not group.exists()


def _request_stop(current, deadline):
    names = tuple(sorted(unit for unit, info in current.items()
                         if _active(info) and info.get("ActiveState") != "deactivating"))
    if not names:
        return True
    result = run_tool(Tool.SYSTEMCTL, ("list-jobs", "--full", "--no-legend", "--no-pager", *names),
                      timeout=_remaining(deadline, 3))
    stopping = {row[1] for row in (line.split() for line in result.decode().splitlines())
                if len(row) >= 3 and row[2] == "stop"}
    targets = tuple(name for name in names if name not in stopping)
    if not targets:
        return True
    try:
        run_tool(Tool.SYSTEMCTL, ("stop", "--no-block", *targets), timeout=_remaining(deadline, 3))
    except NativeError:
        return False
    return True


def _stop_units(box, owned, deadline, *, quiescent=()):
    names = {name for name, _ in owned}
    if not names:
        return {}
    stopped = names.union(quiescent)
    attempts = 0
    while True:
        remaining = units(box, deadline)
        current = {unit: info for unit, info in remaining if unit in names}
        if not any(_active(info) for info in current.values()) and all(
                _cgroup_empty(box, unit) for unit in stopped):
            # A previously verified cgroup can outlive its collected unit.
            # Its verified name only accounts for an empty directory here.
            known = {unit for unit, _ in remaining}
            checked = remaining + [(unit, {}) for unit in stopped - known]
            _verify_stop_processes(box, checked, min(deadline, time.monotonic() + 5), quiescent=stopped)
            return current
        if attempts < 2:
            # A request failure can race transient collection or an accepted
            # job. Refresh verified ownership and jobs before one possible retry.
            attempts = 2 if _request_stop(current, deadline) else attempts + 1
        time.sleep(_remaining(deadline, 0.1))


@contextmanager
def _keep_stop_results(owned, deadline):
    """Hold systemd references on a private host bus until we read the results."""
    if not owned:
        yield
        return
    try:
        import dbus
    except ImportError:
        yield
        return
    bus = None
    try:
        try:
            bus = dbus.bus.BusConnection("unix:path=/run/dbus/system_bus_socket")
            manager = dbus.Interface(bus.get_object("org.freedesktop.systemd1", "/org/freedesktop/systemd1",
                                                    introspect=False), "org.freedesktop.systemd1.Manager")
            for name, _ in owned:
                try:
                    manager.RefUnit(name, timeout=_remaining(deadline, 0.5))
                except dbus.DBusException:
                    # The unit may have exited already. Missing results are uncertain.
                    continue
        except dbus.DBusException:
            pass
        yield
    finally:
        if bus is not None:
            try:
                bus.close()
            except dbus.DBusException:
                pass


def _stop_quality(workloads, results, recovering):
    if not workloads:
        return "UNKNOWN" if recovering else "NO_WORKLOAD"
    qualities = set()
    for unit, before in workloads:
        info = results.get(unit, {})
        code, status = info.get("ExecMainCode"), info.get("ExecMainStatus")
        if code in ("2", "3") and status == "6":
            qualities.add("ABORTED")
        elif (_active(before) and info.get("Result") == "timeout"
              and info.get("TimeoutStopFailureMode") == "terminate"
              and info.get("FinalKillSignal") in ("9", "SIGKILL")):
            # The main process may already have exited while descendants
            # still required escalation. A standalone SIGKILL can also be
            # external or an OOM kill; it does not prove a systemd timeout.
            qualities.add("FORCED")
        elif info.get("Result") == "success" and (code, status) in (("1", "0"), ("2", "15")):
            qualities.add("GRACEFUL")
        else:
            qualities.add("UNKNOWN")
    return next(quality for quality in ("ABORTED", "FORCED", "UNKNOWN", "GRACEFUL") if quality in qualities)


def stop_locked(box):
    """Persist exclusion first; block network, stop all cgroups, then teardown."""
    from .transfer import excluded as transfer_excluded
    if transfer_excluded(box.id):
        raise StateError("Conversation transfer incomplete; run copy --recover")
    previous = _intent(box.id, "stop")
    intent = previous or Intent(box.id, secrets.token_hex(8))
    stage, remaining, quality = "EXCLUSION", "RUNTIME", "UNKNOWN"
    try:
        _save(intent, "stop")
        for kind in ("start", "auth", "inspect"):
            _clear(box.id, kind)
        if host_guard.running_systemd():
            stage, remaining = "NETWORK_GATE", "NETWORK"
            record = activation._runtime(box.id)
            block_error = None
            if record is not None:
                try:
                    activation.block_for_stop(record)
                except (StateError, NativeError, OSError, ValueError) as error:
                    block_error = error
            # Even if enforcement was damaged, terminate only verified owned services.
            stage, remaining = "OWNERSHIP", "PROCESSES"
            deadline = time.monotonic() + 35
            owned = units(box, deadline)
            _verify_stop_processes(box, owned, min(deadline, time.monotonic() + 5))
            if owned:
                stage, remaining = "THAW", "CGROUP"
                if _info(slice_name(box.id), deadline).get("FreezerState") != "running":
                    run_tool(Tool.SYSTEMCTL, ("thaw", slice_name(box.id)), timeout=_remaining(deadline, 5))
            stage, remaining = "WORKLOADS", "WORKLOAD"
            workloads = [(unit, info) for unit, info in owned if credentials.kind_for(box, unit) is None]
            with _keep_stop_results(workloads, deadline):
                results = _stop_units(box, workloads, deadline)
                quality = _stop_quality(workloads, results, previous is not None)
            quiescent = {unit for unit, _ in workloads}
            for kind in ("keyring", "bus"):
                stage, remaining = kind.upper(), "CREDENTIAL"
                providers = [(unit, info) for unit, info in units(box, deadline)
                             if credentials.kind_for(box, unit) == kind]
                _stop_units(box, providers, deadline, quiescent=quiescent)
                quiescent.update(unit for unit, _ in providers)
            stage, remaining = "QUIESCENCE", "PROCESSES"
            _wait_stopped(box, timeout=_remaining(deadline, 5))
            directory = Path("/sys/fs/cgroup" + cgroup(box.id))
            remaining = "CGROUP"
            if directory.exists():
                if not _cgroup_empty(box):
                    raise StateError("Box execution cgroup is still populated")
                run_tool(Tool.SYSTEMCTL, ("stop", slice_name(box.id)), timeout=_remaining(deadline, 5))
            stage, remaining = "NETWORK", "NETWORK"
            if block_error is not None:
                raise StateError("Workloads stopped; invalid network enforcement requires recovery") from block_error
            activation.stop_box(box.id)
            stage, remaining = "DISPLAY", "DISPLAY"
            display.stop_locked(box)
            stage, remaining = "RUNTIME", "RUNTIME"
            runtime.remove(box)
        elif (activation._runtime(box.id) is not None or os.path.lexists(runtime.path(box))
              or os.path.lexists(display.path(box.id))):
            raise StateError("Booted systemd host required for runtime teardown")
        else:
            quality = "UNKNOWN" if previous is not None else "NO_WORKLOAD"
        stage, remaining = "INTENT", "INTENT"
        _clear(box.id, "stop")
        _log("stop", box, "STOPPED", intent.nonce,
             stop_details=f" stage=COMPLETE termination={quality} remaining=NONE recovery=no")
        return quality
    except BaseException as error:
        if isinstance(error, UnmanagedProcessError):
            remaining = "EXITING_PROCESS" if error.exit_state in ("EXITING", "GONE") else "UNVERIFIED_PROCESS"
        _log("stop", box, "ERROR", intent.nonce,
             stop_details=f" stage={stage} termination={quality} remaining={remaining} recovery=yes")
        raise


def main():
    if len(sys.argv) != 4 or sys.argv[1] not in ("check-start", "check-auth", "check-inspect"):
        raise SystemExit(3)
    try:
        check_start(Intent(sys.argv[2], sys.argv[3]), auth=sys.argv[1] == "check-auth",
                    inspect=sys.argv[1] == "check-inspect")
    except (StateError, NativeError, OSError, ValueError) as error:
        print(f"Execution pre-start refused: {error}", file=sys.stderr)
        raise SystemExit(3) from None


if __name__ == "__main__":
    main()
