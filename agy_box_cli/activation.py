"""Serialized network activation and fail-closed on-demand diagnostics."""

from dataclasses import dataclass, replace
import json
import os
import time

from . import audit, gate, gateway, management, resolver, transport
from .config import STATE_DIR, ConfigError, validate_box_id, validate_relay
from .native import NativeError, Tool, run_tool
from .network_probe import public_ipv4
from .proxy_identity import load_worker
from .relay import Assignment
from .state import StateError
from .wireguard import load_tunnel

STATES = ("ONLINE", "OFFLINE", "UNVERIFIED")
DETAILS = ("VERIFIED", "TRANSPORT", "RESOLVER", "CHECK_FAILED", "WRONG_EXIT", "DUPLICATE",
           "STOPPED", "UNASSIGNED", "DESKTOP_TRANSPORT", "PROXY",
           "RESOLVER_DOMAIN", "RESOLVER_START")


@dataclass(frozen=True)
class Observation:
    id: str
    relay: str
    endpoint: str
    checked_at: int
    observed_at: int
    address: str
    hostname: str
    state: str
    detail: str

    def __post_init__(self):
        validate_box_id(self.id)
        validate_relay(self.relay)
        from .network_policy import proxy_address
        proxy_address(self.endpoint)
        if (type(self.checked_at) is not int or type(self.observed_at) is not int
                or not 0 <= self.observed_at <= self.checked_at
                or self.state not in STATES or self.detail not in DETAILS):
            raise ConfigError("Invalid network observation")
        if not isinstance(self.address, str):
            raise ConfigError("Invalid observed IPv4 type")
        if self.address:
            if public_ipv4(self.address) != self.address or not self.observed_at:
                raise ConfigError("Invalid observed IPv4")
        elif self.observed_at or self.hostname:
            raise ConfigError("Invalid empty network observation")
        if not isinstance(self.hostname, str) or len(self.hostname) > 253 or any(
                c not in "abcdefghijklmnopqrstuvwxyz0123456789.-" for c in self.hostname):
            raise ConfigError("Invalid observed hostname")
        if self.state == "ONLINE" and (not self.address or self.detail != "VERIFIED"
                                       or self.checked_at != self.observed_at):
            raise ConfigError("Invalid verified observation")


def _filename(box_id):
    return "observation-" + validate_box_id(box_id) + ".toml"


def observation(box):
    previous = management._read(STATE_DIR, _filename(box.id), Observation, optional=True)
    if previous is not None:
        if previous.id != box.id:
            raise StateError("Network observation ID mismatch")
        if (previous.relay, previous.endpoint) != (box.relay, box.relay_endpoint):
            return None
    return previous


def _save(box, state, detail, result=None):
    now = int(time.time())
    old = observation(box)
    observed_at = old.observed_at if old else 0
    address = old.address if old else ""
    hostname = old.hostname if old else ""
    if result is not None and result.get("result") == "OBSERVED":
        observed_at, address, hostname = now, result["ip"], result["hostname"]
    record = Observation(box.id, box.relay, box.relay_endpoint, max(now, observed_at),
                         observed_at, address, hostname, state, detail)
    management._write(STATE_DIR, _filename(box.id), record)
    return record


def _runtime(box_id):
    record = gateway._read("net-box-" + validate_box_id(box_id) + ".toml", gateway.BoxNetwork)
    if record is not None and record.id != box_id:
        raise StateError("Network runtime identity mismatch")
    return record


def _matches(box, hostname):
    expected = Assignment(box.relay, box.relay_hostname, box.relay_endpoint)
    return hostname in (expected.id, expected.hostname, expected.hostname.removesuffix(".relays.mullvad.net"))


def _trusted_probe(record, worker):
    """Run fixed installed code as the isolated resolver identity, never as root."""
    raw = run_tool(Tool.SYSTEMD_RUN, (
        "--quiet", "--wait", "--pipe", "--collect",
        "--uid=" + str(worker.uid), "--gid=" + str(worker.gid), "--service-type=exec",
        "--property=NetworkNamespacePath=" + gateway.NETNS_DIR + "/" + record.link.namespace,
        "--property=NoNewPrivileges=yes", "--property=CapabilityBoundingSet=",
        "--property=ProtectSystem=strict", "--property=ProtectHome=yes",
        "--property=PrivateTmp=yes", "--property=RestrictAddressFamilies=AF_INET AF_UNIX AF_NETLINK",
        "--property=RuntimeMaxSec=40s", "--property=TimeoutStopSec=3s",
        *resolver.mount_properties(record),
        "/usr/bin/python3", "-I", "-m", "agy_box_cli.network_probe",
    ), timeout=50)
    return parse_probe(raw)


def parse_probe(raw):
    """Validate bounded fixed-probe output before using it as exit evidence."""
    try:
        if len(raw) > 65536:
            raise ValueError
        result = json.loads(raw)
        if not isinstance(result, dict):
            raise ValueError
        if result.get("result") in ("OFFLINE", "UNVERIFIED", "DNS") and set(result) == {"result"}:
            return result
        if (set(result) != {"result", "ip", "hostname", "mullvad"}
                or result["result"] != "OBSERVED" or type(result["mullvad"]) is not bool
                or public_ipv4(result["ip"]) != result["ip"]):
            raise ValueError
        name = result["hostname"]
        if (not isinstance(name, str) or len(name) > 253 or any(
                c not in "abcdefghijklmnopqrstuvwxyz0123456789.-" for c in name)
                or result["mullvad"] and not name):
            raise ValueError
        return result
    except (ValueError, KeyError, TypeError, UnicodeError):
        return {"result": "UNVERIFIED"}


def _block(record):
    try:
        return gate.set_mode(record, "offline")
    except (StateError, NativeError, OSError, ValueError):
        # Recovery may only deny. If even that fails, remove the gateway's
        # interception/worker permissions before propagating the error.
        try:
            return gate.set_mode(record, "offline", recover=True)
        except (StateError, NativeError, OSError, ValueError):
            owner = gateway._read(gateway.GATEWAY_RECORD, gateway.GatewayRecord)
            if owner is not None:
                gateway._block_box(owner, load_tunnel(), record)
            raise StateError("Cannot verify local gate; gateway path blocked") from None


def _other_active(box):
    owner = gateway._read(gateway.GATEWAY_RECORD, gateway.GatewayRecord)
    if owner is None:
        return []
    result = []
    for record in gateway._boxes(owner):
        if record.id == box.id or not record.ready or record.gate_mode != "online":
            continue
        other = management.load_box(record.id)
        if other.relay_endpoint != record.endpoint:
            _block(record)
            raise StateError("Another active runtime has an invalid relay assignment")
        try:
            gate.verify(record)
        except (StateError, NativeError, OSError, ValueError):
            _block(record)
            raise StateError("Another active runtime has invalid network enforcement") from None
        saved = observation(other)
        if saved is None or saved.state != "ONLINE" or not _matches(other, saved.hostname):
            _block(record)
            raise StateError("Another enabled path has no valid exit observation")
        result.append((other, record, saved))
    return result


def _finish(box, record, result, *, previously_online, enable):
    """Publish observation and enable only a verified, non-colliding exit."""
    kind = result["result"]
    if kind != "OBSERVED":
        _block(record)
        return _save(box, "OFFLINE" if kind in ("OFFLINE", "DNS") else "UNVERIFIED",
                     {"OFFLINE": "TRANSPORT", "DNS": "RESOLVER"}.get(kind, "CHECK_FAILED"))
    wrong = not result["mullvad"] or not _matches(box, result["hostname"])
    collisions = []
    for other, active, observed in _other_active(box):
        same_ip = observed is not None and observed.address == result["ip"]
        same_exit = bool(result["hostname"]) and _matches(other, result["hostname"])
        if same_ip or same_exit:
            collisions.append((other, active))
    if wrong or collisions:
        _block(record)
        audit.blocked(box.id, "WRONG_EXIT" if wrong else "DUPLICATE")
        # New activation cannot evict an existing verified correct exit. A
        # later detected mismatch/collision on an already enabled path can.
        if previously_online:
            for other, active in collisions:
                _block(active)
                _save(other, "UNVERIFIED", "DUPLICATE")
                audit.blocked(other.id, "DUPLICATE")
        return _save(box, "UNVERIFIED", "WRONG_EXIT" if wrong else "DUPLICATE", result)
    saved = _save(box, "ONLINE", "VERIFIED", result)
    if enable:
        gate.set_mode(record, "online")
    return saved


def activate(box, *, allow_rebuild=True):
    """Caller holds global mutation lock and excludes ordinary workload starts.

    Always use the persisted assignment; no live catalog or host DNS lookup.
    Returns the actual observation before the ordinary shell can start.
    """
    if os.geteuid() != 0:
        raise StateError("Network activation requires root")
    from .agy_binary import require_clear
    require_clear()
    from .transfer import excluded as transfer_excluded
    if transfer_excluded(box.id):
        raise StateError("Conversation transfer incomplete; run copy --recover")
    from .lifecycle import require_available
    require_available(box.id)
    if not box.relay_endpoint:
        raise StateError("Select a published relay explicitly before network activation")
    Assignment(box.relay, box.relay_hostname, box.relay_endpoint)
    previous = _runtime(box.id)
    was_online = previous is not None and previous.gate_mode == "online"
    network = gateway.Network(load_tunnel())
    record = network.prepare(box.id, box.relay_endpoint, allow_rebuild=allow_rebuild)
    owner = gateway._read(gateway.GATEWAY_RECORD, gateway.GatewayRecord)
    if not transport.independent(owner):
        _block(record)
        return _save(box, "OFFLINE", "DESKTOP_TRANSPORT")
    try:
        upstream = resolver.load_upstream()
        worker = resolver.start(record, upstream)
    except resolver.ResolverError as error:
        _block(record)
        return _save(box, "OFFLINE", error.detail)
    except (NativeError, OSError, StateError):
        _block(record)
        return _save(box, "OFFLINE", "RESOLVER_START")
    try:
        record = gate.set_mode(record, "probe", worker.uid, upstream.addresses)
        try:
            result = _trusted_probe(record, worker)
        except (NativeError, OSError):
            result = {"result": "UNVERIFIED"}
        # Only an actual failed direct probe (or unavailable direct route in
        # refresh) justifies the narrowly scoped vendor exception.
        if result["result"] != "OBSERVED" and transport.retry_possible(owner):
            transport.refresh(owner, network.tunnel, allow_exception=True)
            if transport.independent(owner):
                try:
                    result = _trusted_probe(record, worker)
                except (NativeError, OSError):
                    result = {"result": "UNVERIFIED"}
        if not transport.independent(owner):
            _block(record)
            return _save(box, "OFFLINE", "DESKTOP_TRANSPORT")
        return _finish(box, record, result, previously_online=was_online, enable=True)
    except BaseException:
        _block(_runtime(box.id) or record)
        raise


def _failed_layer(record, owner):
    if not transport.independent(owner):
        return "DESKTOP_TRANSPORT"
    try:
        worker = load_worker(record.id)
        if ((worker.uid, worker.gid) != (record.uid, record.gid)
                or not gateway._owned_unit(record)
                or gateway._unit_info(record.link).get("ActiveState") != "active"):
            return "PROXY"
    except (StateError, NativeError, OSError, ValueError):
        return "PROXY"
    try:
        worker = load_worker(record.id, resolver=True)
        resolver.verify_process(record, worker)
    except resolver.ResolverError as error:
        return error.detail
    except (StateError, NativeError, OSError, ValueError):
        return "RESOLVER_START"
    return None


def diagnose(box, *, probe=True):
    """Check only an already enabled path; never enable a disabled one."""
    record = _runtime(box.id)
    if record is None:
        return None
    if record.endpoint != box.relay_endpoint:
        _block(record)
        raise StateError("Runtime relay differs from canonical assignment")
    try:
        owner = gateway.verify_enforcement(load_tunnel())
        gate.verify(record)
        if not record.ready or record.gate_mode != "online":
            return None
        failure = _failed_layer(record, owner)
        if failure is not None:
            _block(record)
            return _save(box, "OFFLINE", failure)
        if not probe:
            return None
        try:
            from .execution import diagnostic_probe_locked
            result = diagnostic_probe_locked(box, record)
        except (NativeError, OSError):
            result = {"result": "UNVERIFIED"}
        return _finish(box, record, result, previously_online=True, enable=False)
    except BaseException:
        _block(_runtime(box.id) or record)
        raise


def block_for_stop(record):
    """Block an intact runtime, or verify its already disconnected teardown state."""
    if not record.ready:
        owner = gateway._read(gateway.GATEWAY_RECORD, gateway.GatewayRecord)
        if owner is None or owner.token != record.token:
            raise StateError("Missing or mismatched gateway ownership")
        gateway._owned_namespace(gateway.GATEWAY, owner)
        link = record.link
        namespace = gateway._owned_namespace(link.namespace, record, missing=True)
        if (not gateway._owned_link(gateway.GATEWAY, link.interface, record.alias)
                and (not namespace or set(gateway._links(link.namespace)) == {"lo"})):
            # The normal teardown has already detached the only external link.
            # Reapply the gateway denial before touching any remaining services.
            gateway._block_box(owner, load_tunnel(), record)
            return
    _block(record)


def stop_box(box_id):
    """Caller has blocked the path and verified workload quiescence under the lock."""
    record = _runtime(box_id)
    if record is not None:
        gateway.Network(load_tunnel()).stop_box(box_id)
    elif os.path.lexists("/run/netns/agy-box-cli-" + validate_box_id(box_id)):
        raise StateError("Unrecorded box network namespace; refusing cleanup")
    # Recover a crash after the final box record was removed but before
    # gateway teardown. A gateway serving any other box must survive.
    owner = gateway._read(gateway.GATEWAY_RECORD, gateway.GatewayRecord)
    if owner is not None and not gateway._boxes(owner):
        gateway.Network(load_tunnel()).stop()


def verified_gateway():
    owner = gateway._read(gateway.GATEWAY_RECORD, gateway.GatewayRecord)
    if owner is not None:
        gateway._verify_gateway(owner)
    return owner


def status(box, *, fresh=None, check_gateway=verified_gateway):
    """Report current enforcement separately from the last exit observation."""
    if not box.relay_endpoint:
        return ("STOPPED", "UNVERIFIED", "-", "-", "-", "no", "UNASSIGNED")
    record = _runtime(box.id)
    old = observation(box)
    runtime = "STOPPED" if record is None else ("READY" if record.ready else "ERROR")
    enabled = False
    state = "UNVERIFIED"
    detail = "STOPPED" if record is None else (old.detail if old else "CHECK_FAILED")
    if record is not None:
        try:
            owner = check_gateway()
            if owner is None or record.endpoint != box.relay_endpoint or not record.ready:
                raise StateError("Invalid owned network runtime")
            gate.verify(record)
            enabled = record.gate_mode == "online"
            failure = _failed_layer(record, owner) if enabled else None
            if failure is not None:
                state, detail = "OFFLINE", failure
            elif old is not None and old.state == "OFFLINE":
                state = "OFFLINE"
            elif enabled and old is not None and fresh == old and old.state == "ONLINE":
                state = "ONLINE"
        except (StateError, NativeError, OSError, ValueError):
            runtime, state, enabled, detail = "ERROR", "UNVERIFIED", False, "ENFORCEMENT"
    return (runtime, state, old.address if old and old.address else "-",
            str(old.checked_at) if old else "-", str(old.observed_at) if old and old.observed_at else "-",
            "yes" if enabled else "no", detail)
