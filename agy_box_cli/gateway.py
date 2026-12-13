"""Owned host-born WireGuard and isolated transparent TCP gateway.

Internal root operations only; P04/P05 will attach the verified activation and
execution paths. No public command permits arbitrary network or process launch.
"""

from contextlib import contextmanager
from dataclasses import dataclass, replace
import fcntl
import hashlib
import ipaddress as ip
import json
import os
import secrets
import re
import stat

from .config import (RUNTIME_DIR, MAX_CONFIG_BYTES, ConfigError, encode_record,
                     parse_record, validate_box_id, positive_id)
from .native import NativeError, Tool, run_tool
from .network_policy import (TABLE, WG, Link, allocate_slot, host_prefixes,
                             proxy_address, redsocks_config, ruleset)
from .proxy_identity import Worker, reserve_worker, verify_worker
from .state import (StateError, atomic_write, mutation_lock, open_trusted_directory,
                    read_private_file, remove_private_file)
from .wireguard import load_tunnel
from . import transport

GATEWAY = "agy-box-cli-gw"
GATEWAY_RECORD = "net-gateway.toml"
NETNS_DIR = "/run/netns"
_NS_GET_NSTYPE = 0xb703
_CLONE_NEWNET = 0x40000000


@dataclass(frozen=True)
class GatewayRecord:
    token: str
    device: int
    inode: int
    ready: bool
    policy_digest: str = ""

    def __post_init__(self):
        validate_box_id(self.token)
        if (type(self.device) is not int or type(self.inode) is not int
                or min(self.device, self.inode) < 0 or type(self.ready) is not bool
                or self.ready and not self.inode):
            raise ConfigError("Invalid gateway ownership record")
        if not isinstance(self.policy_digest, str) or (self.policy_digest and
                re.fullmatch(r"[0-9a-f]{64}", self.policy_digest) is None):
            raise ConfigError("Invalid gateway policy digest")

    @property
    def alias(self):
        return "agy-box-cli:" + self.token


@dataclass(frozen=True)
class BoxNetwork:
    id: str
    token: str
    slot: int
    uid: int
    gid: int
    endpoint: str
    device: int = 0
    inode: int = 0
    ready: bool = False
    gate_mode: str = "offline"
    gate_digest: str = ""

    def __post_init__(self):
        self.link
        validate_box_id(self.token)
        positive_id(self.gid)
        if (type(self.device) is not int or type(self.inode) is not int
                or min(self.device, self.inode) < 0 or type(self.ready) is not bool
                or self.ready and not self.inode):
            raise ConfigError("Invalid box-network ownership record")
        if (self.gate_mode not in ("offline", "probe", "online") or not isinstance(self.gate_digest, str)
                or self.gate_digest and re.fullmatch(r"[0-9a-f]{64}", self.gate_digest) is None):
            raise ConfigError("Invalid box network gate record")

    @property
    def link(self):
        return Link(self.id, self.slot, self.uid, self.endpoint)

    @property
    def filename(self):
        return "net-box-" + self.id + ".toml"

    @property
    def alias(self):
        return "agy-box-cli:" + self.token + ":" + self.id

    @property
    def credential(self):
        return RUNTIME_DIR + "/net-proxy-" + self.id + ".conf"

    @property
    def description(self):
        return "agy-box-cli proxy " + self.token + " " + self.id


def _ip(*args):
    return run_tool(Tool.IP, args)


def _ns(name, tool, *args, input_data=None):
    if tool not in (Tool.WG, Tool.NFT, Tool.SYSCTL, Tool.SS):
        raise StateError("Unsupported gateway native command")
    return run_tool(Tool.IP, ("netns", "exec", name, tool.value, *args), input_data=input_data)


def _read(filename, kind):
    with open_trusted_directory(RUNTIME_DIR) as fd:
        try:
            return parse_record(read_private_file(fd, filename, MAX_CONFIG_BYTES), kind)
        except FileNotFoundError:
            return None


def _write(filename, record):
    with open_trusted_directory(RUNTIME_DIR) as fd:
        atomic_write(fd, filename, encode_record(record))


def _remove(filename, *, optional=False):
    with open_trusted_directory(RUNTIME_DIR) as fd:
        try:
            remove_private_file(fd, filename)
        except FileNotFoundError:
            if not optional:
                raise


def _namespace_identity(name):
    try:
        fd = os.open(NETNS_DIR + "/" + name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        return None
    try:
        info = os.fstat(fd)
        if (info.st_uid != 0 or not stat.S_ISREG(info.st_mode)
                or fcntl.ioctl(fd, _NS_GET_NSTYPE) != _CLONE_NEWNET):
            raise StateError("Unexpected network namespace handle")
        if info.st_ino == os.stat("/proc/self/ns/net").st_ino:
            raise StateError("Refusing to operate on the initial network namespace")
        return info.st_dev, info.st_ino
    finally:
        os.close(fd)


def _owned_namespace(name, record, *, missing=False):
    actual = _namespace_identity(name)
    if actual is None and missing:
        return False
    if actual is None or not record.inode or actual != (record.device, record.inode):
        raise StateError("Network namespace ownership is unverified; manual root recovery required")
    return True


def _links(name=None):
    args = ("-j", "link", "show") if name is None else ("-n", name, "-j", "link", "show")
    result = json.loads(_ip(*args))
    if not isinstance(result, list):
        raise StateError("Cannot inspect native links")
    return {entry["ifname"]: entry for entry in result}


def _owned_link(name, interface, alias):
    entry = _links(name).get(interface)
    if entry is None:
        return False
    if entry.get("ifalias") != alias:
        raise StateError("Network interface ownership is unverified")
    return True


def _pids(name):
    return _ip("netns", "pids", name).strip()


def _boxes(gateway):
    with open_trusted_directory(RUNTIME_DIR) as directory:
        names = sorted(n for n in os.listdir(directory) if n.startswith("net-box-") and n.endswith(".toml"))
    records = []
    for name in names:
        record = _read(name, BoxNetwork)
        if record is None or record.filename != name or record.token != gateway.token:
            raise StateError("Unexpected box-network ownership record")
        records.append(record)
    return records


def _host_networks():
    return host_prefixes(_ip("-j", "-4", "address", "show"),
                         _ip("-j", "-4", "route", "show", "table", "all"))


def _policy_digest():
    # Stateless nft output excludes changing packet/byte counters.
    entries = json.loads(_ns(GATEWAY, Tool.NFT, "-s", "-j", "list", "table", "inet", TABLE))["nftables"]
    if not any(item.get("table", {}).get("name") == TABLE for item in entries):
        raise StateError("Missing gateway policy")
    return hashlib.sha256(json.dumps(
        [item for item in entries if "metainfo" not in item],
        sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _apply_policy(gateway, tunnel, records):
    _owned_namespace(GATEWAY, gateway)
    # This namespace is exclusively owned by the manager. Do not touch host
    # rules or other tables. An atomic replace preserves default-deny on error.
    tables = json.loads(_ns(GATEWAY, Tool.NFT, "-j", "list", "tables"))
    existing = any(entry.get("table", {}).get("family") == "inet"
                   and entry.get("table", {}).get("name") == TABLE
                   for entry in tables["nftables"])
    policy = ruleset(tunnel.ipv4.ip, [r.link for r in records], _host_networks(), replace=existing)
    _ns(GATEWAY, Tool.NFT, "-f", "-", input_data=policy)
    current = _read(GATEWAY_RECORD, GatewayRecord)
    if current is None or (current.token, current.device, current.inode) != (
            gateway.token, gateway.device, gateway.inode):
        raise StateError("Gateway ownership changed during policy installation")
    updated = replace(current, policy_digest=_policy_digest())
    _write(GATEWAY_RECORD, updated)
    return updated


def _verify_gateway(record):
    if not record.ready:
        raise StateError("Gateway creation is incomplete; tear down before retrying")
    _owned_namespace(GATEWAY, record)
    if not _owned_link(GATEWAY, WG, record.alias):
        raise StateError("Gateway WireGuard interface is missing")
    if _ns(GATEWAY, Tool.SYSCTL, "-n", "net.ipv4.ip_forward").strip() != b"0":
        raise StateError("Gateway IP forwarding is enabled")
    # Refuse unexpected links in the gateway; never silently adopt a physical link.
    boxes = _boxes(record)
    links = _links(GATEWAY)
    expected = {"lo", WG, *(box.link.interface for box in boxes)}
    if set(links) - expected:
        raise StateError("Unexpected interface in the managed gateway")
    for box in boxes:
        if box.ready and links.get(box.link.interface, {}).get("ifalias") != box.alias:
            raise StateError("Missing or unexpected owned gateway link")
    if not record.policy_digest or _policy_digest() != record.policy_digest:
        raise StateError("Gateway firewall differs from enforced policy")
    transport.verify(record)
    if _ip("-n", GATEWAY, "-4", "route", "show", "default").strip():
        raise StateError("Unexpected gateway default route")
    return record


def verify_enforcement(tunnel):
    """Refuse invalid shared enforcement and deny owned box paths.

    Administrative recovery is explicit; never silently enable a path whose
    firewall/namespace was changed behind the manager's back.
    """
    owner = _read(GATEWAY_RECORD, GatewayRecord)
    if owner is None:
        raise StateError("Missing gateway ownership record")
    try:
        return _verify_gateway(owner)
    except (StateError, NativeError, OSError, ValueError):
        from .gate import set_mode
        records = _boxes(owner)
        unblocked = []
        for record in records:
            try:
                set_mode(record, "offline", recover=True)
            except (StateError, NativeError, OSError, ValueError):
                unblocked.append(record)
        # Reinstall the restrictive shared policy only in a verified owned
        # namespace. A path whose local gate cannot be verified stays blocked
        # at the gateway until teardown.
        _owned_namespace(GATEWAY, owner)
        _apply_policy(owner, tunnel, [record for record in records
                                      if record.ready and record not in unblocked])
        for record in unblocked:
            _write(record.filename, replace(record, ready=False))
        raise StateError("Invalid gateway enforcement; owned box paths blocked") from None


def _create_gateway(tunnel):
    existing = _read(GATEWAY_RECORD, GatewayRecord)
    if existing is not None:
        return verify_enforcement(tunnel)
    if _namespace_identity(GATEWAY) is not None or WG in _links():
        raise StateError("Unexpected gateway namespace or WireGuard link collision")
    record = GatewayRecord(secrets.token_hex(8), 0, 0, False)
    _write(GATEWAY_RECORD, record)
    _ip("netns", "add", GATEWAY)
    device, inode = _namespace_identity(GATEWAY)
    record = replace(record, device=device, inode=inode)
    _write(GATEWAY_RECORD, record)
    # No interface is brought up until the default-deny policy exists.
    _ns(GATEWAY, Tool.SYSCTL, "-q", "-w", "net.ipv4.ip_forward=0")
    record = _apply_policy(record, tunnel, [])
    _ip("-n", GATEWAY, "link", "set", "lo", "up")
    # WireGuard's encrypted UDP socket remains in the creation namespace.
    _ip("link", "add", "name", WG, "type", "wireguard")
    _ip("link", "set", "dev", WG, "alias", record.alias)
    _ip("link", "set", "dev", WG, "netns", GATEWAY)
    # Reserve the actual kernel UDP socket before selecting a transport guard.
    # A peerless interface under the default-deny gateway cannot send tunnel
    # packets, even if the eventual imported peer has a keepalive configured.
    for address in tunnel.addresses:
        _ip("-n", GATEWAY, "address", "add", str(address), "dev", WG)
    _ip("-n", GATEWAY, "link", "set", "dev", WG, "mtu", str(tunnel.mtu), "up")
    outer = transport.create(record, tunnel)
    _ns(GATEWAY, Tool.WG, "setconf", WG, "/dev/stdin",
        input_data=tunnel.native_config(listen_port=outer.port, fwmark=outer.mark))
    record = replace(record, ready=True)
    _write(GATEWAY_RECORD, record)
    return _verify_gateway(record)


def _unit_info(link):
    raw = run_tool(Tool.SYSTEMCTL, ("show", link.unit,
                                    "--property=LoadState,ActiveState,MainPID,Description,User,NetworkNamespacePath,Transient"),
                   allow_missing_unit=True)
    info = dict(line.split("=", 1) for line in raw.decode().splitlines() if "=" in line)
    if "LoadState" not in info:
        raise StateError("Cannot determine proxy service load state")
    return info


def _owned_unit(record):
    info = _unit_info(record.link)
    if info.get("LoadState") == "not-found":
        return False
    if (info.get("Transient") != "yes" or info.get("Description") != record.description
            or info.get("User") != str(record.uid)
            or info.get("NetworkNamespacePath") != NETNS_DIR + "/" + GATEWAY):
        raise StateError("Unexpected proxy service ownership")
    return True


def _start_worker(record):
    link = record.link
    verify_worker(Worker(record.id, record.uid, record.gid))
    with open_trusted_directory(RUNTIME_DIR) as fd:
        atomic_write(fd, os.path.basename(record.credential), redsocks_config(link))
    run_tool(Tool.REDSOCKS, ("-t", "-c", record.credential))
    run_tool(Tool.SYSTEMD_RUN, (
        "--quiet", "--unit=" + link.unit, "--description=" + record.description,
        "--service-type=exec", "--uid=" + str(record.uid), "--gid=" + str(record.gid),
        "--property=NetworkNamespacePath=" + NETNS_DIR + "/" + GATEWAY,
        "--property=LoadCredential=redsocks.conf:" + record.credential,
        "--property=NoNewPrivileges=yes", "--property=CapabilityBoundingSet=",
        "--property=RestrictAddressFamilies=AF_INET AF_UNIX",
        "--property=ProtectSystem=strict", "--property=ProtectHome=yes",
        "--property=PrivateTmp=yes", "--property=Restart=no",
        "--property=KillMode=control-group", "--property=TimeoutStopSec=5s",
        Tool.REDSOCKS.value, "-c", "/run/credentials/" + link.unit + "/redsocks.conf",
    ), timeout=30)
    if not _owned_unit(record):
        raise StateError("Proxy service failed to start")
    info = _unit_info(link)
    if info.get("ActiveState") != "active" or int(info.get("MainPID", "0")) <= 0:
        raise StateError("Proxy service is not active")


def _block_box(gateway, tunnel, record):
    # Disable affected ingress and egress before stopping any service. Healthy
    # workers retain their rules and existing flows.
    updated = replace(record, ready=False)
    _apply_policy(gateway, tunnel, [r for r in _boxes(gateway) if r.ready and r.id != record.id])
    _write(updated.filename, updated)
    return updated


def _stop_box(gateway, tunnel, record):
    record = _block_box(gateway, tunnel, record)
    link = record.link
    if _owned_unit(record):
        run_tool(Tool.SYSTEMCTL, ("stop", link.unit), timeout=30)
        if _owned_unit(record) and _unit_info(link).get("ActiveState") == "failed":
            run_tool(Tool.SYSTEMCTL, ("reset-failed", link.unit))
    exists = _owned_namespace(link.namespace, record, missing=True)
    from .resolver import stop as stop_resolver
    stop_resolver(record)
    if exists and _pids(link.namespace):
        raise StateError("Box network is blocked but still has processes; stop them before teardown")
    if _owned_link(GATEWAY, link.interface, record.alias):
        _ip("-n", GATEWAY, "link", "delete", "dev", link.interface)
    if exists:
        _ip("netns", "delete", link.namespace)
    # A missing route is acceptable after a fault; never delete another
    # endpoint or broad route.
    routes = json.loads(_ip("-n", GATEWAY, "-j", "-4", "route", "show", "exact", link.endpoint + "/32"))
    if routes:
        if len(routes) != 1 or routes[0].get("dev") != WG:
            raise StateError("Unexpected proxy route; refusing cleanup")
        _ip("-n", GATEWAY, "route", "delete", link.endpoint + "/32", "dev", WG)
    _remove(os.path.basename(record.credential), optional=True)
    _remove(record.filename)


def _start_box(gateway, tunnel, box_id, endpoint):
    validate_box_id(box_id)
    address = proxy_address(endpoint)
    if not tunnel.supports_proxy(address):
        raise ConfigError("SOCKS5 endpoint is not covered by the imported WireGuard peer")
    records = _boxes(gateway)
    if any(record.id == box_id for record in records):
        raise StateError("Box network already exists; stop it before reconfiguration")
    if any(record.endpoint == str(address) for record in records):
        raise StateError("SOCKS5 endpoint already assigned to a managed box network")
    if any(not record.ready for record in records):
        raise StateError("Recover incomplete network ownership before starting a new box")
    worker = reserve_worker(box_id)
    slot = allocate_slot([record.link for record in records])
    record = BoxNetwork(box_id, gateway.token, slot, worker.uid, worker.gid, str(address))
    link = record.link
    if (_namespace_identity(link.namespace) is not None
            or link.interface in _links(GATEWAY) or link.peer in _links(GATEWAY)
            or _unit_info(link).get("LoadState") != "not-found"):
        raise StateError("Unexpected box network resource collision")
    _write(record.filename, record)
    _ip("netns", "add", link.namespace)
    device, inode = _namespace_identity(link.namespace)
    record = replace(record, device=device, inode=inode)
    _write(record.filename, record)
    # Both ends are created down, inside the already default-deny gateway.
    _ip("-n", GATEWAY, "link", "add", "name", link.interface,
        "type", "veth", "peer", "name", link.peer)
    _ip("-n", GATEWAY, "link", "set", "dev", link.interface, "alias", record.alias)
    _ip("-n", GATEWAY, "link", "set", "dev", link.peer, "alias", record.alias)
    _ip("-n", GATEWAY, "link", "set", "dev", link.peer, "netns", link.namespace)
    _ip("-n", GATEWAY, "address", "add", link.gateway + "/30", "dev", link.interface)
    _ip("-n", link.namespace, "address", "add", link.client + "/30", "dev", link.peer)
    from .gate import set_mode
    record = set_mode(record, "offline", initialize=True)
    _ip("-n", GATEWAY, "route", "add", link.endpoint + "/32", "dev", WG,
        "src", str(tunnel.ipv4.ip))
    # Do not add a default route or ordinary forwarding to the gateway.
    _ip("-n", GATEWAY, "link", "set", "dev", link.interface, "mtu", str(tunnel.mtu), "up")
    _start_worker(record)
    _apply_policy(gateway, tunnel, [*records, record])
    _ip("-n", link.namespace, "link", "set", "lo", "up")
    _ip("-n", link.namespace, "link", "set", "dev", link.peer, "mtu", str(tunnel.mtu), "up")
    _ip("-n", link.namespace, "route", "add", "default", "via", link.gateway, "dev", link.peer)
    record = replace(record, ready=True)
    _write(record.filename, record)
    return record


def _stop_gateway(gateway, tunnel):
    if _owned_namespace(GATEWAY, gateway, missing=True):
        # First deny all box traffic atomically; stop only our own workers.
        _apply_policy(gateway, tunnel, [])
        records = [replace(record, ready=False) for record in _boxes(gateway)]
        for record in records:
            _write(record.filename, record)
        for record in records:
            _stop_box(gateway, tunnel, record)
        if _pids(GATEWAY):
            raise StateError("Gateway still has processes; refusing namespace deletion")
        transport.revoke(gateway)
        if _owned_link(GATEWAY, WG, gateway.alias):
            _ip("-n", GATEWAY, "link", "delete", "dev", WG)
        if set(_links(GATEWAY)) != {"lo"}:
            raise StateError("Unexpected gateway links; refusing namespace deletion")
        _ip("netns", "delete", GATEWAY)
    elif _boxes(gateway):
        raise StateError("Gateway missing while box ownership records remain; manual recovery required")
    # A failed move can leave a down, unconfigured host-born link.
    if _owned_link(None, WG, gateway.alias):
        _ip("link", "delete", "dev", WG)
    transport.remove(gateway)
    _remove(GATEWAY_RECORD)


@contextmanager
def network_transaction():
    """Root-only internal lifecycle API; serialized across all mutations."""
    if os.geteuid() != 0:
        raise StateError("Network management requires root")
    with mutation_lock():
        yield Network(load_tunnel())


class Network:
    """Use only inside network_transaction (or a caller already holding the lock)."""
    def __init__(self, tunnel):
        self.tunnel = tunnel

    def start_box(self, box_id, endpoint):
        gateway = _create_gateway(self.tunnel)
        try:
            return _start_box(gateway, self.tunnel, box_id, endpoint)
        except BaseException:
            record = _read("net-box-" + validate_box_id(box_id) + ".toml", BoxNetwork)
            # If setup reached publication, leave a recoverable record and
            # block this box immediately; do not disturb other paths.
            if record is not None and not record.ready and record.token == gateway.token:
                _block_box(gateway, self.tunnel, record)
            raise

    def prepare(self, box_id, endpoint, *, allow_rebuild=True):
        """Refresh owned infrastructure without a provider lookup. Never enable the gate."""
        from .gate import set_mode, verify
        validate_box_id(box_id)
        gateway = _create_gateway(self.tunnel)
        transport.refresh(gateway, self.tunnel)
        record = _read("net-box-" + box_id + ".toml", BoxNetwork)
        if record is None:
            if not allow_rebuild:
                raise StateError("Missing namespace for existing workloads; stop before recovery")
            return self.start_box(box_id, endpoint)
        if record.endpoint != endpoint or record.token != gateway.token:
            raise StateError("Runtime relay differs from canonical assignment; stop before reconfiguration")
        if not record.ready:
            if not allow_rebuild:
                raise StateError("Incomplete network with existing workloads; stop before recovery")
            self.stop_box(box_id)
            return self.start_box(box_id, endpoint)
        _owned_namespace(record.link.namespace, record)
        try:
            verify(record)
        except (StateError, NativeError, OSError, ValueError):
            try:
                set_mode(record, "offline", recover=True)
            except (StateError, NativeError, OSError, ValueError):
                _block_box(gateway, self.tunnel, record)
            raise StateError("Invalid box network enforcement; external traffic blocked") from None
        record = set_mode(record, "offline")
        if not _owned_unit(record) or _unit_info(record.link).get("ActiveState") != "active":
            if not allow_rebuild:
                # Existing workloads retain their namespace; trusted check
                # will fail closed until explicit recovery is possible.
                return record
            self.stop_box(box_id)
            return self.start_box(box_id, endpoint)
        if not _owned_link(GATEWAY, record.link.interface, record.alias):
            raise StateError("Missing owned gateway link")
        if not self.tunnel.supports_proxy(proxy_address(endpoint)):
            raise StateError("Imported WireGuard peer no longer covers the selected endpoint")
        _ip("-n", GATEWAY, "link", "set", "dev", WG, "up")
        _ip("-n", GATEWAY, "route", "replace", endpoint + "/32", "dev", WG,
            "src", str(self.tunnel.ipv4.ip))
        _apply_policy(gateway, self.tunnel, [r for r in _boxes(gateway) if r.ready])
        return record

    def stop_box(self, box_id):
        gateway = _read(GATEWAY_RECORD, GatewayRecord)
        record = _read("net-box-" + validate_box_id(box_id) + ".toml", BoxNetwork)
        if record is None:
            return
        if gateway is None or record.token != gateway.token:
            raise StateError("Missing or mismatched gateway ownership")
        _owned_namespace(GATEWAY, gateway)
        _stop_box(gateway, self.tunnel, record)

    def stop(self):
        gateway = _read(GATEWAY_RECORD, GatewayRecord)
        if gateway is not None:
            _stop_gateway(gateway, self.tunnel)
