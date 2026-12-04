"""Host-born encrypted WireGuard transport; scoped Mullvad interoperability.

The vendor table and policy-routing rules are read only. The manager owns one
host table, one native WG socket mark and port, and its own conntrack tuples.
All mutations run under the existing global management lock.
"""

from dataclasses import dataclass, replace
import hashlib
import ipaddress as ip
import json
import re
import secrets

from .config import ConfigError, validate_box_id
from .native import NativeError, Tool, run_tool
from .network_policy import WG
from .state import StateError
from .wireguard import _endpoint

TABLE = "agy_box_transport"
RECORD = "net-transport.toml"
VENDOR = "mullvad"
# Linux conntrack attaches at -200; this is a kernel hook constraint,
# not a hardcoded Mullvad chain priority.
CONNTRACK_PRIORITY = -200
DEVICE = re.compile(r"[A-Za-z0-9_.:-]{1,15}")
MAX_MARK = 0xffffffff


@dataclass(frozen=True)
class Vendor:
    routing_mark: int
    connection_mark: int
    priority: int


@dataclass(frozen=True)
class Route:
    device: str
    source: str


@dataclass(frozen=True)
class Transport:
    token: str
    endpoint: str
    port: int
    private_mark: int
    mark: int
    connection_mark: int = 0
    priority: int = -199
    device: str = ""
    source: str = ""
    mode: str = "BLOCKED"
    digest: str = ""

    def __post_init__(self):
        validate_box_id(self.token)
        if _endpoint(self.endpoint) != self.endpoint:
            raise ConfigError("Invalid transport peer")
        if type(self.port) is not int or not 1024 <= self.port <= 65535:
            raise ConfigError("Invalid WireGuard source port")
        for value in (self.private_mark, self.mark, self.connection_mark):
            if type(value) is not int or not 0 <= value <= MAX_MARK:
                raise ConfigError("Invalid transport mark")
        if not self.private_mark or not self.mark:
            raise ConfigError("Unmarked manager transport")
        if type(self.priority) is not int or not CONNTRACK_PRIORITY < self.priority < 0:
            raise ConfigError("Transport hook must run after conntrack")
        if self.mode not in ("DIRECT", "EXCLUDED", "BLOCKED"):
            raise ConfigError("Invalid transport state")
        if self.mode == "BLOCKED":
            if self.source or self.device or self.connection_mark:
                raise ConfigError("Blocked transport cannot have an exception")
        else:
            if not isinstance(self.device, str) or not DEVICE.fullmatch(self.device):
                raise ConfigError("Invalid transport output interface")
            if ip.ip_address(self.source).version != peer(self.endpoint)[0].version:
                raise ConfigError("Transport source address family mismatch")
        if (self.mode == "EXCLUDED") != bool(self.connection_mark):
            raise ConfigError("Invalid transport exception mark")
        if self.mode != "EXCLUDED" and self.mark != self.private_mark:
            raise ConfigError("Unexpected routing mark")
        if not isinstance(self.digest, str) or self.digest and not re.fullmatch(r"[a-f0-9]{64}", self.digest):
            raise ConfigError("Invalid transport policy digest")

    @property
    def owner(self):
        return "agy-box-cli encrypted transport " + self.token


def peer(endpoint):
    address, port = endpoint.rsplit(":", 1)
    return ip.ip_address(address.strip("[]")), int(port)


def _entries(table):
    entries = json.loads(run_tool(Tool.NFT, ("-j", "list", "tables")))["nftables"]
    if not any(item.get("table", {}).get("family") == "inet" and
               item.get("table", {}).get("name") == table for item in entries):
        return None
    data = json.loads(run_tool(Tool.NFT, ("-s", "-j", "list", "table", "inet", table)))["nftables"]
    return [item for item in data if "metainfo" not in item]


def _mark(expr, kind):
    obj = expr.get("mangle", {})
    if obj.get("key") != {kind: {"key": "mark"}}:
        return None
    value = obj.get("value")
    return value if type(value) is int and 0 < value <= MAX_MARK else None


def _accepts_mark(rule, mark):
    expr = [e for e in rule.get("expr", []) if "counter" not in e]
    return expr == [{"match": {"op": "==", "left": {"ct": {"key": "mark"}}, "right": mark}},
                    {"accept": None}]


def discover(entries):
    """Recognize only the documented split-tunnel mark contract.

    Derive both marks from installed setters, require unconditional ct-mark
    accepts in base input/output chains, and derive the priority from hooks.
    An unknown policy is not permission to guess a mark or modify its rules.
    """
    if entries is None:
        return None
    chains = {e["chain"]["name"]: e["chain"] for e in entries if "chain" in e}
    rules = [e["rule"] for e in entries if "rule" in e]
    outs = [c for c in chains.values() if c.get("hook") == "output" and c.get("type") == "filter"]
    ins = [c for c in chains.values() if c.get("hook") == "input" and c.get("type") == "filter"]
    pairs = set()
    for rule in rules:
        chain = chains.get(rule.get("chain"), {})
        if chain.get("hook") != "output" or chain.get("type") != "route":
            continue
        expressions = rule.get("expr", [])
        ct = [_mark(e, "ct") for e in expressions]
        meta = [_mark(e, "meta") for e in expressions]
        ct = [v for v in ct if v is not None]
        meta = [v for v in meta if v is not None]
        if len(ct) == len(meta) == 1 and any("match" in e for e in expressions):
            pairs.add((meta[0], ct[0]))
    if len(pairs) != 1 or len(outs) != 1 or len(ins) != 1:
        raise StateError("Unrecognized desktop Mullvad split-tunnel policy")
    mark, connection = pairs.pop()
    for chain in outs + ins:
        if not any(r.get("chain") == chain["name"] and _accepts_mark(r, connection) for r in rules):
            raise StateError("Desktop Mullvad mark acceptance not verified")
    # We never need to reroute after OUTPUT: WG's socket is marked before
    # route lookup. Mark conntrack before the earliest vendor output chain.
    hooks = [c.get("prio") for c in chains.values() if c.get("hook") == "output"]
    if any(type(n) is not int for n in hooks):
        raise StateError("Unknown desktop firewall hook priority")
    priority = min(-1, min(hooks) - 1)
    if priority <= CONNTRACK_PRIORITY:
        raise StateError("No safe desktop firewall hook after conntrack")
    return Vendor(mark, connection, priority)


def vendor():
    return discover(_entries(VENDOR))


def _route_args(endpoint, port, mark):
    address, remote = peer(endpoint)
    return ("-j", "-" + str(address.version), "route", "get", str(address),
            "mark", str(mark), "ipproto", "udp", "sport", str(port), "dport", str(remote))


def _single(raw):
    rows = json.loads(raw)
    if not isinstance(rows, list) or len(rows) != 1 or not isinstance(rows[0], dict):
        raise StateError("Ambiguous native route or link")
    return rows[0]


def route(endpoint, port, mark):
    """Use actual marked socket lookup including the exact UDP tuple.

    Only a main-table unicast path via a non-tunnel link is acceptable.
    Verify its selected source before any packet can be marked at OUTPUT.
    Never add host routes, policy rules, or change DNS.
    """
    args = _route_args(endpoint, port, mark)
    try:
        actual = _single(run_tool(Tool.IP, args))
        fib = _single(run_tool(Tool.IP, (*args, "fibmatch")))
        if (fib.get("table", "main") not in ("main", 254)
                or actual.get("type", "unicast") != "unicast"
                or fib.get("type", "unicast") != "unicast"):
            return None
        device = actual["dev"]
        if not DEVICE.fullmatch(device) or device == "lo" or fib.get("dev") != device:
            return None
        link = _single(run_tool(Tool.IP, ("-j", "-d", "link", "show", "dev", device)))
        # Native Ethernet, Wi-Fi, bridges/VLANs and fixture veths are fine;
        # never treat a VPN/tun/unknown virtual tunnel as independent transport.
        kind = link.get("linkinfo", {}).get("info_kind", "")
        if link.get("link_type") != "ether" or kind not in (
                "", "veth", "bridge", "bond", "team", "vlan", "macvlan", "ipvlan"):
            return None
        source = ip.ip_address(actual.get("prefsrc", actual.get("src", "")))
        if source.version != peer(endpoint)[0].version or source.is_unspecified or source.is_loopback:
            return None
        return Route(device, str(source))
    except (NativeError, StateError, ValueError, KeyError, TypeError):
        return None


def policy(record, *, existing=False, blocked=False):
    """Exact native marked UDP tuple, selected source and physical egress.

    Postrouting rechecks the route after other output hooks may have rerouted
    a packet. The guard stays installed even when desktop Mullvad is absent.
    Thus a later desktop route transition cannot silently nest our transport.
    """
    address, remote = peer(record.endpoint)
    family = "ip" if address.version == 4 else "ip6"
    socket = f"udp sport {record.port} meta mark {record.mark}"
    # A port belongs to the kernel WG socket while it is live; require its
    # privileged native mark as well before granting any conntrack exception.
    exact = (f'{socket} {family} daddr {address} udp dport {remote} '
             f'{family} saddr {record.source} oifname "{record.device}"')
    active = record.mode != "BLOCKED" and not blocked
    lines = [f"delete table inet {TABLE}"] if existing else []
    lines += [f"table inet {TABLE} {{", f' comment "{record.owner}"',
              f" chain output {{ type filter hook output priority {record.priority}; policy accept;"]
    if active:
        action = f"ct mark set {record.connection_mark} " if record.connection_mark else ""
        lines.append(f"  {exact} ct direction original ct state {{ new, established }} {action}counter accept")
    # Scope denial to the dedicated source port, not other marked desktop traffic.
    # During mark changes the socket port remains reserved; block it before
    # changing the mark, so neither the old nor new mark can escape.
    denial = f"udp sport {record.port}" if blocked else socket
    lines += [f"  {denial} counter drop", " }",
              " chain egress { type filter hook postrouting priority -1; policy accept;"]
    if active:
        lines.append(f"  {exact} counter accept")
    # Egress also rejects a later hook changing the native mark or route.
    lines += [f"  udp sport {record.port} counter drop", " }", "}"]
    return ("\n".join(lines) + "\n").encode("ascii")


def _digest(entries):
    if entries is None:
        raise StateError("Missing encrypted transport guard")
    return hashlib.sha256(json.dumps(entries, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _owned(record):
    entries = _entries(TABLE)
    if entries is not None:
        table = next((e["table"] for e in entries if "table" in e), {})
        if table.get("comment") != record.owner:
            raise StateError("Unexpected encrypted transport table ownership")
    return entries


def _install(record, *, blocked=False):
    entries = _owned(record)
    run_tool(Tool.NFT, ("-f", "-"), input_data=policy(record, existing=entries is not None, blocked=blocked))
    return replace(record, digest=_digest(_owned(record)))


def _read(owner):
    from .gateway import _read as read
    record = read(RECORD, Transport)
    if record is None or record.token != owner.token:
        raise StateError("Missing or mismatched encrypted transport ownership")
    return record


def _write(record):
    from .gateway import _write as write
    write(RECORD, record)


def _native(*args):
    from .gateway import GATEWAY, _ns
    return _ns(GATEWAY, Tool.WG, *args)


def verify(owner):
    record = _read(owner)
    if not record.digest or _digest(_owned(record)) != record.digest:
        raise StateError("Encrypted transport guard differs from installed policy")
    port = int(_native("show", WG, "listen-port"))
    mark = int(_native("show", WG, "fwmark").strip(), 0)
    if (port, mark) != (record.port, record.mark):
        raise StateError("Native WireGuard transport identity changed")
    return record


def _clear_connections(record):
    # A ct mark outlives removal of an nft rule. Clear precisely the original
    # tuple belonging to our reserved WG port, never the whole conntrack table.
    address, remote = peer(record.endpoint)
    args = ("-f", "ipv4" if address.version == 4 else "ipv6", "-p", "udp",
            "--orig-dst", str(address), "--sport", str(record.port), "--dport", str(remote))
    if run_tool(Tool.CONNTRACK, ("-L", *args)).strip():
        try:
            run_tool(Tool.CONNTRACK, ("-D", *args))
        except NativeError:
            # Expiry between list and delete is legal only if verified absent.
            if run_tool(Tool.CONNTRACK, ("-L", *args)).strip():
                raise
    if run_tool(Tool.CONNTRACK, ("-L", *args)).strip():
        raise StateError("Encrypted transport connection state survived cleanup")


def create(owner, tunnel):
    from .gateway import _read as read
    if read(RECORD, Transport) is not None or _entries(TABLE) is not None:
        raise StateError("Unexpected encrypted transport resource collision")
    # Gateway creation brings up a peerless WireGuard device so its port
    # is already reserved by the host-born kernel socket. Do not select
    # a random port and install a denial over another process's socket.
    port = int(_native("show", WG, "listen-port"))
    if _native("show", WG, "peers").strip():
        raise StateError("Transport must be prepared before configuring peers")
    mark = 0x40000000 | secrets.randbits(29)
    record = Transport(owner.token, tunnel.endpoint, port, mark, mark)
    _write(record)
    record = _install(record)
    _write(record)
    _native("set", WG, "listen-port", str(record.port), "fwmark", str(record.mark))
    return refresh(owner, tunnel)


def refresh(owner, tunnel, *, allow_exception=False):
    """Prepare a verified direct path first; use the documented exception
    only if direct routing is unavailable or a real transparent probe failed.
    Existing safe exceptions are retained across ordinary tab activations.
    """
    record = verify(owner)
    if record.endpoint != tunnel.endpoint:
        raise StateError("Transport peer differs from imported WireGuard configuration")
    try:
        desktop = vendor()
        recognized = True
    except (StateError, NativeError, ValueError, KeyError, TypeError):
        desktop, recognized = None, False
    direct = route(record.endpoint, record.port, record.private_mark) if recognized else None
    chosen = None
    use_exception = desktop is not None and (allow_exception or direct is None or record.mode == "EXCLUDED")
    if use_exception:
        chosen = route(record.endpoint, record.port, desktop.routing_mark)
    if chosen:
        updated = replace(record, mark=desktop.routing_mark, connection_mark=desktop.connection_mark,
                          priority=desktop.priority, mode="EXCLUDED", device=chosen.device, source=chosen.source)
    elif direct:
        updated = replace(record, mark=record.private_mark, connection_mark=0,
                          priority=-199, mode="DIRECT", device=direct.device, source=direct.source)
    else:
        updated = replace(record, mark=record.private_mark, connection_mark=0,
                          priority=-199, mode="BLOCKED", device="", source="")
    if updated == record:
        return record
    # Revoke the old permission before modifying the socket mark. Old
    # conntrack marks must not survive the transition; the old native mark
    # remains blocked until the replacement table is published.
    _install(record, blocked=True)
    _clear_connections(record)
    if updated.mark != record.mark:
        _native("set", WG, "fwmark", str(updated.mark))
    updated = _install(updated)
    _write(updated)
    return verify(owner)


def retry_possible(owner):
    record = verify(owner)
    if record.mode != "DIRECT":
        return False
    try:
        desktop = vendor()
        return desktop is not None and route(record.endpoint, record.port, desktop.routing_mark) is not None
    except (StateError, NativeError, ValueError, KeyError, TypeError):
        return False


def independent(owner):
    """Read-only observation: do not certify a stale or nested route."""
    record = verify(owner)
    if record.mode == "BLOCKED":
        return False
    return route(record.endpoint, record.port, record.mark) == Route(record.device, record.source)


def revoke(owner):
    """Before destroying the owned WG socket, deny and erase its ct marks."""
    from .gateway import _read as read
    record = read(RECORD, Transport)
    if record is None:
        if _entries(TABLE) is not None:
            raise StateError("Unowned encrypted transport table")
        return
    if record.token != owner.token:
        raise StateError("Unexpected encrypted transport ownership")
    _install(record, blocked=True)
    _clear_connections(record)


def remove(owner):
    from .gateway import _read as read, _remove as remove_record
    record = read(RECORD, Transport)
    if record is None:
        if _entries(TABLE) is not None:
            raise StateError("Unowned encrypted transport table")
        return
    if record.token != owner.token:
        raise StateError("Unexpected encrypted transport ownership")
    _clear_connections(record)
    if _owned(record) is not None:
        run_tool(Tool.NFT, ("delete", "table", "inet", TABLE))
    remove_record(RECORD)
