"""Restricted WireGuard import. Never execute wg-quick or imported commands."""

from dataclasses import dataclass, field
import base64
import binascii
import ipaddress as ip
import os
import re
import stat

from .config import CONFIG_DIR, MAX_CONFIG_BYTES, ConfigError
from .state import StateError, atomic_write, open_trusted_directory, read_private_file

WIREGUARD_NAME = "wireguard.conf"
TRANSIT = ip.IPv4Network("198.18.0.0/15")


def _bad(field):
    raise ConfigError(f"Invalid or unsupported WireGuard {field}")


def _key(value):
    try:
        raw = base64.b64decode(value, validate=True)
        if len(raw) != 32 or not any(raw) or base64.b64encode(raw).decode() != value:
            _bad("key")
    except (ValueError, binascii.Error):
        _bad("key")
    return value


def _integer(value, low, high, field):
    if re.fullmatch(r"[0-9]{1,5}", value) is None or not low <= int(value) <= high:
        _bad(field)
    return int(value)


def _numeric(value):
    if "%" in value:
        _bad("address")
    try:
        addr = ip.ip_address(value)
    except ValueError:
        _bad("address")
    if addr.is_unspecified or addr.is_multicast or addr.is_loopback or addr.is_link_local:
        _bad("address")
    return addr


def _endpoint(value):
    match = re.fullmatch(r"(?:\[([0-9a-fA-F:]+)\]|([0-9.]+)):([0-9]{1,5})", value)
    if not match:
        _bad("Endpoint (numeric IP and UDP port required)")
    addr = _numeric(match[1] or match[2])
    if (match[1] is not None) != (addr.version == 6):
        _bad("Endpoint")
    port = _integer(match[3], 1, 65535, "Endpoint port")
    return f"[{addr}]:{port}" if addr.version == 6 else f"{addr}:{port}"


@dataclass(frozen=True)
class Tunnel:
    private_key: str = field(repr=False)
    addresses: tuple
    public_key: str
    endpoint: str
    allowed_ips: tuple
    dns: tuple = ()
    preshared_key: str = field(default="", repr=False)
    keepalive: int = 0
    mtu: int = 1420

    @property
    def ipv4(self):
        return next(a for a in self.addresses if a.version == 4)

    def supports_proxy(self, address):
        return (isinstance(address, ip.IPv4Address) and address not in TRANSIT
                and address != self.ipv4.ip
                and any(n.version == 4 and address in n for n in self.allowed_ips))

    def native_config(self, *, listen_port=None, fwmark=None):
        # Only wg(8) fields; no addresses, routes, DNS, shell or host policy.
        # Socket identity is selected internally, not from an imported file.
        lines = ["[Interface]", "PrivateKey = " + self.private_key]
        if listen_port is not None:
            if type(listen_port) is not int or not 1024 <= listen_port <= 65535:
                raise ConfigError("Invalid native listen port")
            lines.append(f"ListenPort = {listen_port}")
        if fwmark is not None:
            if type(fwmark) is not int or not 0 < fwmark <= 0xffffffff:
                raise ConfigError("Invalid native socket mark")
            lines.append(f"FwMark = {fwmark}")
        lines += ["[Peer]", "PublicKey = " + self.public_key,
                 "Endpoint = " + self.endpoint,
                 "AllowedIPs = " + ", ".join(map(str, self.allowed_ips)),
                 "PersistentKeepalive = " + str(self.keepalive)]
        if self.preshared_key:
            lines.append("PresharedKey = " + self.preshared_key)
        return ("\n".join(lines) + "\n").encode("ascii")

    def canonical(self):
        # Keep declarative imported addresses; DNS is informational only.
        lines = ["[Interface]", "PrivateKey = " + self.private_key,
                 "Address = " + ", ".join(map(str, self.addresses)),
                 "MTU = " + str(self.mtu)]
        if self.dns:
            lines.append("DNS = " + ", ".join(map(str, self.dns)))
        lines += ["[Peer]", "PublicKey = " + self.public_key,
                  "Endpoint = " + self.endpoint,
                  "AllowedIPs = " + ", ".join(map(str, self.allowed_ips)),
                  "PersistentKeepalive = " + str(self.keepalive)]
        if self.preshared_key:
            lines.append("PresharedKey = " + self.preshared_key)
        return ("\n".join(lines) + "\n").encode("ascii")


def parse_tunnel(data):
    if not isinstance(data, bytes) or len(data) > MAX_CONFIG_BYTES:
        _bad("configuration size")
    try:
        text = data.decode("ascii")
    except UnicodeError:
        _bad("configuration encoding")
    if any(ord(c) < 32 and c not in "\r\n\t" for c in text):
        _bad("configuration characters")
    allowed = {
        "Interface": {"PrivateKey", "Address", "DNS", "MTU"},
        "Peer": {"PublicKey", "PresharedKey", "Endpoint", "AllowedIPs", "PersistentKeepalive"},
    }
    sections = {}
    current = None
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("["):
            name = line[1:-1] if line.endswith("]") else ""
            if name not in allowed or name in sections:
                _bad("section or peer count")
            current = name
            sections[name] = {}
            continue
        name, sep, value = line.partition("=")
        name, value = name.strip(), value.strip()
        if (current is None or not sep or name not in allowed[current]
                or name in sections[current] or not value):
            _bad("field (only declarative single-peer configuration is supported)")
        sections[current][name] = value
    if set(sections) != {"Interface", "Peer"}:
        _bad("section count")
    interface, peer = sections["Interface"], sections["Peer"]
    if not {"PrivateKey", "Address"} <= interface.keys() or not {
        "PublicKey", "Endpoint", "AllowedIPs"
    } <= peer.keys():
        _bad("required fields")
    try:
        addresses = tuple(ip.ip_interface(x.strip()) for x in interface["Address"].split(","))
        if len(addresses) not in (1, 2) or sum(a.version == 4 for a in addresses) != 1:
            _bad("Address (one IPv4 and optional IPv6 required)")
        for a in addresses:
            _numeric(str(a.ip))
            if a.version == 4 and a.network.overlaps(TRANSIT):
                _bad("Address overlaps reserved transit space")
            if a.network.prefixlen != a.max_prefixlen:
                _bad("Address (host prefixes required)")
        networks = tuple(ip.ip_network(x.strip(), strict=True) for x in peer["AllowedIPs"].split(","))
        if not networks or not any(n.version == 4 for n in networks) or len(set(networks)) != len(networks):
            _bad("AllowedIPs")
        dns = tuple(_numeric(x.strip()) for x in interface["DNS"].split(",")) if "DNS" in interface else ()
    except ValueError:
        _bad("address or route")
    endpoint = _endpoint(peer["Endpoint"])
    outer_ip = ip.ip_address(endpoint.rsplit(":", 1)[0].strip("[]"))
    if any(a.ip == outer_ip for a in addresses):
        _bad("Endpoint conflicts with tunnel address")
    return Tunnel(_key(interface["PrivateKey"]), addresses, _key(peer["PublicKey"]), endpoint,
                  networks, dns, _key(peer["PresharedKey"]) if "PresharedKey" in peer else "",
                  _integer(peer.get("PersistentKeepalive", "0"), 0, 65535, "keepalive"),
                  _integer(interface.get("MTU", "1420"), 1280, 1500, "MTU"))


def read_import(path, operator_uid):
    # Explicit root management operation, only private regular non-linked files.
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid not in (0, operator_uid)
                or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600):
            raise StateError("WireGuard import must be a private mode-0600 regular file")
        return parse_tunnel(stream.read(MAX_CONFIG_BYTES + 1))


def load_tunnel():
    with open_trusted_directory(CONFIG_DIR) as fd:
        return parse_tunnel(read_private_file(fd, WIREGUARD_NAME, MAX_CONFIG_BYTES))


def import_tunnel(tunnel):
    """Call only as root under the global mutation lock; no runtime is changed."""
    if os.geteuid() != 0:
        raise StateError("WireGuard import requires sudo")
    with open_trusted_directory(CONFIG_DIR) as fd:
        try:
            previous = read_private_file(fd, WIREGUARD_NAME, MAX_CONFIG_BYTES)
        except FileNotFoundError:
            previous = None
        canonical = tunnel.canonical()
        if previous == canonical:
            return
        from .config import RUNTIME_DIR
        with open_trusted_directory(RUNTIME_DIR) as runtime:
            if any(name.startswith("net-") for name in os.listdir(runtime)):
                raise StateError("Stop managed network runtime before replacing WireGuard configuration")
        if os.path.lexists("/run/netns/agy-box-cli-gw"):
            raise StateError("Gateway namespace exists; refusing tunnel replacement")
        atomic_write(fd, WIREGUARD_NAME, canonical)
