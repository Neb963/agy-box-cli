"""Generate one atomic, default-deny nftables ruleset for the isolated gateway."""

from dataclasses import dataclass
import ipaddress as ip
import json

from .config import ConfigError, positive_id, validate_box_id
from .wireguard import TRANSIT

TABLE = "agy_box_cli"
WG = "agycliwg"
LISTENER_PORT = 12345
SOCKS_PORT = 1080
SLOT_COUNT = TRANSIT.num_addresses // 4
# Conservative IPv4 special-use exclusions, including all non-global space.
BLOCKED = tuple(ip.IPv4Network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
    "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
    "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15",
    "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/3",
))


def proxy_address(value):
    try:
        addr = ip.IPv4Address(value)
    except (ValueError, TypeError):
        raise ConfigError("A numeric IPv4 SOCKS5 endpoint is required") from None
    if (addr.is_global or addr in TRANSIT or addr.is_loopback or addr.is_link_local
            or not any(addr in n for n in (ip.IPv4Network("10.0.0.0/8"),
                                           ip.IPv4Network("172.16.0.0/12"),
                                           ip.IPv4Network("192.168.0.0/16"),
                                           ip.IPv4Network("100.64.0.0/10")))):
        raise ConfigError("SOCKS5 endpoint must be a private tunnel address")
    return addr


@dataclass(frozen=True)
class Link:
    id: str
    slot: int
    uid: int
    endpoint: str

    def __post_init__(self):
        validate_box_id(self.id)
        positive_id(self.uid)
        if type(self.slot) is not int or not 0 <= self.slot < SLOT_COUNT:
            raise ConfigError("Invalid transit slot")
        object.__setattr__(self, "endpoint", str(proxy_address(self.endpoint)))

    @property
    def network(self):
        return ip.IPv4Network((int(TRANSIT.network_address) + self.slot * 4, 30))

    @property
    def gateway(self):
        return str(self.network.network_address + 1)

    @property
    def client(self):
        return str(self.network.network_address + 2)

    @property
    def interface(self):
        return f"agyg{self.slot:06x}"

    @property
    def peer(self):
        return f"agyb{self.slot:06x}"

    @property
    def namespace(self):
        return "agy-box-cli-" + self.id

    @property
    def unit(self):
        return "agy-box-cli-proxy-" + self.id + ".service"


def allocate_slot(links):
    occupied = {link.slot for link in links}
    for slot in range(SLOT_COUNT):
        if slot not in occupied:
            return slot
    raise ConfigError("Transit address space exhausted")


def host_prefixes(address_data, route_data):
    """Snapshot host-owned addresses and directly connected IPv4 prefixes.

    Ignore defaults and remote routes; include public on-link networks. Fail
    closed on malformed native output. Later activation refreshes this snapshot.
    """
    prefixes = set()
    try:
        addresses = json.loads(address_data)
        routes = json.loads(route_data)
        if not isinstance(addresses, list) or not isinstance(routes, list):
            raise ValueError
        for interface in addresses:
            for a in interface.get("addr_info", []):
                if a.get("family") == "inet":
                    addr = ip.IPv4Address(a["local"])
                    prefixes.add(ip.IPv4Network((addr, 32)))
                    # Do not infer a broadcast subnet from point-to-point peers.
                    if "peer" not in a:
                        prefixes.add(ip.IPv4Network((addr, a["prefixlen"]), strict=False))
        for route in routes:
            if route.get("scope") in ("link", "host") or route.get("type") in ("local", "broadcast"):
                dst = route.get("dst")
                if dst and dst != "default":
                    prefixes.add(ip.IPv4Network(dst, strict=False))
        if any(n.prefixlen == 0 for n in prefixes):
            raise ValueError
    except (ValueError, TypeError, KeyError, AttributeError):
        raise ConfigError("Cannot determine host-owned and on-link IPv4 destinations") from None
    return tuple(sorted(prefixes))


def ruleset(tunnel_address, links, host_networks=(), *, replace=False):
    """Render a single nft transaction; only validated numeric/name data enters it."""
    addr = ip.IPv4Address(tunnel_address)
    links = sorted(links, key=lambda link: link.slot)
    for attribute in ("slot", "id", "uid", "endpoint"):
        if len({getattr(link, attribute) for link in links}) != len(links):
            raise ConfigError("Duplicate gateway transit, worker or proxy assignment")
    blocked = tuple(ip.collapse_addresses((*BLOCKED, *host_networks,
                                           *(ip.IPv4Network((link.endpoint, 32)) for link in links),
                                           ip.IPv4Network((addr, 32)))))
    lines = [f"delete table inet {TABLE}"] if replace else []
    lines += [f"table inet {TABLE} {{",
              " set blocked4 { type ipv4_addr; flags interval; elements = { "
              + ", ".join(map(str, blocked)) + " }; }",
              " chain ingress { type filter hook prerouting priority -150; policy drop;"]
    for link in links:
        # Validate source and original destination BEFORE DNAT/redirect,
        # including subsequent packets of already tracked connections.
        lines += [
            f'  iifname "{link.interface}" ip saddr {link.client} ip daddr @blocked4 counter drop',
            f'  iifname "{link.interface}" ip saddr {link.client} meta l4proto tcp '
            'ct direction original ct state { new, established } counter accept',
            f'  iifname "{WG}" ip saddr {link.endpoint} ip daddr {addr} tcp sport {SOCKS_PORT} '
            'ct direction reply ct state established counter accept',
        ]
    lines += [" }", " chain intercept { type nat hook prerouting priority dstnat; policy accept;"]
    for link in links:
        lines += [f'  iifname "{link.interface}" ip saddr {link.client} ip daddr != @blocked4 '
                  f'tcp dport 1-65535 counter redirect to :{LISTENER_PORT}']
    lines += [" }", " chain input { type filter hook input priority filter; policy drop;"]
    for link in links:
        lines += [
            f'  iifname "{link.interface}" ip saddr {link.client} ip daddr {link.gateway} '
            f'tcp dport {LISTENER_PORT} ct status dnat ct direction original '
            'ct state { new, established } counter accept',
            f'  iifname "{WG}" ip saddr {link.endpoint} ip daddr {addr} tcp sport {SOCKS_PORT} '
            'ct direction reply ct state established counter accept',
        ]
    lines += [" }", " chain forward { type filter hook forward priority filter; policy drop; }",
              " chain output { type filter hook output priority filter; policy drop;"]
    for link in links:
        lines += [
            f'  oifname "{WG}" ip saddr {addr} ip daddr {link.endpoint} '
            f'tcp dport {SOCKS_PORT} meta skuid {link.uid} ct direction original '
            'ct state { new, established } counter accept',
            f'  oifname "{link.interface}" ip saddr {link.gateway} ip daddr {link.client} '
            f'tcp sport {LISTENER_PORT} meta skuid {link.uid} ct status dnat '
            'ct direction reply ct state established counter accept',
        ]
    lines += [" }", "}"]
    return ("\n".join(lines) + "\n").encode("ascii")


def redsocks_config(link):
    # No account material, remote DNS or shell expansion. Listener binds to
    # precisely this gateway-side veth address, not every local interface.
    return (f'base {{ log_debug = off; log_info = off; log = "stderr"; '
            'daemon = off; redirector = iptables; }\n'
            f'redsocks {{ local_ip = {link.gateway}; local_port = {LISTENER_PORT}; '
            f'ip = {link.endpoint}; port = {SOCKS_PORT}; type = socks5; }}\n').encode("ascii")
