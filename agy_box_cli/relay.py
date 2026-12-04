"""Public provider metadata; never access account APIs or choose another exit."""

from dataclasses import dataclass, field
import unicodedata
import http.client
import json
import re
import socket
import ssl

from .config import ConfigError, validate_relay
from .network_policy import proxy_address
from .state import StateError

CATALOG_HOST = "api.mullvad.net"
CATALOG_PATH = "/www/relays/all/"
CATALOG_LIMIT = 2 * 1024 * 1024
SUFFIX = ".relays.mullvad.net"


def socks_hostname(relay):
    validate_relay(relay)
    if re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)+-wg-[0-9]{3,5}", relay) is None:
        raise ConfigError("Expected a Mullvad WireGuard relay identifier")
    return relay.rsplit("-wg-", 1)[0] + "-wg-socks5-" + relay.rsplit("-", 1)[1] + SUFFIX


@dataclass(frozen=True)
class Relay:
    id: str
    hostname: str
    location: str = field(default="", kw_only=True)

    def __post_init__(self):
        if self.hostname != socks_hostname(self.id):
            raise ConfigError("Relay SOCKS hostname does not match the published cross-relay name")


@dataclass(frozen=True)
class Assignment(Relay):
    endpoint: str

    def __post_init__(self):
        super().__post_init__()
        addr = proxy_address(self.endpoint)
        if str(addr) == "10.64.0.1" or str(addr) != self.endpoint:
            raise ConfigError("Expected a canonical cross-relay SOCKS5 endpoint")


def parse_catalog(data):
    if not isinstance(data, bytes) or len(data) > CATALOG_LIMIT:
        raise ConfigError("Invalid relay catalog size")
    try:
        entries = json.loads(data)
        if not isinstance(entries, list) or not entries or len(entries) > 10000:
            raise ValueError
        result = {}
        seen = set()
        for row in entries:
            if not isinstance(row, dict) or type(row.get("active")) is not bool:
                raise ValueError
            kind = row.get("type")
            if not isinstance(kind, str):
                raise ValueError
            if kind != "wireguard":
                continue
            name = row["hostname"]
            validate_relay(name)
            if name in seen:
                raise ValueError
            seen.add(name)
            if not row["active"]:
                continue
            if row.get("socks_name") is None:
                continue
            if type(row.get("socks_port")) is not int or row["socks_port"] != 1080:
                raise ValueError
            # Display-only provider metadata; never used for assignment.
            parts = []
            for key in ("country_name", "city_name"):
                value = row.get(key)
                if (isinstance(value, str) and 0 < len(value) <= 100
                        and not any(unicodedata.category(char).startswith("C")
                                    or unicodedata.category(char) in ("Zl", "Zp") for char in value)):
                    parts.append(value)
            result[name] = Relay(name, row["socks_name"], location=", ".join(parts))
        if not result:
            raise ValueError
        return result
    except (ValueError, KeyError, TypeError, UnicodeError):
        raise ConfigError("Invalid or unsupported public relay catalog") from None


def catalog():
    # Fixed HTTPS origin, authenticated TLS, no redirects or environment proxy.
    from .resolver import ca_bundle
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations(cafile=ca_bundle())
    connection = http.client.HTTPSConnection(CATALOG_HOST, timeout=8, context=context)
    try:
        connection.request("GET", CATALOG_PATH, headers={"Accept": "application/json",
                                                       "Connection": "close"})
        response = connection.getresponse()
        if response.status != 200:
            raise StateError("Public relay catalog unavailable")
        return parse_catalog(response.read(CATALOG_LIMIT + 1))
    except (OSError, http.client.HTTPException):
        raise StateError("Public relay catalog unavailable") from None
    finally:
        connection.close()


def resolve_assignment(relay, tunnel):
    entry = catalog().get(relay)
    if entry is None:
        raise StateError("Selected relay is not an active published SOCKS5 exit")
    try:
        addresses = {item[4][0] for item in socket.getaddrinfo(
            entry.hostname + ".", 1080, socket.AF_INET, socket.SOCK_STREAM)}
    except OSError:
        raise StateError("Cannot resolve published SOCKS5 hostname") from None
    if len(addresses) != 1:
        raise StateError("Published SOCKS5 hostname must resolve to one numeric IPv4 endpoint")
    assignment = Assignment(entry.id, entry.hostname, addresses.pop())
    if not tunnel.supports_proxy(proxy_address(assignment.endpoint)):
        raise StateError("Imported WireGuard peer does not cover selected SOCKS5 endpoint")
    return assignment
