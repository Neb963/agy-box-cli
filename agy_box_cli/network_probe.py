"""Fixed trusted IPv4 connection check; executed inside a box's resolver/mount boundary."""

import http.client
import ipaddress as ip
import json
import re
import socket
import ssl

from .resolver import ca_bundle

HOST = "ipv4.am.i.mullvad.net"
LIMIT = 65536


def public_ipv4(value):
    if not isinstance(value, str):
        raise ValueError("Invalid public IPv4")
    address = ip.IPv4Address(value)
    if not address.is_global or address.is_multicast or address.is_reserved:
        raise ValueError("Invalid public IPv4")
    return str(address)


def parse_response(data):
    """Keep only bounded, validated provider observation fields."""
    if not isinstance(data, bytes) or len(data) > LIMIT:
        raise ValueError("Invalid connection check response size")
    response = json.loads(data)
    if not isinstance(response, dict) or type(response.get("mullvad_exit_ip")) is not bool:
        raise ValueError("Invalid connection check response")
    address = public_ipv4(response.get("ip"))
    hostname = response.get("mullvad_exit_ip_hostname") or ""
    if (not isinstance(hostname, str) or len(hostname) > 253
            or hostname and re.fullmatch(r"[a-z0-9.-]+", hostname) is None
            or response["mullvad_exit_ip"] and not hostname):
        raise ValueError("Invalid observed exit hostname")
    return {"result": "OBSERVED", "ip": address, "hostname": hostname,
            "mullvad": response["mullvad_exit_ip"]}


class IPv4HTTPS(http.client.HTTPSConnection):
    def connect(self):
        # getaddrinfo uses the same mounted NSS and loopback resolver as workloads.
        addresses = socket.getaddrinfo(self.host, self.port, socket.AF_INET, socket.SOCK_STREAM)
        if not addresses:
            raise OSError("No IPv4 answer")
        address = public_ipv4(addresses[0][4][0])
        raw = socket.create_connection((address, self.port), timeout=self.timeout)
        try:
            self.sock = self._context.wrap_socket(raw, server_hostname=self.host)
        except BaseException:
            raw.close()
            raise


def check():
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations(cafile=ca_bundle())
    connection = IPv4HTTPS(HOST, timeout=5, context=context)
    try:
        connection.request("GET", "/json", headers={"Accept": "application/json",
                                                     "Connection": "close"})
        response = connection.getresponse()
        if response.status != 200:
            return {"result": "UNVERIFIED"}
        return parse_response(response.read(LIMIT + 1))
    except (ssl.SSLError, http.client.HTTPException, ValueError, UnicodeError):
        return {"result": "UNVERIFIED"}
    except socket.gaierror:
        return {"result": "DNS"}
    except OSError:
        return {"result": "OFFLINE"}
    finally:
        connection.close()


if __name__ == "__main__":
    print(json.dumps(check(), separators=(",", ":")))
