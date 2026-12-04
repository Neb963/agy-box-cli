"""NET-01/02: real host-born WireGuard, nftables, native redsocks and two exits."""

from concurrent.futures import ThreadPoolExecutor
import ipaddress
import json
import os
from pathlib import Path
import pwd
import signal
import subprocess
import sys
import tempfile
import time

from agy_box_cli import gateway, wireguard
from agy_box_cli.config import CONFIG_DIR, RUNTIME_DIR
from agy_box_cli.native import Tool
from agy_box_cli.network_policy import WG
from agy_box_cli.state import StateError, mutation_lock

PEER = "agy-ci-peer"
OUTER = "agyciouter"
PEER_LINK = "agyciremote"
PEER_WG = "agyciwg"
BOX_A = "00000000000000a1"
BOX_B = "00000000000000b2"
TARGET = "93.184.216.34"
PORT = 18080
EP_A = "10.64.0.2"
EP_B = "10.64.0.3"
EP_C = "10.64.0.4"
EXIT_A = "198.51.100.11"
EXIT_B = "198.51.100.12"
EXIT_C = "198.51.100.13"
IP = Tool.IP.value
NFT = Tool.NFT.value
WG_TOOL = Tool.WG.value
SET_PRIV = "/usr/bin/setpriv"
TCPDUMP = "/usr/bin/tcpdump"


def check(condition, message):
    if not condition:
        raise AssertionError(message)


def cmd(*args, data=None, timeout=30, success=True):
    result = subprocess.run(args, input=data, capture_output=True, timeout=timeout)
    if success and result.returncode:
        # Never print WireGuard configuration or key material.
        detail = "" if WG_TOOL in args else result.stderr.decode(errors="replace")[:400]
        raise AssertionError(f"Native fixture command failed: {args[0]} ({result.returncode}) {detail}")
    return result


def ipcmd(*args):
    return cmd(IP, *args).stdout


def ns(name, *args, **kwargs):
    return cmd(IP, "netns", "exec", name, *args, **kwargs)


def wait_for(predicate, message, timeout=12):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.1)
    raise AssertionError(message)


def public_key(private):
    return cmd(WG_TOOL, "pubkey", data=private + b"\n").stdout.strip()


def configure_peer(directory):
    private = cmd(WG_TOOL, "genkey").stdout.strip()
    peer_private = cmd(WG_TOOL, "genkey").stdout.strip()
    public = public_key(private)
    peer_public = public_key(peer_private)
    ipcmd("netns", "add", PEER)
    ipcmd("link", "add", OUTER, "type", "veth", "peer", "name", PEER_LINK)
    ipcmd("link", "set", PEER_LINK, "netns", PEER)
    ipcmd("address", "add", "192.0.2.1/30", "dev", OUTER)
    ipcmd("address", "add", "44.55.66.1/24", "dev", OUTER)
    ipcmd("link", "set", OUTER, "up")
    ipcmd("-n", PEER, "link", "set", "lo", "up")
    ipcmd("-n", PEER, "address", "add", "192.0.2.2/30", "dev", PEER_LINK)
    ipcmd("-n", PEER, "link", "set", PEER_LINK, "up")
    ipcmd("-n", PEER, "link", "add", PEER_WG, "type", "wireguard")
    config = (b"[Interface]\nPrivateKey = " + peer_private + b"\nListenPort = 51820\n"
              b"[Peer]\nPublicKey = " + public + b"\nAllowedIPs = 10.64.10.1/32\n")
    ns(PEER, WG_TOOL, "setconf", PEER_WG, "/dev/stdin", data=config)
    ipcmd("-n", PEER, "address", "add", "10.64.0.1/32", "dev", PEER_WG)
    for address in (EP_A, EP_B, EP_C, TARGET, EXIT_A, EXIT_B, EXIT_C):
        ipcmd("-n", PEER, "address", "add", address + "/32", "dev", "lo")
    ipcmd("-n", PEER, "link", "set", PEER_WG, "up")
    ipcmd("-n", PEER, "route", "add", "10.64.10.1/32", "dev", PEER_WG)
    imported = (b"[Interface]\nPrivateKey = " + private + b"\nAddress = 10.64.10.1/32\n"
                b"DNS = 10.64.0.1\n[Peer]\nPublicKey = " + peer_public
                + b"\nEndpoint = 192.0.2.2:51820\nAllowedIPs = 0.0.0.0/0\n")
    source = directory / "import.conf"
    source.write_bytes(imported)
    source.chmod(0o600)
    with mutation_lock():
        wireguard.import_tunnel(wireguard.read_import(source, 0))
    check((Path(CONFIG_DIR) / wireguard.WIREGUARD_NAME).stat().st_mode & 0o777 == 0o600,
          "Imported key file not private")
    source.unlink()


STREAM = r"""
import socket, sys
target, port, expected = sys.argv[1], int(sys.argv[2]), sys.argv[3]
def exact(sock, count):
    data = b""
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            raise EOFError("short read")
        data += chunk
    return data
with socket.create_connection((target, port), timeout=5) as sock:
    sock.settimeout(5)
    assert exact(sock, len(expected) + 1) == (expected + "\n").encode()
    for i in range(32):
        payload = bytes([i]) * 65536
        sock.sendall(payload)
        assert exact(sock, len(payload)) == payload
    sock.shutdown(socket.SHUT_WR)
    assert exact(sock, 3) == b"EOF"
    assert sock.recv(1) == b""
"""
DENIED = r"""
import socket, sys
host, port, source = sys.argv[1], int(sys.argv[2]), sys.argv[3]
try:
    with socket.create_connection((host, port), timeout=1.5,
                                  source_address=(source, 0) if source else None):
        raise SystemExit(4)
except OSError:
    pass
"""


def as_identity(namespace, uid, gid, code, *args, success=True):
    return ns(namespace, SET_PRIV, "--reuid", str(uid), "--regid", str(gid),
              "--clear-groups", sys.executable, "-I", "-c", code, *map(str, args),
              timeout=25, success=success)


def client(record, account, expected):
    as_identity(record.link.namespace, account.pw_uid, account.pw_gid, STREAM, TARGET, PORT, expected)


def denied(namespace, uid, gid, destination, port, source=""):
    as_identity(namespace, uid, gid, DENIED, destination, port, source)


UNAVAILABLE = r"""
import socket, sys
try:
    with socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=2) as sock:
        sock.settimeout(2)
        sock.sendall(b"unavailable-probe")
        if sock.recv(1):
            raise SystemExit(4)
except OSError:
    pass
"""


def unavailable(record, account):
    # A local transparent proxy may accept TCP before its upstream connection
    # fails. Availability is established by actual application bytes, not SYN.
    as_identity(record.link.namespace, account.pw_uid, account.pw_gid, UNAVAILABLE, TARGET, PORT)


def fixture_account(name):
    cmd("/usr/sbin/useradd", "--no-create-home", "--user-group", "--shell",
        "/usr/sbin/nologin", "--expiredate", "1970-01-02", "--password", "!", "--", name)
    return pwd.getpwnam(name)


def observe(directory):
    path = directory / "observed"
    return path.read_text().splitlines() if path.exists() else []


def capture(directory, namespace, interface, name):
    args = [IP, "netns", "exec", namespace] if namespace else []
    return subprocess.Popen([*args, TCPDUMP, "-U", "-n", "-i", interface, "-w",
                             str(directory / name)], stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)


def terminate(process):
    if process is not None and process.poll() is None:
        process.send_signal(signal.SIGINT)
        try:
            process.wait(timeout=8)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def capture_text(directory, name):
    result = cmd(TCPDUMP, "-nn", "-r", str(directory / name))
    return result.stdout.decode()


def main():
    check(os.environ.get("AGY_BOX_CI") == "1" and os.geteuid() == 0, "Disposable CI only")
    for name in (PEER, gateway.GATEWAY):
        check(not os.path.lexists("/run/netns/" + name), "Unexpected fixture namespace")
    check(not os.path.lexists(Path(CONFIG_DIR) / wireguard.WIREGUARD_NAME), "Unexpected tunnel file")
    a_user = fixture_account("agy-ci-client-a")
    b_user = fixture_account("agy-ci-client-b")
    with tempfile.TemporaryDirectory(prefix="agy-net-ci-") as tmp:
        directory = Path(tmp)
        server = outer_capture = inner_capture = None
        try:
            configure_peer(directory)
            # No fixture default route: the synthetic public address is local
            # to the isolated peer, never sent to the real internet.
            check(not ipcmd("-n", PEER, "route", "show", "default").strip(), "Fixture has default route")
            server = subprocess.Popen([IP, "netns", "exec", PEER, sys.executable, "-I",
                                       str(Path(__file__).with_name("network_fixture.py").resolve()), tmp],
                                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            wait_for(lambda: (directory / "ready").exists(), "Synthetic exits not ready")
            outer_capture = capture(directory, None, OUTER, "outer.pcap")
            inner_capture = capture(directory, PEER, PEER_WG, "inner.pcap")
            time.sleep(0.4)
            with gateway.network_transaction() as network:
                a = network.start_box(BOX_A, EP_A)
                b = network.start_box(BOX_B, EP_B)
            check(a.uid != b.uid and a.uid not in (a_user.pw_uid, b_user.pw_uid, 0)
                  and b.uid not in (a_user.pw_uid, b_user.pw_uid, 0), "Proxy worker UIDs not unique")
            check(WG not in gateway._links(), "WireGuard still in initial namespace")
            check(not ipcmd("-n", gateway.GATEWAY, "route", "show", "default").strip(),
                  "Gateway has a default route")
            check(ns(gateway.GATEWAY, Tool.SYSCTL.value, "-n", "net.ipv4.ip_forward").stdout.strip() == b"0",
                  "Gateway forwarding enabled")
            for record in (a, b):
                link = record.link
                check(set(gateway._links(link.namespace)) == {"lo", link.peer},
                      "Box has an unexpected interface")
                info = gateway._unit_info(link)
                pid = int(info["MainPID"])
                check(pid > 0 and os.stat(f"/proc/{pid}/ns/net").st_ino ==
                      os.stat("/run/netns/" + gateway.GATEWAY).st_ino,
                      "Worker not in gateway")
                status = Path(f"/proc/{pid}/status").read_text()
                check(f"Uid:\t{record.uid}\t{record.uid}\t{record.uid}\t{record.uid}" in status
                      and "CapEff:\t0000000000000000" in status, "Worker privilege boundary incorrect")
            with ThreadPoolExecutor(max_workers=2) as pool:
                futures = (pool.submit(client, a, a_user, EXIT_A), pool.submit(client, b, b_user, EXIT_B))
                for future in futures:
                    future.result()
            check(sorted(observe(directory)) == sorted([f"{EP_A} {TARGET} {PORT}", f"{EP_B} {TARGET} {PORT}"]),
                  "Independent SOCKS observations did not match original destinations")
            print("PASS: real WireGuard, distinct actual redsocks workers, transparent TCP, 2 MiB each and half-close", flush=True)

            before = list(observe(directory))
            for host, port in ((a.link.gateway, 12345), (b.link.gateway, 12345),
                               (b.link.client, PORT), (EP_A, 1080), (EP_B, 1080),
                               ("192.0.2.1", PORT), ("44.55.66.1", PORT),
                               ("44.55.66.99", PORT), ("10.0.0.1", PORT)):
                denied(a.link.namespace, a_user.pw_uid, a_user.pw_gid, host, port)
            denied(gateway.GATEWAY, a.uid, a.gid, EP_B, 1080)
            denied(gateway.GATEWAY, 0, 0, EP_A, 1080)
            # Spoofed source, injected only by root in the synthetic namespace.
            ipcmd("-n", a.link.namespace, "address", "add", "198.18.0.99/32", "dev", a.link.peer)
            denied(a.link.namespace, a_user.pw_uid, a_user.pw_gid, TARGET, PORT, "198.18.0.99")
            ipcmd("-n", a.link.namespace, "address", "delete", "198.18.0.99/32", "dev", a.link.peer)
            as_identity(a.link.namespace, a_user.pw_uid, a_user.pw_gid,
                        "import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); "
                        f"s.sendto(b'fixture',('{TARGET}',443)); s.close()")
            check(observe(directory) == before, "Denied traffic reached a synthetic exit")
            print("PASS: direct listener/transit/private/public host/LAN, wrong worker UID and endpoint, spoofed source denied", flush=True)

            # Worker death: no direct path; other worker continues independently.
            cmd(Tool.SYSTEMCTL.value, "kill", "--signal=KILL", a.link.unit)
            wait_for(lambda: gateway._unit_info(a.link).get("ActiveState") in ("failed", "inactive"),
                     "Worker did not stop")
            unavailable(a, a_user)
            client(b, b_user, EXIT_B)
            with gateway.network_transaction() as network:
                network.stop_box(BOX_A)
                a = network.start_box(BOX_A, EP_A)
            client(a, a_user, EXIT_A)
            # Remove exact proxy route; no fallback. Restore and verify again.
            ipcmd("-n", gateway.GATEWAY, "route", "delete", EP_A + "/32", "dev", WG)
            unavailable(a, a_user)
            client(b, b_user, EXIT_B)
            ipcmd("-n", gateway.GATEWAY, "route", "add", EP_A + "/32", "dev", WG,
                  "src", "10.64.10.1")
            # Peer-side actual firewall simulates one failed relay.
            ns(PEER, NFT, "-f", "-", data=(
                f"table inet agy_fixture {{\n"
                " chain input { type filter hook input priority filter; policy accept;\n"
                f"  ip daddr {EP_A} tcp dport 1080 reject with tcp reset\n"
                " }\n}\n"
            ).encode())
            unavailable(a, a_user)
            client(b, b_user, EXIT_B)
            ns(PEER, NFT, "delete", "table", "inet", "agy_fixture")
            client(a, a_user, EXIT_A)
            # Reassignment deletes the old namespace, connection state and route.
            with gateway.network_transaction() as network:
                network.stop_box(BOX_A)
                check(not os.path.lexists("/run/netns/" + a.link.namespace),
                      "Reassignment did not remove the old namespace")
                a = network.start_box(BOX_A, EP_C)
            check(a.endpoint == EP_C, "Reassignment retained old endpoint")
            before = len(observe(directory))
            client(a, a_user, EXIT_C)
            check(observe(directory)[before:] == [f"{EP_C} {TARGET} {PORT}"],
                  "Reassignment used stale exit")
            client(b, b_user, EXIT_B)
            ipcmd("-n", gateway.GATEWAY, "link", "set", WG, "down")
            unavailable(a, a_user)
            unavailable(b, b_user)
            # Administrative link-down can remove device routes. Bringing the
            # device up alone is not the manager's recovery/activation contract.
            # Observe the routes, then recover by the actual owned lifecycle.
            ipcmd("-n", gateway.GATEWAY, "link", "set", WG, "up")
            routes = json.loads(ipcmd("-n", gateway.GATEWAY, "-j", "-4", "route", "show"))
            print("After link-up, configured proxy route count:",
                  sum(route.get("dev") == WG and route.get("dst") in
                      (EP_B, EP_B + "/32", EP_C, EP_C + "/32") for route in routes), flush=True)
            a_worker, b_worker = a.uid, b.uid
            with gateway.network_transaction() as network:
                network.stop()
                check(not os.path.lexists("/run/netns/" + gateway.GATEWAY),
                      "Failed gateway survived managed recovery teardown")
                a = network.start_box(BOX_A, EP_C)
                b = network.start_box(BOX_B, EP_B)
            check((a.uid, b.uid) == (a_worker, b_worker),
                  "Managed recovery changed reserved proxy service identities")
            client(a, a_user, EXIT_C)
            client(b, b_user, EXIT_B)
            print("PASS: worker death, missing route, relay failure, reassignment, shared tunnel loss; healthy path survives", flush=True)
            terminate(inner_capture)
            inner_capture = None
            terminate(outer_capture)
            outer_capture = None
            inner = capture_text(directory, "inner.pcap")
            outer = capture_text(directory, "outer.pcap")
            check("10.64.10.1." in inner and all(endpoint + ".1080" in inner
                                               for endpoint in (EP_A, EP_B, EP_C)),
                  "Decrypted capture lacks expected SOCKS traffic")
            check(TARGET not in inner and "44.55.66." not in inner and "198.18." not in inner,
                  "Direct application or transit traffic escaped into tunnel")
            check("192.0.2.2.51820" in outer and "UDP" in outer,
                  "No actual encrypted outer transport captured")
            check(TARGET not in outer and "10.64.10.1" not in outer and
                  all(endpoint not in outer for endpoint in (EP_A, EP_B, EP_C)),
                  "Unencrypted application/relay traffic reached host outer link")
            print("PASS: independent inner and outer packet captures show SOCKS-only tunnel traffic and encrypted-only host transport", flush=True)
        finally:
            terminate(inner_capture)
            terminate(outer_capture)
            try:
                if (Path(RUNTIME_DIR) / gateway.GATEWAY_RECORD).exists():
                    with gateway.network_transaction() as network:
                        network.stop()
            finally:
                terminate(server)
                # Delete the veth before its peer namespace to avoid the
                # kernel's asynchronous peer-deletion race in cleanup.
                if OUTER in gateway._links():
                    ipcmd("link", "delete", OUTER)
                if os.path.lexists("/run/netns/" + PEER):
                    ipcmd("netns", "delete", PEER)
        check(not os.path.lexists("/run/netns/" + gateway.GATEWAY)
              and not any(p.name.startswith("net-") for p in Path(RUNTIME_DIR).iterdir())
              and not os.path.lexists("/run/netns/agy-box-cli-" + BOX_A)
              and not os.path.lexists("/run/netns/agy-box-cli-" + BOX_B),
              "Managed network resources leaked during teardown")
        print("PASS: ownership-checked deterministic gateway, worker, veth and namespace teardown", flush=True)


if __name__ == "__main__":
    main()
