"""NET-01/02: real host-born WireGuard, nftables, native redsocks and two exits."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from statistics import median
from unittest.mock import patch
import ipaddress
import json
import os
from pathlib import Path
import pwd
import runpy
import signal
import subprocess
import sys
import tempfile
import time

from agy_box_cli import activation, gate, gateway, management, resolver, wireguard
from agy_box_cli.config import Box, BOX_DIR
from agy_box_cli.relay import socks_hostname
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
    for address in (EP_A, EP_B, EP_C, TARGET, EXIT_A, EXIT_B, EXIT_C, '1.1.1.1', '1.0.0.1'):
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


UDP_DENIAL = r"""
import errno, socket, sys
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    try:
        sock.sendto(b'fixture', (sys.argv[1], int(sys.argv[2])))
    except OSError as error:
        # A local OUTPUT policy may reject the send synchronously. Packet
        # capture and independent SOCKS observations still assert no leakage.
        assert error.errno in (errno.EPERM, errno.EACCES)
"""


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


def fixture_tls(directory):
    """Ephemeral CA trusted only in disposable CI; actual OpenSSL/Unbound TLS."""
    ca = directory / "ca.crt"
    cmd("/usr/bin/openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        "-subj", "/CN=Disposable agy fixture CA", "-keyout", str(directory / "ca.key"),
        "-out", str(ca), "-addext", "basicConstraints=critical,CA:TRUE")
    cmd("/usr/bin/openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes",
        "-subj", "/CN=one.one.one.one", "-keyout", str(directory / "server.key"),
        "-out", str(directory / "server.csr"))
    extensions = directory / "extensions"
    extensions.write_text("subjectAltName=DNS:one.one.one.one,DNS:ipv4.am.i.mullvad.net,DNS:github.com,DNS:registry.p13.agy-ci.net\n"
                          "extendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n")
    cmd("/usr/bin/openssl", "x509", "-req", "-in", str(directory / "server.csr"),
        "-CA", str(ca), "-CAkey", str(directory / "ca.key"), "-CAcreateserial",
        "-days", "1", "-extfile", str(extensions), "-out", str(directory / "server.crt"))
    fedora = Path("/etc/pki/ca-trust/source/anchors").is_dir()
    anchor = Path("/etc/pki/ca-trust/source/anchors/agy-ci.crt" if fedora
                  else "/usr/local/share/ca-certificates/agy-ci.crt")
    check(not anchor.exists(), "Unexpected fixture CA")
    anchor.write_bytes(ca.read_bytes())
    command = "/usr/bin/update-ca-trust" if fedora else "/usr/sbin/update-ca-certificates"
    cmd(command)
    return anchor, command


def fixture_online(network, box_id, endpoint):
    # P03's lower-level kernel regression explicitly enables the gate under
    # root; P04 below uses ONLY the actual trusted activation state machine.
    record = network.start_box(box_id, endpoint)
    check(record.gate_mode == "offline", "New network did not default deny")
    return gate.set_mode(record, "online")


def persisted_box(box_id, account, relay, endpoint):
    box = Box(box_id, relay, "#123456", relay, "/srv/projects",
              account.pw_uid, account.pw_gid, 200000, 200000,
              relay_hostname=socks_hostname(relay), relay_endpoint=endpoint)
    management._write(BOX_DIR, box.id + ".toml", box)
    return box


def resolver_diagnostics(record):
    # Synthetic test service only; do not dump host configuration or credentials.
    for args in (("journalctl", "--no-pager", "-n", "40", "-u", resolver._unit(record)),
                 ("systemctl", "show", resolver._unit(record),
                  "--property=Result,ExecMainCode,ExecMainStatus,LoadState,ActiveState"),
                 ("journalctl", "--no-pager", "-k", "-n", "200")):
        result = cmd("/usr/bin/" + args[0], *args[1:], success=False).stdout.decode(errors="replace")
        if "-k" in args:
            result = "\n".join(line for line in result.splitlines()
                               if ("unbound" in line or "systemd" in line or "mount-rootfs" in line)
                               and ("DENIED" in line or "avc:" in line))
        print(result[-4500:], flush=True)


def activate_box(box, expected="ONLINE", detail=None):
    with mutation_lock():
        with patch("agy_box_cli.relay.catalog", side_effect=AssertionError("Activation used live catalog")), \
             patch("agy_box_cli.relay.socket.getaddrinfo", side_effect=AssertionError("Activation used host DNS")):
            result = activation.activate(box)
        if result.state != expected or detail is not None and result.detail != detail:
            # Scoped synthetic fixture logs only. No configuration/key dumps.
            print("Activation result:", result.state, result.detail, flush=True)
            record = activation._runtime(box.id)
            if record:
                resolver_diagnostics(record)
        check(result.state == expected and (detail is None or result.detail == detail),
              f"Unexpected activation state: {result.state}/{result.detail}")
        return activation._runtime(box.id)


LOOPBACK = r"""
import socket
for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
    with socket.socket(socket.AF_INET, kind) as server, socket.socket(socket.AF_INET, kind) as client:
        server.settimeout(2)
        client.settimeout(2)
        server.bind(('127.0.0.1', 0))
        if kind == socket.SOCK_STREAM:
            server.listen()
            client.connect(server.getsockname())
            with server.accept()[0] as accepted:
                client.sendall(b'local')
                assert accepted.recv(5) == b'local'
        else:
            client.sendto(b'local', server.getsockname())
            assert server.recvfrom(5)[0] == b'local'
"""

DNS_CLIENT = r"""
import os, socket, struct
assert open('/etc/resolv.conf').read().splitlines()[0] == 'nameserver 127.0.0.1'
assert 'hosts: files dns' in open('/etc/nsswitch.conf').read().splitlines()
assert socket.getaddrinfo('localhost', 0, socket.AF_INET)[0][4][0] == '127.0.0.1'
assert socket.getaddrinfo('native-check.agy-ci.net', 0, socket.AF_INET)[0][4][0] == '93.184.216.34'
for mode in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
    name = b'\x06direct\x06agy-ci\x03net\x00'
    query = struct.pack('!HHHHHH', 12345, 0x0100, 1, 0, 0, 0) + name + b'\x00\x01\x00\x01'
    with socket.socket(socket.AF_INET, mode) as s:
        s.settimeout(5)
        s.connect(('127.0.0.1', 53))
        if mode == socket.SOCK_STREAM:
            s.sendall(struct.pack('!H', len(query)) + query)
            size = s.recv(2, socket.MSG_WAITALL)
            answer = s.recv(struct.unpack('!H', size)[0], socket.MSG_WAITALL)
        else:
            s.sendall(query)
            answer = s.recv(4096)
        assert answer[:2] == query[:2] and answer[2] & 128 and answer[3] & 15 == 0
        assert socket.inet_aton('93.184.216.34') in answer
assert not os.path.exists('/run/systemd/resolve/io.systemd.Resolve')
assert not os.path.exists('/run/systemd/resolve/io.systemd.Resolve.Monitor')
for path in ('/run/dbus/system_bus_socket', '/run/systemd/resolve/io.systemd.Resolve', '/run/nscd/socket'):
    try:
        with socket.socket(socket.AF_UNIX) as s:
            s.connect(path)
        raise AssertionError('Host resolver IPC accessible')
    except OSError:
        pass
"""


def workload(record, account, *argv):
    return cmd(Tool.SYSTEMD_RUN.value, "--quiet", "--wait", "--pipe", "--collect",
               "--uid=" + str(account.pw_uid), "--gid=" + str(account.pw_gid),
               "--property=NetworkNamespacePath=/run/netns/" + record.link.namespace,
               "--property=NoNewPrivileges=yes", "--property=CapabilityBoundingSet=",
               *resolver.mount_properties(record), *argv,
               timeout=35)


def go_dns(first, second):
    # Compile a stock pure Go resolver client without network module fetching
    # or cgo, so this test independently covers the resolver's native path.
    source = """package main

import (
    "context"
    "net"
    "net/netip"
    "os"
    "time"
)

func main() {
    ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
    defer cancel()
    addresses, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", "go-native.agy-ci.net.")
    if err != nil || len(addresses) != 1 || addresses[0] != netip.MustParseAddr("93.184.216.34") {
        os.Exit(1)
    }
}
"""
    with (tempfile.TemporaryDirectory(prefix="agy-go-dns-") as directory,
          tempfile.TemporaryDirectory(prefix="agy-go-dns-", dir="/usr/local/bin") as executable_dir):
        root = Path(directory)
        program = root / "probe.go"
        program.write_text(source)
        binary = root / "probe"
        cmd("/usr/bin/env", "CGO_ENABLED=0", "GOTOOLCHAIN=local", "GOENV=off",
            "GO111MODULE=off", "GOPROXY=off", "GOCACHE=" + str(root / "cache"),
            "/usr/bin/go", "build", "-o", str(binary), str(program), timeout=120)
        # A transient service must not execute a user_tmp_t file. Install the
        # disposable probe with the stock label for this executable location.
        install_dir = Path(executable_dir)
        install_dir.chmod(0o755)
        installed = install_dir / "probe"
        cmd("/usr/bin/install", "-m", "0755", str(binary), str(installed))
        cmd("/usr/sbin/restorecon", "-RF", str(install_dir))
        cmd("/usr/sbin/matchpathcon", "-V", str(installed))
        for record, account in (first, second):
            workload(record, account, str(installed))


def p04(directory, a_user, b_user):
    with gateway.network_transaction() as network:
        network.stop()
        a_box = persisted_box(BOX_A, a_user, "se-got-wg-001", EP_A)
        b_box = persisted_box(BOX_B, b_user, "se-got-wg-002", EP_B)
        a = network.start_box(BOX_A, EP_A)
    denied(a.link.namespace, a_user.pw_uid, a_user.pw_gid, TARGET, 443)
    as_identity(a.link.namespace, a_user.pw_uid, a_user.pw_gid, LOOPBACK)
    with mutation_lock():
        try:
            worker = resolver.start(a, resolver.load_upstream())
        except Exception:
            resolver_diagnostics(a)
            raise
        a = gate.set_mode(a, "probe", worker.uid, resolver.load_upstream().addresses)
    denied(a.link.namespace, a_user.pw_uid, a_user.pw_gid, TARGET, 443)
    denied(a.link.namespace, a_user.pw_uid, a_user.pw_gid, "127.0.0.1", 53)
    print("PASS: new and preactivation kernel gates deny ordinary UID traffic, offline loopback TCP/UDP works", flush=True)
    a = activate_box(a_box)
    b = activate_box(b_box)
    from agy_box_cli.proxy_identity import load_worker
    observe_domain = runpy.run_path(str(Path(__file__).with_name("audit_ci.py")))["observe_domain"]
    for record in (a, b):
        resolver.verify_process(record, load_worker(record.id, resolver=True))
        observe_domain("resolver", resolver._info(record)["MainPID"], expected="named_t")
    print("PASS: actual owned resolver UID, capabilities, NNP and native security domain", flush=True)
    with mutation_lock():
        for box, expected in ((a_box, "45.67.89.11"), (b_box, "45.67.89.12")):
            saved = activation.observation(box)
            check(saved.address == expected and saved.state == "ONLINE" and saved.observed_at > 0,
                  "Incorrect persisted exit observation")
            check(activation.status(box)[1:3] == ("UNVERIFIED", expected),
                  "Listing incorrectly reports fresh online status")
    client(a, a_user, EXIT_A)
    client(b, b_user, EXIT_B)
    workload(a, a_user, sys.executable, "-I", "-c", DNS_CLIENT)
    workload(b, b_user, sys.executable, "-I", "-c", DNS_CLIENT)
    test_go = os.environ.get("AGY_BOX_GO_DNS_CI") == "1"
    if test_go:
        go_dns((a, a_user), (b, b_user))
    dns_log = (directory / "dns-observed").read_text()
    print("Synthetic DoT observations:", dns_log.splitlines(), flush=True)
    for source in (EXIT_A, EXIT_B):
        check(source + " native-check.agy-ci.net 1" in dns_log, "DoT NSS lookup did not use assigned exit")
        if test_go:
            check(source + " go-native.agy-ci.net 1" in dns_log, "Go DNS lookup did not use its assigned DoT exit")
    https_log = (directory / "https-observed").read_text().splitlines()
    check(set(https_log) == {f"{EXIT_A} 45.67.89.11 se-got-wg-001",
                            f"{EXIT_B} 45.67.89.12 se-got-wg-002"},
          "Unexpected HTTPS observations")
    print("PASS: authenticated TLS resolver + HTTPS exit check, actual NSS and local UDP/TCP DNS via both exits", flush=True)
    if test_go:
        print("PASS: both native Go resolvers used their independently observed authenticated DoT exits", flush=True)
    # Reproduce the P17 slow authenticated DoT response on the actual path.
    marker = directory / "p17-dns-delay"
    marker.write_text("5.5")
    try:
        a = activate_box(a_box)
        check(activation._runtime(BOX_B).gate_mode == "online", "Slow exit affected healthy box")
    finally:
        marker.unlink()
        trace = directory / "delay-observed"
        print("Synthetic delay receive/send observations:",
              trace.read_text().splitlines()[-30:] if trace.exists() else [], flush=True)
    records = [line.split() for line in (directory / "delay-observed").read_text().splitlines()]
    received = [float(row[0]) for row in records if row[1:] == ["receive", "ipv4.am.i.mullvad.net", "1"]]
    returned = [float(row[0]) for row in records if row[1:] == ["sent", "ipv4.am.i.mullvad.net", "1"]]
    check(received and returned and any(5.4 <= end-start <= 8 for start in received for end in returned),
          "Delayed provider response was not actually exercised")
    print("PASS: delayed authenticated DoT verified without relaxing gate or changing other exit", flush=True)
    # A fixture-only UID-specific rejection distinguishes an actual application
    # path probe from a resolver-identity-only false positive. No manager rule
    # is weakened or replaced.
    with mutation_lock():
        check(activation.diagnose(a_box).state == "ONLINE", "Healthy application UID check failed")
        ns(a.link.namespace, NFT, "-f", "-", data=(
            "table inet agy_ci_diagnostic {\n chain output { type filter hook output priority -150; policy accept;\n"
            f" meta skuid {a_user.pw_uid} tcp dport 443 reject with tcp reset\n }}\n}}\n").encode())
        try:
            check(activation.diagnose(a_box).state != "ONLINE", "Doctor bypassed application UID rejection")
            check(activation._runtime(BOX_A).gate_mode == "offline", "Failed application path remained enabled")
            check(activation._runtime(BOX_B).gate_mode == "online", "Individual path failure blocked another box")
        finally:
            ns(a.link.namespace, NFT, "delete", "table", "inet", "agy_ci_diagnostic")
    a = activate_box(a_box)
    print("PASS: actual application UID diagnostic detects UID-specific path denial and never re-enables", flush=True)
    # New collision must not evict an existing healthy path.
    with mutation_lock():
        activation.stop_box(BOX_B)
    override = directory / ("override-" + EXIT_B)
    override.write_text('{"ip":"45.67.89.11"}')
    b = activate_box(b_box, "UNVERIFIED", "DUPLICATE")
    unavailable(b, b_user)
    client(a, a_user, EXIT_A)
    with mutation_lock():
        check(activation.diagnose(b_box) is None
              and activation.observation(b_box).state == "UNVERIFIED"
              and activation._runtime(BOX_B).gate_mode == "offline", "Doctor re-enabled blocked path")
    override.unlink()
    b = activate_box(b_box)
    # Later collision on an active path blocks both indistinguishable paths.
    override.write_text('{"ip":"45.67.89.11","mullvad_exit_ip_hostname":"se-got-wg-001"}')
    with mutation_lock():
        check(activation.diagnose(b_box).detail == "WRONG_EXIT", "Wrong exit not detected")
        check(activation._runtime(BOX_A).gate_mode == activation._runtime(BOX_B).gate_mode == "offline",
              "Active collision not blocked")
    unavailable(a, a_user)
    unavailable(b, b_user)
    override.unlink()
    a = activate_box(a_box)
    b = activate_box(b_box)
    print("PASS: duplicate new exit rejected; later mismatched/colliding paths blocked; explicit retry recovers", flush=True)
    # Prove DoT name verification; use valid TLS chain but wrong auth name.
    with gateway.network_transaction() as network:
        network.stop()
        resolver.configure(resolver.Upstream("1.1.1.1", "wrong.example"))
    before = len((directory / "dns-observed").read_text().splitlines())
    a = activate_box(a_box, "OFFLINE")
    unavailable(a, a_user)
    check(len((directory / "dns-observed").read_text().splitlines()) == before,
          "Unauthenticated TLS DNS request reached fixture")
    with gateway.network_transaction() as network:
        network.stop()
        resolver.configure(resolver.Upstream())
    a = activate_box(a_box)
    b = activate_box(b_box)
    before = len(observe(directory))
    denied(a.link.namespace, a_user.pw_uid, a_user.pw_gid, EP_B, 1080)
    # Independent SOCKS observations must contain no unencrypted DNS fallback.
    as_identity(a.link.namespace, a_user.pw_uid, a_user.pw_gid, UDP_DENIAL, "1.1.1.1", "53")
    check(len(observe(directory)) == before, "External UDP or private proxy reached SOCKS")
    check(all(line.split()[-1] in ("853", "443", str(PORT)) for line in observe(directory)),
          "Unexpected cleartext DNS or fallback connection")
    print("PASS: TLS-name mismatch is offline, no cleartext fallback; retry restores verified DNS", flush=True)
    # Detect shared firewall changes before allowing workloads; restore only a
    # safe policy and refuse this activation, then require an explicit retry.
    ns(gateway.GATEWAY, NFT, "delete", "table", "inet", "agy_box_cli")
    with mutation_lock():
        try:
            activation.activate(a_box)
        except StateError as error:
            check("Invalid gateway enforcement" in str(error), "Incorrect integrity failure")
        else:
            raise AssertionError("Missing gateway policy was accepted")
        check(activation._runtime(BOX_A).gate_mode == activation._runtime(BOX_B).gate_mode == "offline",
              "Gateway policy tampering did not block both boxes")
    unavailable(a, a_user)
    unavailable(b, b_user)
    a = activate_box(a_box)
    b = activate_box(b_box)
    print("PASS: missing shared policy detected, both paths blocked, explicit retry restores enforcement", flush=True)


def scaling(account):
    """Measure the real listing paths with synthetic inventory and native owned links."""
    relay = "se-got-wg-001"
    boxes = [Box(f"{0xd000 + index:016x}", f"Scale {index}", "#123456", relay, "/srv/projects",
                 account.pw_uid, account.pw_gid, 200000, 200000,
                 relay_hostname=socks_hostname(relay), relay_endpoint=f"10.64.20.{index + 1}")
             for index in range(32)]
    held = []

    @contextmanager
    def measured_lock():
        with mutation_lock():
            start = time.perf_counter()
            try:
                yield
            finally:
                held.append(1000 * (time.perf_counter() - start))

    def report(count, state):
        inventory = {box.id: box for box in boxes[:count]}
        for mode in ("selection", "network"):
            samples = []
            commands = []
            held.clear()
            with patch.object(management, "ensure_initialized"), \
                    patch.object(management, "_identity_status", return_value="OK"), \
                    patch.object(management, "inventory", return_value=(inventory, {}, {})) as read, \
                    patch.object(management, "mutation_lock", measured_lock), \
                    patch.object(gateway, "_verify_gateway", wraps=gateway._verify_gateway) as shared, \
                    patch.object(gate, "verify", wraps=gate.verify) as local, \
                    patch.object(subprocess, "Popen", wraps=subprocess.Popen) as native:
                for _ in range(20):
                    start = time.perf_counter()
                    rows = management.list_boxes(**{mode: True})
                    samples.append(1000 * (time.perf_counter() - start))
                    commands.append(native.call_count)
                    native.reset_mock()
                    check(len(rows) == count, "Incorrect scaling inventory")
                    if mode == "network":
                        check(all(observed[0] != "ERROR" for _, _, observed in rows),
                              "Healthy fixture unexpectedly failed enforcement")
                probes = 20 if state == "gate-ready" and mode == "network" else 0
                check(read.call_count == len(held) == 20 and shared.call_count == probes
                      and local.call_count == count * probes,
                      "Listing repeated the inventory or shared gate, or skipped owned-link checks")
            print(f"PERF: {state} {mode} boxes={count} native_calls={min(commands)}..{max(commands)} "
                  f"p50_ms={median(samples):.1f} p95_ms={sorted(samples)[18]:.1f} "
                  f"lock_p50_ms={median(held):.1f} lock_p95_ms={sorted(held)[18]:.1f}", flush=True)

    counts = (1, 8, 32)
    with gateway.network_transaction() as network:
        network.stop()
    for count in counts:
        report(count, "stopped")
    last = 0
    try:
        for count in counts:
            with gateway.network_transaction() as network:
                for box in boxes[last:count]:
                    record = network.start_box(box.id, box.relay_endpoint)
                    check(record.ready and record.gate_mode == "offline", "Scale fixture opened an external path")
            report(count, "gate-ready")
            last = count
        ipcmd("-n", gateway.GATEWAY, "link", "set", "dev", record.link.interface, "alias", "agy-ci-drift")
        try:
            with patch.object(management, "ensure_initialized"), \
                    patch.object(management, "_identity_status", return_value="OK"), \
                    patch.object(management, "inventory", return_value=({box.id: box for box in boxes}, {}, {})):
                check(all(observed[0] == "ERROR" and observed[5] == "no"
                          for _, _, observed in management.list_boxes(network=True)),
                      "A cached gateway result hid the changed ownership alias")
        finally:
            ipcmd("-n", gateway.GATEWAY, "link", "set", "dev", record.link.interface, "alias", record.alias)
    finally:
        with gateway.network_transaction() as network:
            network.stop()
    print("PASS: real owned network scale, one shared check per List, drift visible on the next snapshot", flush=True)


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
        anchor = command = None
        try:
            anchor, command = fixture_tls(directory)
            if os.environ.get("AGY_BOX_DEVTOOLS_CI") == "1":
                runpy.run_path(str(Path(__file__).with_name("devtools_ci.py")))["prepare_registry"](directory)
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
                a = fixture_online(network, BOX_A, EP_A)
                b = fixture_online(network, BOX_B, EP_B)
            check(a.uid != b.uid and a.uid not in (a_user.pw_uid, b_user.pw_uid, 0)
                  and b.uid not in (a_user.pw_uid, b_user.pw_uid, 0), "Proxy worker UIDs not unique")
            check(WG not in gateway._links(), "WireGuard still in initial namespace")
            check(not ipcmd("-n", gateway.GATEWAY, "route", "show", "default").strip(),
                  "Gateway has a default route")
            check(ns(gateway.GATEWAY, Tool.SYSCTL.value, "-n", "net.ipv4.ip_forward").stdout.strip() == b"0",
                  "Gateway forwarding enabled")
            observe_domain = runpy.run_path(str(Path(__file__).with_name("audit_ci.py")))["observe_domain"]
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
                observe_domain("redsocks", pid)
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
            as_identity(a.link.namespace, a_user.pw_uid, a_user.pw_gid, UDP_DENIAL, TARGET, "443")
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
                a = fixture_online(network, BOX_A, EP_A)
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
                a = fixture_online(network, BOX_A, EP_C)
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
                a = fixture_online(network, BOX_A, EP_C)
                b = fixture_online(network, BOX_B, EP_B)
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
            p04(directory, a_user, b_user)
            if os.environ.get("AGY_BOX_SCALE_CI") == "1":
                scaling(a_user)
            # Actual public execution path consumes the same verified fixture.
            runpy.run_path(str(Path(__file__).with_name("execution_ci.py")))["exercise"](directory, sys.modules[__name__])
        finally:
            terminate(inner_capture)
            terminate(outer_capture)
            try:
                if (Path(RUNTIME_DIR) / gateway.GATEWAY_RECORD).exists():
                    with gateway.network_transaction() as network:
                        network.stop()
            finally:
                terminate(server)
                if anchor is not None:
                    anchor.unlink()
                    cmd(command)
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
