"""NET-04: actual host routing/firewall transitions and encrypted socket scope."""

import json
import os
import select
from pathlib import Path
import socket
import subprocess
import sys
import time

from agy_box_cli import activation, gateway, management, transport
from agy_box_cli.native import Tool, run_tool

PEER = "192.0.2.2"
SOURCE = "192.0.2.1"
REMOTE_PORT = 51820
DUMMY = "agycidesktop"
ROUTE_TABLE = "24680"
RULE_PRIORITY = "12345"


def check(ok, message):
    if not ok:
        raise AssertionError(message)


def current():
    owner = gateway._read(gateway.GATEWAY_RECORD, gateway.GatewayRecord)
    check(owner is not None, "Missing shared gateway")
    return transport.verify(owner)


def firewall(fixture, mark, connection, *, replace=False, unknown=False):
    """Independent model of the documented Mullvad mark contract.

    Non-vendor values and priorities deliberately differ from real defaults;
    scope the simulated lockdown to fixture peer traffic so the runner's
    unrelated control and package-download traffic is never affected.
    """
    prefix = "delete table inet mullvad\n" if replace else ""
    if unknown:
        setter = ""
    else:
        setter = (f"  ip daddr {PEER} meta skuid 65534 ct mark set {connection} "
                  f"meta mark set {mark}\n")
    fixture.cmd(fixture.NFT, "-f", "-", data=(prefix + "table inet mullvad {\n"
        " chain route { type route hook output priority -131; policy accept;\n"
        + setter + " }\n"
        " chain output { type filter hook output priority 7; policy accept;\n"
        f"  ct mark {connection} accept\n"
        f"  ip daddr {PEER} counter drop\n"
        " }\n"
        " chain input { type filter hook input priority 9; policy accept;\n"
        f"  ct mark {connection} accept\n"
        f"  iifname \"{fixture.OUTER}\" ip saddr {PEER} udp sport {REMOTE_PORT} counter drop\n"
        " }\n}\n").encode())


def rule(fixture, mark, action):
    fixture.ipcmd("-4", "rule", action, "pref", RULE_PRIORITY, "not", "fwmark",
                  str(mark), "lookup", ROUTE_TABLE)


def deny_session(session, fixture):
    session.run(f"""
import socket
try:
    with socket.create_connection(({fixture.TARGET!r},{fixture.PORT}),timeout=2) as s:
        if s.recv(64): raise AssertionError('Offline external TCP succeeded')
except OSError: pass
with socket.socket() as s:
    s.bind(('127.0.0.1',0))
    s.listen()
    with socket.create_connection(s.getsockname(),timeout=2):
        s.accept()[0].close()
""")


def ordinary_attempt(cfg, *, mark=0, port=REMOTE_PORT, positive=False):
    # Independent host user, not a workload in the box. Even an ordinary
    # UDP socket sending to the configured encrypted peer must not be exempt.
    code = """
import socket, sys
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
s.bind((sys.argv[1],0))
if int(sys.argv[2]): s.setsockopt(socket.SOL_SOCKET,socket.SO_MARK,int(sys.argv[2]))
print(s.getsockname()[1],flush=True)
try:
    s.sendto(b'P06-synthetic-ordinary-udp',(sys.argv[3],int(sys.argv[4])))
except OSError as error:
    print('errno='+str(error.errno),file=sys.stderr)
    if sys.argv[5]=='yes': raise
"""
    who = {} if mark else {"user": cfg.operator_uid, "group": cfg.project_gid, "extra_groups": []}
    result = subprocess.run([sys.executable, "-I", "-c", code, SOURCE, str(mark), PEER, str(port),
                             "yes" if positive else "no"],
                            capture_output=True, timeout=5, **who)
    check(result.returncode == 0, "Independent ordinary socket probe failed: " +
          result.stderr.decode(errors="replace")[-500:])
    return int(result.stdout)


def ready_capture(directory, fixture, namespace, interface, name):
    args = [fixture.IP, "netns", "exec", namespace] if namespace else []
    process = subprocess.Popen([*args, fixture.TCPDUMP, "--immediate-mode", "-U", "-n", "-i", interface,
                                "-w", str(directory / name)], stdout=subprocess.DEVNULL,
                               stderr=subprocess.PIPE)
    try:
        deadline = time.monotonic() + 8
        output = b""
        while b"listening on " not in output:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([process.stderr], [], [], max(0, remaining))[0]:
                raise AssertionError("Synthetic packet observer did not become ready")
            chunk = os.read(process.stderr.fileno(), 4096)
            if not chunk:
                raise AssertionError("Synthetic packet observer exited: " + output.decode(errors="replace")[-500:])
            output += chunk
        return process
    except BaseException:
        fixture.terminate(process)
        raise


def connection_rows(record):
    return run_tool(Tool.CONNTRACK, ("-L", "-f", "ipv4", "-p", "udp",
                    "--orig-dst", PEER, "--sport", str(record.port), "--dport", str(REMOTE_PORT)))


def exercise(directory, fixture, cfg, a, b, Session, check_shell, sessions):
    check(transport._entries(transport.VENDOR) is None, "Unexpected preexisting desktop policy")
    first = Session(a, cfg)
    sessions.append(first)
    check_shell(first, cfg, fixture.EXIT_C, fixture.TARGET, fixture.PORT)
    base = current()
    check(base.mode == "DIRECT" and base.connection_mark == 0 and base.source == SOURCE
          and base.device == fixture.OUTER, "Unmodified host did not use direct native routing")
    control = ready_capture(directory, fixture, fixture.PEER, fixture.PEER_LINK, "p06-control.pcap")
    try:
        control_port = ordinary_attempt(cfg, positive=True)
        fixture.wait_for(lambda: (directory / "p06-control.pcap").stat().st_size > 24,
                         "Positive ordinary-host packet not delivered to immediate observer", timeout=5)
    finally:
        fixture.terminate(control)
    control_packets = fixture.capture_text(directory, "p06-control.pcap")
    check(f"{SOURCE}.{control_port} > {PEER}.{REMOTE_PORT}" in control_packets,
          "Positive ordinary-host UDP packet capture failed: " + control_packets[-1000:])
    print("PASS: actual baseline WireGuard direct source and physical route, no vendor exception", flush=True)

    mark, connection = 0x1234abcd, 0x13579
    current_rule = None
    physical = ready_capture(directory, fixture, fixture.PEER, fixture.PEER_LINK, "p06-physical.pcap")
    nested = None
    try:
        firewall(fixture, mark, connection)
        snapshot = transport._entries(transport.VENDOR)
        time.sleep(.4)
        denied = ordinary_attempt(cfg)
        deny_session(first, fixture)
        # Actual failed direct transparent probe justifies the scoped mark.
        second = Session(a, cfg)
        sessions.append(second)
        check_shell(second, cfg, fixture.EXIT_C, fixture.TARGET, fixture.PORT)
        excluded = current()
        check((excluded.mode, excluded.mark, excluded.connection_mark, excluded.priority) ==
              ("EXCLUDED", mark, connection, -132), "Live vendor values were not discovered")
        check(excluded.port == base.port and excluded.source == SOURCE, "Wrong native source port or address")
        check(transport._entries(transport.VENDOR) == snapshot, "Manager changed desktop firewall")
        check(f"mark={connection}".encode() in connection_rows(excluded),
              "Actual conntrack mark missing on encrypted UDP tuple")
        wrong_marked = ordinary_attempt(cfg, mark=mark)
        wrong_port = ordinary_attempt(cfg, port=REMOTE_PORT + 1)
        # Even privileged marked sockets with another source port get no
        # manager exception. Root in the fixture is trusted, not a box user.
        print("PASS: real blocking policy, scoped live-discovered ct/routing marks and actual native UDP conntrack", flush=True)

        fixture.ipcmd("link", "add", DUMMY, "type", "dummy")
        fixture.ipcmd("address", "add", "203.0.113.1/32", "dev", DUMMY)
        fixture.ipcmd("link", "set", DUMMY, "up")
        fixture.ipcmd("-4", "route", "add", "table", ROUTE_TABLE, PEER + "/32",
                      "dev", DUMMY, "src", "203.0.113.1")
        rule(fixture, mark, "add")
        current_rule = mark
        nested = ready_capture(directory, fixture, None, DUMMY, "p06-nested.pcap")
        time.sleep(.4)
        check(transport.route(base.endpoint, base.port, base.private_mark) is None
              and transport.route(excluded.endpoint, excluded.port, mark).source == SOURCE,
              "Independent marked route does not bypass synthetic desktop route")
        third = Session(b, cfg)
        sessions.append(third)
        check_shell(third, cfg, fixture.EXIT_B, fixture.TARGET, fixture.PORT)
        second.run("assert True")

        # Replace the vendor's routing/connection marks and priority while
        # both boxes are running. The stale mark would route into DUMMY.
        new_mark, new_connection = 0x2234abcd, 0x23579
        firewall(fixture, new_mark, new_connection, replace=True)
        rule(fixture, mark, "delete")
        rule(fixture, new_mark, "add")
        current_rule = new_mark
        deny_session(second, fixture)
        result = management.diagnose(a.id)[0][1]
        check(result[1] == "OFFLINE" and result[-1] == "DESKTOP_TRANSPORT",
              "Doctor certified stale/nested desktop routing")
        fourth = Session(a, cfg)
        sessions.append(fourth)
        check_shell(fourth, cfg, fixture.EXIT_C, fixture.TARGET, fixture.PORT)
        recovered = current()
        check(recovered.mark == new_mark and recovered.connection_mark == new_connection
              and recovered.source == SOURCE and recovered.port == excluded.port,
              "Native socket did not follow new vendor marks")
        check(f"mark={new_connection}".encode() in connection_rows(recovered)
              and f"mark={connection} ".encode() not in connection_rows(recovered),
              "Stale connection mark was not revoked")
        print("PASS: changed desktop route and mark policy, stale path denied, independent native source and recovery", flush=True)

        # Unsupported vendor policy and unavailable physical route are both
        # safe degradation. Keep the same sessions/homes and offline loopback.
        firewall(fixture, new_mark, new_connection, replace=True, unknown=True)
        offline = Session(a, cfg, expect="OFFLINE")
        sessions.append(offline)
        check(current().mode == "BLOCKED", "Unknown vendor policy acquired exception")
        deny_session(offline, fixture)
        firewall(fixture, new_mark, new_connection, replace=True)
        fixture.ipcmd("-4", "route", "add", PEER + "/32", "dev", DUMMY, "src", "203.0.113.1")
        try:
            offline2 = Session(a, cfg, expect="OFFLINE")
            sessions.append(offline2)
            check(current().mode == "BLOCKED", "Tunnel/dummy route certified as independent")
            deny_session(offline2, fixture)
        finally:
            fixture.ipcmd("-4", "route", "delete", PEER + "/32", "dev", DUMMY)
        online = Session(a, cfg)
        sessions.append(online)
        check_shell(online, cfg, fixture.EXIT_C, fixture.TARGET, fixture.PORT)
        final = current()
        snapshot = transport._entries(transport.VENDOR)
        management.stop(a.id)
        management.stop(b.id)
        check(transport._entries(transport.TABLE) is None and not connection_rows(final).strip()
              and transport._entries(transport.VENDOR) == snapshot,
              "Cleanup leaked manager table/ct marks or changed vendor policy")
        print("PASS: unknown policy/physical route failure offline; explicit recovery and scoped cleanup", flush=True)
    finally:
        fixture.terminate(nested)
        fixture.terminate(physical)
        if current_rule is not None:
            rule(fixture, current_rule, "delete")
        if DUMMY in gateway._links():
            fixture.ipcmd("-4", "route", "flush", "table", ROUTE_TABLE)
            fixture.ipcmd("link", "delete", DUMMY)
        if transport._entries(transport.VENDOR) is not None:
            fixture.cmd(fixture.NFT, "delete", "table", "inet", transport.VENDOR)

    packets = fixture.capture_text(directory, "p06-physical.pcap")
    check(f"{SOURCE}.{base.port} > {PEER}.{REMOTE_PORT}" in packets,
          "Independent peer did not observe encrypted transport on physical path")
    for port in (denied, wrong_marked, wrong_port):
        check(f"{SOURCE}.{port} > {PEER}." not in packets,
              "Independent peer observed ordinary or wrong marked host traffic")
    check(fixture.TARGET not in packets and fixture.EP_B not in packets
          and fixture.EP_C not in packets and "10.64.10.1" not in packets,
          "Plain application data observed on physical path")
    check(PEER + "." not in fixture.capture_text(directory, "p06-nested.pcap"),
          "Encrypted manager transport silently nested into desktop route")
    print("PASS: independent physical and alternate-interface captures; no ordinary UDP or nested/direct application leakage", flush=True)

    if os.environ.get("AGY_BOX_MULLVAD_CI") == "1":
        actual_daemon(directory, fixture, cfg, a, b, Session, check_shell, sessions)
    else:
        print("NOT RUN on Ubuntu: official Mullvad daemon states assigned to Fedora V", flush=True)


def actual_daemon(directory, fixture, cfg, a, b, Session, check_shell, sessions):
    """Actual credential-free vendor states in a disposable Fedora guest."""
    cli = "/usr/bin/mullvad"
    fixture.cmd("/usr/bin/systemctl", "start", "mullvad-daemon.service", timeout=40)
    def mullvad(*args):
        return fixture.cmd(cli, *args, timeout=30).stdout.decode(errors="replace")
    # Type=simple service startup is not management-RPC readiness. Only the
    # readiness probe permits a failed status call; every later CLI command
    # is strict, and the actual disconnected state remains mandatory.
    def disconnected():
        status = fixture.cmd(cli, "status", timeout=5, success=False)
        return status.returncode == 0 and "Disconnected" in status.stdout.decode(errors="replace")
    try:
        fixture.wait_for(disconnected, "Actual credential-free daemon did not disconnect", timeout=40)
    except BaseException:
        info = fixture.cmd("/usr/bin/systemctl", "show", "mullvad-daemon.service",
                           "--property=ActiveState,SubState,Result,ExecMainStatus",
                           success=False).stdout.decode(errors="replace")
        print("Credential-free daemon readiness: " + info.strip(), flush=True)
        # Disposable guest, no account ever configured. Bound diagnostics.
        journal = fixture.cmd("/usr/bin/journalctl", "-u", "mullvad-daemon.service",
                              "-n", "25", "--no-pager", success=False)
        print(journal.stdout.decode(errors="replace")[-4000:], flush=True)
        fixture.cmd("/usr/bin/systemctl", "stop", "mullvad-daemon.service", timeout=30)
        raise
    print("PASS: actual official Mullvad management RPC ready and disconnected", flush=True)
    # The disposable guest's SSH management link is private RFC1918. The
    # fixture explicitly allows LAN here; production never changes this setting.
    mullvad("lan", "set", "allow")
    mullvad("lockdown-mode", "set", "off")
    capture = ready_capture(directory, fixture, fixture.PEER, fixture.PEER_LINK, "p06-daemon.pcap")
    try:
        baseline = Session(a, cfg)
        sessions.append(baseline)
        check_shell(baseline, cfg, fixture.EXIT_C, fixture.TARGET, fixture.PORT)
        check(current().mode == "DIRECT", "Actual disconnected daemon required an exception")
        mullvad("lockdown-mode", "set", "on")
        fixture.wait_for(lambda: transport._entries(transport.VENDOR) is not None,
                         "Actual logged-out lockdown did not install firewall", timeout=15)
        actual = transport.vendor()
        check(actual is not None, "Actual vendor mark contract not recognized")
        snapshot = transport._entries(transport.VENDOR)
        deny_session(baseline, fixture)
        denied = ordinary_attempt(cfg)
        reopened = Session(a, cfg)
        sessions.append(reopened)
        check_shell(reopened, cfg, fixture.EXIT_C, fixture.TARGET, fixture.PORT)
        other = Session(b, cfg)
        sessions.append(other)
        check_shell(other, cfg, fixture.EXIT_B, fixture.TARGET, fixture.PORT)
        record = current()
        check((record.mode, record.mark, record.connection_mark) ==
              ("EXCLUDED", actual.routing_mark, actual.connection_mark),
              "Actual daemon marks not used")
        check(transport._entries(transport.VENDOR) == snapshot, "Manager altered actual vendor firewall")
        management.stop(a.id)
        management.stop(b.id)
        check(transport._entries(transport.TABLE) is None and not connection_rows(record).strip()
              and transport._entries(transport.VENDOR) == snapshot,
              "Actual daemon protection changed during stop")
        mullvad("lockdown-mode", "set", "off")
        reopened = Session(a, cfg)
        sessions.append(reopened)
        check_shell(reopened, cfg, fixture.EXIT_C, fixture.TARGET, fixture.PORT)
        check(current().mode == "DIRECT", "Actual disconnected state retained exception")
        management.stop(a.id)
        print("PASS: actual official Mullvad daemon disconnected/lockdown/disconnected, independent encrypted transport and preserved vendor policy", flush=True)
    finally:
        fixture.terminate(capture)
        mullvad("lockdown-mode", "set", "off")
        fixture.cmd("/usr/bin/systemctl", "stop", "mullvad-daemon.service", timeout=30)
    packets = fixture.capture_text(directory, "p06-daemon.pcap")
    check(f"{SOURCE}.{record.port} > {PEER}.{REMOTE_PORT}" in packets
          and f"{SOURCE}.{denied} > {PEER}.{REMOTE_PORT}" not in packets,
          "Actual vendor physical peer capture failed encrypted-only check")
