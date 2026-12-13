"""P05: real authorized PTYs, namespace/cgroup, native maps and lifecycle."""

import base64
from concurrent.futures import ThreadPoolExecutor
import fcntl
import json
import os
from pathlib import Path
import pty
import pwd
import secrets
import select
import shlex
import signal
import socket
import struct
import subprocess
import sys
import termios
import textwrap
import time
from unittest.mock import patch

from agy_box_cli import activation, credentials, execution, gateway, host_guard, management, relay, runtime
from agy_box_cli.config import BOX_DIR, SUBID_COUNT
from agy_box_cli.native import Tool
from agy_box_cli.state import mutation_lock
from agy_box_cli.wireguard import load_tunnel

CLI = "/usr/bin/agy-box-cli"
OPERATOR = "agycioperator"
WORKSPACE = "/srv/agy-box-cli-execution-ci"
FIXTURE_PATHS = ("/run/agy-p05-fixture.sock", "/tmp/agy-p05-fixture.sock",
                 "/var/tmp/agy-p05-fixture.sock", "/dev/shm/agy-p05-fixture.sock")


def check(condition, message):
    if not condition:
        raise AssertionError(message)


def wait_for(predicate, message, timeout=15):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.1)
    raise AssertionError(message)


class Session:
    def __init__(self, box, cfg, *, expect="ONLINE", reject=None):
        self.box = box
        self.buffer = b""
        self.pid, self.fd = pty.fork()
        if self.pid == 0:
            try:
                fcntl.ioctl(0, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 100, 0, 0))
                user = pwd.getpwnam(cfg.operator)
                os.setgroups([user.pw_gid, cfg.project_gid])
                os.setgid(user.pw_gid)
                os.setuid(user.pw_uid)
                os.chdir("/")
                fd = os.open("/dev/null", os.O_RDONLY)
                os.dup2(fd, 9, inheritable=True)
                if fd != 9:
                    os.close(fd)
                env = {"HOME": user.pw_dir, "USER": user.pw_name, "TERM": "xterm-256color",
                       "LANG": "C.UTF-8", "PATH": "/usr/bin:/usr/sbin",
                       "HTTP_PROXY": "http://synthetic.invalid:80",
                       "SSH_AUTH_SOCK": "/tmp/agy-p05-fixture.sock",
                       "DISPLAY": ":999", "GITHUB_TOKEN": "synthetic-not-a-credential",
                       "DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/agy-p05-fixture.sock"}
                os.execve(CLI, [CLI, "open", box.id], env)
            except BaseException:
                os._exit(127)
        try:
            if reject is not None:
                self.read_until(reject.encode(), timeout=45)
                deadline = time.monotonic() + 8
                while time.monotonic() < deadline:
                    pid, status = os.waitpid(self.pid, os.WNOHANG)
                    if pid:
                        os.close(self.fd)
                        self.fd = None
                        check(os.waitstatus_to_exitcode(status) == 3, "Credential launch refusal did not exit 3")
                        return
                    time.sleep(0.1)
                raise AssertionError("Rejected launch did not terminate")
            self.read_until((expect + " (").encode(), timeout=45)
            self.read_until(b"$ ", timeout=35)
            wait_for(lambda: execution.lifecycle(box) == "RUNNING", "Actual shell service not running")
        except BaseException:
            self.diagnostics()
            self.close()
            raise

    def diagnostics(self):
        # Only synthetic execution units; never dump host environment or keys.
        try:
            owned = execution.units(self.box)
        except Exception as error:
            print("Synthetic shell ownership diagnostics unavailable:", type(error).__name__, str(error), flush=True)
            return
        intent = execution._intent(self.box.id, "start")
        if intent is not None and not any(unit == execution.unit_name(intent) for unit, _ in owned):
            owned.append((execution.unit_name(intent), {}))
        for kind in credentials.KINDS:
            unit = credentials.unit_name(self.box.id, kind)
            if not any(candidate == unit for candidate, _ in owned):
                owned.append((unit, {}))
        for unit, info in owned:
            print("Synthetic execution unit:", unit, info.get("ActiveState"), flush=True)
            out = subprocess.run(["/usr/bin/journalctl", "--no-pager", "-n", "25", "-u", unit],
                                 capture_output=True, timeout=10).stdout
            print(out.decode(errors="replace")[-3500:], flush=True)

    def read_until(self, marker, timeout=25):
        deadline = time.monotonic() + timeout
        while marker not in self.buffer:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([self.fd], [], [], max(0, remaining))[0]:
                raise AssertionError("PTY expected output missing: " + self.buffer[-3000:].decode(errors="replace"))
            try:
                chunk = os.read(self.fd, 65536)
            except OSError:
                chunk = b""
            if not chunk:
                raise AssertionError("PTY closed: " + self.buffer[-3000:].decode(errors="replace"))
            self.buffer = (self.buffer + chunk)[-65536:]
        index = self.buffer.index(marker) + len(marker)
        result, self.buffer = self.buffer[:index], self.buffer[index:]
        return result

    def send(self, command):
        pending = memoryview((command + "\n").encode())
        while pending:
            pending = pending[os.write(self.fd, pending):]

    def run(self, code, timeout=30):
        marker = "P05-" + secrets.token_hex(8)
        # Markers are only in encoded Python, never in the terminal echo.
        script = ("try:\n" + textwrap.indent(code.strip("\n"), "    ") +
                  "\nexcept BaseException:\n    import traceback\n    traceback.print_exc()\n"
                  + "    print(" + repr(marker + "-FAIL") + ", flush=True)\n"
                  + "else:\n    print(" + repr(marker + "-OK") + ", flush=True)\n")
        payload = base64.b64encode(script.encode()).decode()
        try:
            # Stay well below the canonical TTY line limit, and wait for
            # each assignment before sending another. Real stdin remains a
            # PTY for the Python fixture, including its interactive tests.
            for offset in range(0, len(payload), 768):
                previous = "$__agy_ci_payload" if offset else ""
                self.send("__agy_ci_payload=" + previous + "'" + payload[offset:offset+768] + "'")
                self.read_until(b"$ ", timeout=timeout)
            self.send("/usr/bin/python3 -I -c 'import base64,sys; exec(base64.b64decode(sys.argv[1]))' "
                      '"$__agy_ci_payload"; unset __agy_ci_payload')
            output = self.read_until((marker + "-").encode(), timeout)
            outcome = self.read_until(b"\n", timeout)
            check(outcome.strip() == b"OK",
                  "Shell assertion failed: " + output[-3500:].decode(errors="replace"))
            self.read_until(b"$ ", timeout=timeout)
            return output
        except BaseException:
            self.diagnostics()
            raise

    def close(self, *, exit_shell=False):
        if self.fd is None:
            return
        if exit_shell:
            try:
                os.write(self.fd, b"exit\n")
                # Give the interactive shell time to exit before disconnect.
                time.sleep(0.4)
            except OSError:
                pass
        os.close(self.fd)
        self.fd = None
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            if os.waitpid(self.pid, os.WNOHANG)[0]:
                return
            time.sleep(0.1)
        # Only the disposable terminal client process group, not workload
        # services: detached jobs must survive the terminal disconnection.
        try:
            os.killpg(self.pid, signal.SIGHUP)
        except ProcessLookupError:
            pass
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            if os.waitpid(self.pid, os.WNOHANG)[0]:
                return
            time.sleep(0.1)
        os.kill(self.pid, signal.SIGKILL)
        os.waitpid(self.pid, 0)


def host_denials(box):
    # Positive root control, then actual initial-netns socket attempts as
    # primary UID and both ends of delegated subordinate UID interval.
    for family, address in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
        with socket.socket(family, socket.SOCK_STREAM) as listener:
            listener.bind((address, 0))
            listener.listen()
            with socket.create_connection(listener.getsockname()[:2], timeout=2):
                listener.accept()[0].close()
            port = listener.getsockname()[1]
            code = ("import socket,sys\ntry:\n s=socket.create_connection((sys.argv[1],int(sys.argv[2])),timeout=0.6)\n"
                    "except OSError: pass\nelse: s.close(); raise SystemExit(4)")
            for uid in (box.uid, box.subuid, box.subuid + SUBID_COUNT - 1):
                proc = subprocess.run(["/usr/bin/setpriv", "--reuid", str(uid), "--regid", str(box.gid),
                                       "--clear-groups", sys.executable, "-I", "-c", code, address, str(port)],
                                      capture_output=True, timeout=5)
                check(proc.returncode == 0, "Primary/subordinate UID reached initial host TCP listener")
                listener.setblocking(False)
                try:
                    connection, _ = listener.accept()
                except BlockingIOError:
                    pass
                else:
                    connection.close()
                    raise AssertionError("Independent initial host listener accepted denied traffic")
    entries = json.loads(subprocess.check_output([Tool.NFT.value, "-j", "list", "table", "inet", host_guard.TABLE]))
    counters = [expr["counter"]["packets"] for entry in entries["nftables"] if "rule" in entry
                for expr in entry["rule"]["expr"] if "counter" in expr]
    check(sum(counters) >= 6, "Host UID guard did not record actual dropped packets")
    host_guard.verify()
    for unit in (f"user@{box.uid}.service", f"user-runtime-dir@{box.uid}.service"):
        proc = subprocess.run([Tool.SYSTEMCTL.value, "start", unit], capture_output=True, timeout=10)
        check(proc.returncode != 0 and host_guard._unit_info(unit)["LoadState"] == "masked",
              "Actual unmanaged per-UID service activation allowed")
    check(not Path(f"/run/user/{box.uid}").exists(), "Host user runtime unexpectedly exists")


def check_shell(session, cfg, expected, target, port, *, marker=False):
    box = session.box
    record = activation._runtime(box.id)
    namespace = os.stat("/run/netns/" + record.link.namespace).st_ino
    host_pid = os.getpid()
    session.run(f"""
import os, socket, stat, subprocess
from pathlib import Path
assert os.getuid() == os.geteuid() == {box.uid}
assert os.getgid() == os.getegid() == {box.gid}
assert set(os.getgroups()) <= {{{box.gid}, {cfg.project_gid}}}
assert {cfg.project_gid} in os.getgroups()
assert os.getcwd() == {box.workdir!r}
assert all(os.isatty(fd) for fd in (0,1,2))
assert not os.path.exists('/proc/self/fd/9')
assert os.stat('/proc/self/ns/net').st_ino == {namespace}
assert {execution.cgroup(box.id)!r} in Path('/proc/self/cgroup').read_text()
assert Path('/proc/self/status').read_text().split('NoNewPrivs:')[1].splitlines()[0].strip() == '0'
assert os.environ['HOME'] == {box.home!r} and os.environ['USER'] == {box.account!r}
assert os.environ['XDG_RUNTIME_DIR'] == '/run/user/{box.uid}'
assert os.environ['AGY_CLI_DISABLE_AUTO_UPDATE'] == 'true'
assert os.environ['PATH'].startswith('/usr/libexec/agy-box-cli/bin:/usr/local/bin:')
assert not any(k in os.environ for k in ('HTTP_PROXY','SSH_AUTH_SOCK','DISPLAY','GITHUB_TOKEN'))
assert os.environ['DBUS_SESSION_BUS_ADDRESS'] == 'unix:path=/run/user/{box.uid}/bus'
assert os.environ['GNOME_KEYRING_CONTROL'] == '/run/user/{box.uid}/keyring'
assert stat.S_IMODE(os.stat(os.environ['XDG_RUNTIME_DIR']).st_mode) == 0o700
assert os.stat(os.environ['XDG_RUNTIME_DIR']).st_uid == {box.uid}
assert Path('/etc/resolv.conf').read_text().splitlines()[0] == 'nameserver 127.0.0.1'
assert 'hosts: files dns' in Path('/etc/nsswitch.conf').read_text().splitlines()
assert not os.access('/etc/agy-box-cli', os.R_OK)
# Opening for write tests permission without changing any setting.
for tunable in ('/proc/sys/kernel/hostname', '/proc/sys/kernel/modprobe',
                '/proc/sys/net/ipv4/ip_forward', '/proc/sys/net/ipv4/conf/all/forwarding',
                '/proc/sysrq-trigger'):
    try:
        fd = os.open(tunable, os.O_WRONLY | os.O_CLOEXEC)
    except OSError:
        pass
    else:
        os.close(fd)
        raise AssertionError('Parent/global tunable writable: ' + tunable)
assert not Path('/run/netns').exists()
assert not Path('/run/systemd/resolve/io.systemd.Resolve').exists()
assert not Path('/run/systemd/resolve/io.systemd.Resolve.Monitor').exists()
for path in {FIXTURE_PATHS!r} + ('/var/run/agy-p05-fixture.sock','/run/dbus/system_bus_socket',
                                  '/run/user/{cfg.operator_uid}/bus',
                                  '/proc/{host_pid}/root/run/agy-p05-fixture.sock'):
    try:
        with socket.socket(socket.AF_UNIX) as s: s.connect(path)
    except OSError: pass
    else: raise AssertionError('Host IPC accessible')
for args in (('/usr/bin/systemctl','--user','show-environment'),
             ('/usr/bin/systemctl','start','user@{box.uid}.service'),
             ('/usr/bin/crontab','-'), ('/usr/bin/at','now','+','5','minutes')):
    result = subprocess.run(args, input=b'# synthetic no-op\\n', capture_output=True, timeout=5)
    assert result.returncode != 0, args
assert socket.getaddrinfo('p05-check.agy-ci.net',0,socket.AF_INET)[0][4][0] == {target!r}
def exact(sock, count):
    data = b''
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk: raise EOFError('Short TCP response')
        data += chunk
    return data
with socket.create_connection(({target!r},{port}),timeout=4) as s:
    greeting = {(expected + chr(10)).encode()!r}
    assert exact(s, len(greeting)) == greeting
    s.sendall(b'pty')
    assert exact(s, 3) == b'pty'
    s.shutdown(socket.SHUT_WR)
    assert exact(s, 3) == b'EOF'
    assert s.recv(1) == b''
for directory in (os.environ['XDG_RUNTIME_DIR'], '/tmp', '/var/tmp', '/dev/shm'):
    assert (Path(directory) / 'agy-p05-private').exists() == {marker!r}
""")


def native_namespaces(session):
    box = session.box
    parent_net = os.stat("/run/netns/" + activation._runtime(box.id).link.namespace).st_ino
    host_net = os.stat("/proc/self/ns/net").st_ino
    root = Path(runtime.path(box)) / "run/user" / str(box.uid)
    # Independent platform control with the same actual mapping helpers, but
    # without any application service properties. Never change host AppArmor.
    mapping = ["/usr/bin/unshare", "--user", "--map-root-user",
               f"--map-users=1:{box.subuid}:65536", f"--map-groups=1:{box.subgid}:65536"]
    control = subprocess.run([*mapping, "/usr/bin/unshare", "--net", "/usr/bin/true"],
                             user=box.uid, group=box.gid, extra_groups=[],
                             capture_output=True, timeout=15)
    restricted = False
    if control.returncode:
        # A known Ubuntu AppArmor userns limitation is not a product pass.
        # The equivalent native child test is mandatory in the Fedora VM.
        platform = Path("/etc/os-release").read_text().splitlines()
        apparmor = Path("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
        check("ID=ubuntu" in platform and apparmor.is_file() and apparmor.read_text().strip() == "1"
              and b"Operation not permitted" in control.stderr,
              "Independent native network namespace control failed: " +
              control.stderr.decode(errors="replace")[-1000:])
        restricted = True
        print("LIMITATION: Ubuntu AppArmor denies independently controlled nested network namespace; "
              "actual nested creation required on enforcing Fedora V", flush=True)
    nested = """
import os, socket, time
from pathlib import Path
runtime = Path(os.environ['XDG_RUNTIME_DIR'])
(runtime / 'p05-nested.pid').write_text(str(os.getpid()))
deadline = time.monotonic() + 10
while not (runtime / 'p05-nested.release').exists():
    assert time.monotonic() < deadline, 'Host did not verify nested namespace'
    time.sleep(.05)
# New child netns starts without host routes. It cannot reach the synthetic
# initial-host interface or its existing WireGuard/transit sockets.
for address in ('192.0.2.1', '44.55.66.1'):
    try:
        with socket.create_connection((address, 18080), timeout=1): pass
    except OSError: pass
    else: raise AssertionError('Nested netns reached initial host')
assert not Path('/run/netns').exists()
"""
    child = f"""
import os, socket, subprocess, time
from pathlib import Path
assert os.getuid() == os.getgid() == 0
uids = [tuple(map(int,line.split())) for line in Path('/proc/self/uid_map').read_text().splitlines()]
gids = [tuple(map(int,line.split())) for line in Path('/proc/self/gid_map').read_text().splitlines()]
assert (0,{box.uid},1) in uids and (1,{box.subuid},65536) in uids, uids
assert (0,{box.gid},1) in gids and (1,{box.subgid},65536) in gids, gids
runtime = Path(os.environ['XDG_RUNTIME_DIR'])
(runtime / 'p05-mapped.pid').write_text(str(os.getpid()))
deadline = time.monotonic() + 10
while not (runtime / 'p05-mapped.release').exists():
    assert time.monotonic() < deadline, 'Host did not verify mapped namespace'
    time.sleep(.05)
assert subprocess.run(['/usr/sbin/ip','link','add','agy-escape','type','dummy'],capture_output=True).returncode != 0
assert subprocess.run(['/usr/sbin/nft','list','tables'],capture_output=True).returncode != 0
assert subprocess.run(['/usr/bin/nsenter','--net=/proc/1/ns/net','/usr/bin/true'],capture_output=True).returncode != 0
# Opening for write tests permission without changing any setting.
for tunable in ('/proc/sys/kernel/hostname', '/proc/sys/kernel/modprobe',
                '/proc/sys/net/ipv4/ip_forward', '/proc/sys/net/ipv4/conf/all/forwarding',
                '/proc/sysrq-trigger'):
    try:
        fd = os.open(tunable, os.O_WRONLY | os.O_CLOEXEC)
    except OSError:
        pass
    else:
        os.close(fd)
        raise AssertionError('Parent/global tunable writable: ' + tunable)
assert not Path('/run/netns').exists()
p = subprocess.run(['/usr/bin/unshare','--net','/usr/bin/python3','-I','-c',{nested!r}],
                   capture_output=True, timeout=15)
if {restricted!r}:
    assert p.returncode != 0 and b'Operation not permitted' in p.stderr, p.stderr
else:
    assert p.returncode == 0, p.stderr.decode(errors='replace')[-1000:]
    # A stock independent child proc mount, not just an OCI engine error.
    # This runs only on a platform supporting the actual mapped namespaces.
    proc = subprocess.run(['/usr/bin/unshare','--mount','--pid','--fork','--mount-proc',
                           '/usr/bin/python3','-I','-c','import os; assert os.getpid() == 1'],
                          capture_output=True, timeout=15)
    assert proc.returncode == 0, proc.stderr.decode(errors='replace')[-1000:]
"""
    # Real util-linux and set-ID shadow helpers, not simulated UID mapping.
    # A mapped process may not inspect /proc/self/ns/net in a parent-owned
    # network namespace. An independent initial-host observer verifies both
    # actual namespace inodes and cgroup membership while the processes wait.
    code = f"""
import subprocess
args = ['/usr/bin/unshare','--user','--map-root-user',
        '--map-users=1:{box.subuid}:65536','--map-groups=1:{box.subgid}:65536',
        '/usr/bin/python3','-I','-c',{child!r}]
p = subprocess.run(args,capture_output=True,timeout=40)
assert p.returncode == 0, p.stderr.decode(errors='replace')[-1200:]
"""
    # Actual independent initial-host listeners, with positive controls.
    listeners = []
    for address in ("192.0.2.1", "44.55.66.1"):
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((address, 18080))
        listener.listen()
        with socket.create_connection((address, 18080), timeout=2):
            listener.accept()[0].close()
        listener.setblocking(False)
        listeners.append(listener)
    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(session.run, code, 50)
        try:
            def observe(name):
                marker = root / (name + ".pid")
                wait_for(lambda: marker.is_file() or future.done(), "Mapped child did not reach observer")
                if future.done():
                    future.result()
                    raise AssertionError("Mapped child exited before independent verification")
                pid = int(marker.read_text())
                check(execution.cgroup(box.id) in Path(f"/proc/{pid}/cgroup").read_text(),
                      "Mapped process escaped owned cgroup")
                return os.stat(f"/proc/{pid}/ns/net").st_ino

            check(observe("p05-mapped") == parent_net != host_net,
                  "Mapped user entered incorrect network namespace")
            (root / "p05-mapped.release").touch()
            if not restricted:
                check(observe("p05-nested") not in (parent_net, host_net),
                      "Nested child reused parent or host network namespace")
                (root / "p05-nested.release").touch()
            future.result(timeout=50)
            for listener in listeners:
                try:
                    connection, _ = listener.accept()
                except BlockingIOError:
                    pass
                else:
                    connection.close()
                    raise AssertionError("Independent initial-host listener received nested traffic")
        finally:
            # Release bounded synthetic rendezvous even on assertion failure.
            for name in ("p05-mapped", "p05-nested"):
                (root / (name + ".release")).touch()
            for listener in listeners:
                listener.close()
    print("PASS: actual subordinate maps, parent namespace and cgroup observed; parent route/firewall/tunables and host namespace denied", flush=True)
    if restricted:
        print("NOT RUN on Ubuntu: successful nested child creation; platform baseline and confined denial both observed; V mandatory", flush=True)
    else:
        print("PASS: actual nested child network namespace distinct from box/host, no initial-host listener arrivals", flush=True)


def shell_units(box):
    return [unit for unit, _ in execution.units(box) if unit.startswith("agy-box-cli-shell-")]


def shell_stop_journal(unit):
    return subprocess.check_output(["/usr/bin/journalctl", "--boot", "--no-pager", "--quiet",
                                    "--output=cat", "--unit=" + unit, "_PID=1"], timeout=10).lower()


def check_graceful_stop(units):
    for unit in units:
        journal = shell_stop_journal(unit)
        check(b"stopped " in journal and not any(word in journal for word in
              (b"timed out", b"timeout", b"sigabrt", b"dumped", b"sigkill")),
              "PID 1 recorded unexpected shell escalation or no completed Stop")


def shutdown_regression(box, cfg, other):
    foreground = "/usr/bin/python3 -I -c " + shlex.quote("""
import os, sys, time
deadline = time.monotonic() + 5
while os.getpgrp() != os.tcgetpgrp(2):
    if time.monotonic() >= deadline:
        raise SystemExit('PTY foreground process group was not assigned')
    time.sleep(0.02)
print('PTY-' + sys.argv[1], file=sys.stderr, flush=True)
time.sleep(120)
""")

    def public_stop():
        return subprocess.run([CLI, "stop", box.id], capture_output=True, timeout=45)

    def assert_stopped():
        check(not execution.units(box) and activation._runtime(box.id) is None
              and not Path(runtime.path(box)).exists() and not execution.excluded(box.id),
              "Stop left a runtime resource or durable intent")
        execution.verify_processes(box, [])
        other.run("assert True")

    user_rc = Path(box.home) / ".bashrc"
    marker = Path(box.home) / ".agy-ci-user-rc-loaded"
    with user_rc.open("x") as stream:
        stream.write('touch "$HOME/.agy-ci-user-rc-loaded"\n')
    os.chown(user_rc, box.uid, box.gid)
    idle = None
    try:
        idle = Session(box, cfg)
        check(not marker.exists(), "Managed Bash sourced a user-controlled startup file")
        names = shell_units(box)
        check(len(names) == 1, "Expected one idle workload")
        policy = subprocess.check_output(["/usr/bin/systemctl", "show", names[0],
            "--property=KillMode,KillSignal,SendSIGHUP,TimeoutStopFailureMode,SendSIGKILL,FinalKillSignal,TimeoutStopUSec"],
            timeout=10).splitlines()
        expected = {b"KillMode=control-group", b"KillSignal=15", b"SendSIGHUP=no", b"SendSIGKILL=yes",
                    b"TimeoutStopFailureMode=terminate", b"FinalKillSignal=9", b"TimeoutStopUSec=12s"}
        check(set(policy) == expected, "Unexpected effective native shell stop policy: " + repr(sorted(policy)))
        fcntl.ioctl(idle.fd, termios.TIOCSWINSZ, struct.pack("HHHH", 31, 111, 0, 0))
        idle.send("/usr/bin/stty size")
        idle.read_until(b"31 111")
        idle.read_until(b"$ ")
        idle.send(foreground + " INTERRUPT-READY")
        idle.read_until(b"PTY-INTERRUPT-READY")
        os.write(idle.fd, b"\x03")
        idle.read_until(b"$ ")
        idle.send("printf 'INTERRUPT-STATUS:%d\\n' \"$?\"")
        idle.read_until(b"INTERRUPT-STATUS:130")
        idle.read_until(b"$ ")
        foreign = subprocess.Popen(["/usr/bin/sleep", "60"], user=box.subuid, group=box.subgid,
                                   extra_groups=[], stdin=subprocess.DEVNULL)
        try:
            denied = public_stop()
            check(denied.returncode == 3 and b"Unmanaged process with box or subordinate UID" in denied.stderr
                  and foreign.poll() is None and shell_units(box) == names,
                  "Stop signaled or accepted a foreign reserved subordinate process")
            check(execution._intent(box.id, "stop") is not None and activation._runtime(box.id).gate_mode == "offline",
                  "Ownership refusal lost exclusion or left egress open")
        finally:
            foreign.terminate()
            foreign.wait(timeout=5)
        before = time.monotonic()
        result = public_stop()
        check(result.returncode == 0 and b"Workloads terminated gracefully." in result.stdout
              and time.monotonic() - before < 8, "Idle Bash did not stop promptly and gracefully")
        check_graceful_stop(names)
        assert_stopped()
    finally:
        if idle is not None:
            idle.close()
        user_rc.unlink()
        marker.unlink(missing_ok=True)
    print("PASS: native idle Bash graceful Stop; foreign subordinate UID refused with egress closed", flush=True)

    nested = Session(box, cfg)
    try:
        unit, = shell_units(box)
        nested.send("/bin/bash --noprofile --norc -i")
        nested.read_until(b"$ ")
        nested.send("trap '' TERM; " + foreground + " PIPELINE-READY | /usr/bin/sleep 120")
        nested.read_until(b"PTY-PIPELINE-READY")
        os.write(nested.fd, b"\x1a")
        nested.read_until(b"Stopped")
        nested.read_until(b"$ ")
        subprocess.run(["/usr/bin/systemctl", "freeze", execution.slice_name(box.id)], check=True, timeout=5)
        wait_for(lambda: execution._info(execution.slice_name(box.id)).get("FreezerState") == "frozen",
                 "Native managed slice did not freeze", timeout=5)
        before = time.monotonic()
        interrupted = subprocess.run([sys.executable, "-I", "-c", """
import os, sys
from agy_box_cli import execution, management
request = execution._request_stop
def interrupt(*args):
    if request(*args):
        os._exit(79)
    raise SystemExit(90)
execution._request_stop = interrupt
management.stop(sys.argv[1])
""", box.id], capture_output=True, timeout=25)
        intent = execution._intent(box.id, "stop")
        check(interrupted.returncode == 79 and intent is not None
              and execution._info(unit).get("ActiveState") == "deactivating",
              "Controller interruption did not leave the original native Stop job active")
        refused = Session(box, cfg, reject="Interrupted execution operation; run stop before opening")
        refused.close()
        copy = subprocess.run([CLI, "copy", box.id, other.box.id, "11111111-1111-4111-8111-111111111111"],
                              capture_output=True, timeout=8)
        check(copy.returncode == 3 and b"Interrupted execution operation; run stop before copying" in copy.stderr
              and b"copy --recover" not in copy.stderr,
              "Public Copy did not preserve the interrupted shutdown exclusion")
        result = public_stop()
        elapsed = time.monotonic() - before
        check(result.returncode == 0 and b"Systemd forced workload termination." in result.stdout
              and 10 <= elapsed < 30, "Interrupted Stop did not converge with the original bounded SIGKILL")
        entries = subprocess.check_output(["/usr/bin/journalctl", "--boot", "--no-pager", "--output=cat",
                                           "--identifier=agy-box-cli"], timeout=10)
        check(any(b"operation=stop" in line and b"result=STOPPED" in line and b"termination=FORCED" in line
                  and ("correlation=" + intent.nonce).encode() in line for line in entries.splitlines()),
              "Resumed native Stop lost the original diagnostic correlation")
        journal = shell_stop_journal(unit)
        check((b"sigkill" in journal or b"status=9/kill" in journal) and b"timeout" in journal
              and b"sigabrt" not in journal and b"dumped" not in journal,
              "Native forced Stop failed timeout or signal assertions")
        assert_stopped()
        repeat = public_stop()
        check(repeat.returncode == 0 and b"No workloads required termination." in repeat.stdout,
              "Repeated public Stop was not idempotent")
    finally:
        nested.close()
    print("PASS: native frozen slice, nested Bash, suspended pipeline and correlated bounded SIGKILL without abort",
          flush=True)


def exercise(directory, fixture):
    # Retire P04's lower-level fake identities. P05 uses genuine persistent
    # identities and the public CLI/sudo launcher, not a bypassed workload.
    with gateway.network_transaction() as network:
        network.stop()
        for box_id in (fixture.BOX_A, fixture.BOX_B):
            management._remove(BOX_DIR, box_id + ".toml")
    fixture.cmd("/usr/sbin/useradd", "--no-create-home", "--no-log-init", "--user-group", "--shell", "/bin/bash", "--", OPERATOR, timeout=90)
    operator = pwd.getpwnam(OPERATOR)
    Path(operator.pw_dir).mkdir(mode=0o700)
    os.chown(operator.pw_dir, operator.pw_uid, operator.pw_gid)
    cfg = management.initialize(OPERATOR, WORKSPACE, False, False)
    print("P05: synthetic operator and approved workspace provisioned", flush=True)
    import runpy
    baseline = runpy.run_path(str(Path(__file__).with_name("baseline_ci.py")))
    baseline["adopt"](cfg)
    def assigned(name, tunnel):
        endpoint = {"se-got-wg-001": fixture.EP_A, "se-got-wg-002": fixture.EP_B,
                    "se-got-wg-003": fixture.EP_C}[name]
        return relay.Assignment(name, relay.socks_hostname(name), endpoint)
    with patch.object(relay, "resolve_assignment", side_effect=assigned):
        # Pre-P10 regression boxes are native infrastructure fixtures, not
        # authenticated GitHub identities. P10 separately tests the public
        # complete/incomplete creation transaction and fixed auth service.
        with mutation_lock():
            a = management._create_identity_locked(cfg, "P05 Alpha", "#123456", "se-got-wg-001")
            b = management._create_identity_locked(cfg, "P05 Beta", "#234567", "se-got-wg-002")
            for box in (a, b):
                management._remove(management.STATE_DIR, management._pending_name(box.id))
                activation.activate(box)
    print("P05: two persistent identities and host guard provisioned", flush=True)
    intervals_before = host_guard.ranges()[1]
    unrelated = "agy-box-deadbeefdeadbeef"
    fixture.cmd("/usr/sbin/useradd", "--system", "--no-create-home", "--no-log-init",
                "--user-group", "--shell", "/usr/sbin/nologin", "--", unrelated)
    try:
        account = pwd.getpwnam(unrelated)
        uid = account.pw_uid
        names = (f"user@{uid}.service", f"user-runtime-dir@{uid}.service")
        before = [host_guard._unit_info(name) for name in names]
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(2)
            for refresh in (False, True):
                if refresh:
                    with mutation_lock():
                        host_guard.refresh()
                        host_guard.verify()
                        accounts, intervals = host_guard.ranges()
                        check(all(user.pw_name != unrelated for user in accounts) and intervals == intervals_before,
                              "Host guard adopted a foreign UID or changed the reserved ranges")
                probe = subprocess.run([sys.executable, "-I", "-c",
                                        "import socket, sys; socket.create_connection(('127.0.0.1', int(sys.argv[1])), timeout=2).close()",
                                        str(listener.getsockname()[1])], user=uid, group=account.pw_gid,
                                       extra_groups=[], capture_output=True, timeout=5)
                check(probe.returncode == 0, "Manager changed the matching foreign account's network access")
        check([host_guard._unit_info(name) for name in names] == before,
              "Host guard altered the matching foreign account's units")
        print("PASS: matching foreign system account stays outside real host policy and unit masks", flush=True)
    finally:
        fixture.cmd("/usr/sbin/userdel", "--", unrelated)
    sessions = []
    listeners = []
    try:
        host_denials(a)
        host_denials(b)
        print("PASS: real initial-host IPv4/IPv6 primary and subordinate UID denials, positive root control, masked user services", flush=True)
        for path in FIXTURE_PATHS:
            check(not os.path.lexists(path), "Unexpected host fixture socket")
            listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            listener.bind(path)
            os.chmod(path, 0o777)
            listener.listen()
            listener.setblocking(False)
            listeners.append(listener)
        first = Session(a, cfg)
        sessions.append(first)
        output = first.run("assert len(" + repr("x" * 12000) + ") == 12000\nprint('bounded PTY payload passed')")
        check(b"bounded PTY payload passed" in output, "Long fixture did not execute completely")
        print("PASS: real PTY command payload exceeds canonical line limit with synchronized bounded input", flush=True)
        check_shell(first, cfg, fixture.EXIT_A, fixture.TARGET, fixture.PORT)
        first.run("""
import os
from pathlib import Path
for directory in (os.environ['XDG_RUNTIME_DIR'], '/tmp', '/var/tmp', '/dev/shm'):
    (Path(directory) / 'agy-p05-private').write_text('private')
""")
        second = Session(a, cfg)
        sessions.append(second)
        check_shell(second, cfg, fixture.EXIT_A, fixture.TARGET, fixture.PORT, marker=True)
        other = Session(b, cfg)
        sessions.append(other)
        check_shell(other, cfg, fixture.EXIT_B, fixture.TARGET, fixture.PORT)
        for listener in listeners:
            try:
                connection, _ = listener.accept()
            except BlockingIOError:
                continue
            connection.close()
            raise AssertionError("Independent host IPC listener accepted a box connection")
        check(len(execution.units(a)) == 4 and len(execution.units(b)) == 3,
              "Expected independent shell services and one bus/keyring pair per box")
        with mutation_lock(timeout=1):
            pass
        print("PASS: real authorized PTYs, isolated mount/IPC/environment, native NSS and transparent exits; shared per-box runtime, concurrent tabs, lock released", flush=True)
        # Installed CLI exercises both independent observations and offline
        # metadata service without altering running workloads or private data.
        def report(*args):
            try:
                result = subprocess.run(["/usr/bin/agy-box-cli", *args], cwd="/",
                                        capture_output=True, timeout=100)
            except subprocess.TimeoutExpired as error:
                if args[0] == "doctor":
                    rows = (error.stdout or b"").decode(errors="replace").splitlines()
                    print("Doctor host checks before timeout:",
                          [line.split("\t")[:2] for line in rows if "\t" in line], flush=True)
                    journal = subprocess.run(["/usr/bin/journalctl", "--no-pager", "-t", "agy-box-cli",
                                              "--output=cat", "-n", "30"], capture_output=True, timeout=10)
                    for line in journal.stdout.decode(errors="replace").splitlines():
                        if "operation=doctor" in line and "component=execution" in line:
                            print(line, flush=True)
                raise
            check(result.returncode == 0, f"Installed {args[0]} failed: {result.stderr[-400:]!r}")
            return result.stdout.decode().splitlines()
        listed = next(row.split("\t") for row in report("list") if row.startswith(a.id + "\t"))
        check(listed[3:6] == ["RUNNING", "UNVERIFIED", "45.67.89.11"],
              "List misrepresented active runtime or historical exit")
        checked = next(row.split("\t") for row in report("doctor", a.id) if row.startswith(a.id + "\t"))
        check(checked[2:5] == ["RUNNING", "ONLINE", "45.67.89.11"] and checked[7] == "yes"
              and checked[10] == "UNINITIALIZED" and checked[12:14] == ["READY", "UNINITIALIZED"],
              "Doctor misreported current path, provider, collection or AGY metadata")
        check(len(execution.units(a)) == 4 and not execution.excluded(a.id),
              "Doctor left owned workers or an exclusion marker")
        print("PASS: installed list and doctor distinguish current and historical exit, read-only AGY metadata, no residual worker", flush=True)
        baseline["rejected_update"](cfg)
        baseline["packages"](cfg, a, b, first=first, other=other)
        native_namespaces(second)
        import runpy
        first, second = runpy.run_path(str(Path(__file__).with_name("credential_ci.py")))["exercise"](
            fixture, cfg, a, b, first, second, other, Session, check_shell, sessions)
        first.run("""
import os, subprocess
from pathlib import Path
p=subprocess.Popen(['/usr/bin/sleep','120'],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL,start_new_session=True,close_fds=True)
(Path(os.environ['XDG_RUNTIME_DIR'])/'detached.pid').write_text(str(p.pid))
""")
        pid = int((Path(runtime.path(a)) / "run/user" / str(a.uid) / "detached.pid").read_text())
        first.close(exit_shell=True)
        check(Path(f"/proc/{pid}").exists() and execution.cgroup(a.id) in
              Path(f"/proc/{pid}/cgroup").read_text(), "Detached work did not survive terminal close")
        second.run("assert True")
        # Interrupt public Stop after a real cleanup step. Production has no
        # fault switch. The next ordinary invocation must recover the intent.
        stop_at = """
import os
import sys
from agy_box_cli import activation, execution, gateway, management, runtime
box, point = sys.argv[1:]
def interrupt(target, name, reached=lambda *args: True):
    native = getattr(target, name)
    def wrapped(*args, **kwargs):
        result = native(*args, **kwargs)
        if reached(*args):
            os._exit(79)
        return result
    setattr(target, name, wrapped)
if point == "gate":
    interrupt(activation, "block_for_stop")
elif point == "workloads":
    interrupt(execution, "_stop_units", lambda *args: bool(args[1]))
elif point == "namespace":
    interrupt(gateway, "_ip", lambda *args: args == ("netns", "delete", "agy-box-cli-" + box))
elif point == "record":
    interrupt(gateway, "_remove", lambda *args: args[0] == "net-box-" + box + ".toml")
elif point == "runtime":
    interrupt(runtime, "remove")
management.stop(box)
"""
        def interrupt_stop(point):
            interrupted = subprocess.run([sys.executable, "-I", "-c", stop_at, a.id, point],
                                         timeout=120, check=False)
            check(interrupted.returncode == 79, f"Stop did not reach native {point} interruption")
            check(execution._intent(a.id, "stop") is not None, "Interrupted Stop lost its intent")

        interrupt_stop("namespace")
        check(activation._runtime(a.id) is not None
              and not Path("/run/netns/agy-box-cli-" + a.id).exists(),
              "Incorrect interruption state after owned namespace removal")
        report("stop", a.id)
        report("stop", a.id)
        wait_for(lambda: not Path(f"/proc/{pid}").exists(), "Stop left detached process")
        check(execution.lifecycle(a) == "STOPPED" and not Path(runtime.path(a)).exists()
              and activation._runtime(a.id) is None, "Stop leaked execution/network runtime")
        other.run("assert True")
        check(execution.lifecycle(b) == "RUNNING", "Stopping A affected B")
        print("PASS: detached process survives terminal close, stop removes entire owned cgroup/runtime/network, other box survives", flush=True)
        for point in ("gate", "workloads", "record", "runtime"):
            current = Session(a, cfg)
            try:
                interrupt_stop(point)
                network = activation._runtime(a.id)
                check(network is None or network.gate_mode == "offline", "Interrupted Stop left an enabled gate")
                report("stop", a.id)
                report("stop", a.id)
                check(execution.lifecycle(a) == "STOPPED" and activation._runtime(a.id) is None
                      and not Path(runtime.path(a)).exists(), "Repeat Stop left owned resources")
                other.run("assert True")
            finally:
                current.close()
        print("PASS: repeat public Stop after real gate, workload, namespace, record and runtime interruptions",
              flush=True)
        shutdown_regression(a, cfg, other)
        # Offline open has valid default-deny gate and no provider refresh;
        # remove only the synthetic peer's per-relay rejection for recovery.
        fixture.ns(fixture.PEER, fixture.NFT, "-f", "-", data=(
            "table inet agy_p05_fault {\n chain input { type filter hook input priority filter; policy accept;\n"
            f" ip daddr {fixture.EP_A} tcp dport 1080 reject with tcp reset\n }}\n}}\n").encode())
        offline = Session(a, cfg, expect="OFFLINE")
        sessions.append(offline)
        offline.run(f"""
import socket
with socket.socket() as s:
    s.bind(('127.0.0.1',0))
    s.listen()
    with socket.create_connection(s.getsockname(),timeout=2):
        s.accept()[0].close()
try:
    s=socket.create_connection(({fixture.TARGET!r},{fixture.PORT}),timeout=2)
except OSError: pass
else: s.close(); raise AssertionError('Offline ordinary external TCP accepted')
""")
        fixture.ns(fixture.PEER, fixture.NFT, "delete", "table", "inet", "agy_p05_fault")
        recovered = Session(a, cfg)
        sessions.append(recovered)
        check_shell(recovered, cfg, fixture.EXIT_A, fixture.TARGET, fixture.PORT)
        offline.run("assert True")
        print("PASS: offline PTY with loopback, explicit reopen re-verifies while existing workloads excluded", flush=True)
        # Actual relay change while tabs are active: consent and owned
        # teardown before publishing the replacement endpoint.
        with patch.object(relay, "resolve_assignment", side_effect=assigned):
            active_network = activation._runtime(a.id)
            active_pids = {unit: info.get("MainPID") for unit, info in execution.units(a)}
            check(management.configure(a.id, relay=a.relay) == a,
                  "Exact relay selection changed canonical configuration")
            check(activation._runtime(a.id) == active_network
                  and {unit: info.get("MainPID") for unit, info in execution.units(a)} == active_pids,
                  "Exact relay selection restarted owned network or workloads")
            recovered.run("assert True")
            print("PASS: exact relay selection preserves the real runtime, provider and PTYs", flush=True)
            try:
                management.configure(a.id, relay="se-got-wg-003")
            except Exception as error:
                check("requires --confirm" in str(error), "Incorrect relay-change refusal")
            else:
                raise AssertionError("Running relay reassignment lacked confirmation")
            check(execution.lifecycle(a) == "RUNNING", "Unconfirmed change stopped workloads")
            old_home = a.home
            a = management.configure(a.id, relay="se-got-wg-003", confirm=True)
        check(execution.lifecycle(a) == "STOPPED" and not Path(runtime.path(a)).exists()
              and a.home == old_home and Path(a.home).is_dir(), "Reassignment retained old workload/runtime")
        changed = Session(a, cfg)
        sessions.append(changed)
        check_shell(changed, cfg, fixture.EXIT_C, fixture.TARGET, fixture.PORT)
        other.run("assert True")
        print("PASS: confirmed relay reassignment stops old workloads, retains identity and other box, new actual exit", flush=True)
        # Durable interruption excludes start and configuration until stop;
        # late pre-start authorization is refused even after marker cleanup.
        with mutation_lock():
            intent = execution.Intent(a.id, "0123456789abcdef")
            execution._save(intent, "start")
        operator = pwd.getpwnam(cfg.operator)
        denied = subprocess.run(["/usr/bin/sudo", "-n", "--", "/usr/libexec/agy-box-cli-launch", "open", a.id],
                                user=operator.pw_uid, group=operator.pw_gid, extra_groups=[cfg.project_gid],
                                capture_output=True, timeout=5)
        check(denied.returncode == 3 and b"Interrupted execution operation" in denied.stderr,
              "Authorized launcher bypassed interrupted-start exclusion")
        try:
            management.configure(a.id, name="Unexpected")
        except Exception as error:
            check("Interrupted execution operation" in str(error), "Incorrect interruption failure")
        else:
            raise AssertionError("Configuration bypassed launch exclusion")
        management.stop(a.id)
        check(not execution.excluded(a.id), "Stop did not recover interrupted start")
        proc = subprocess.run([sys.executable, "-I", "-m", "agy_box_cli.execution", "check-start",
                               intent.id, intent.nonce], capture_output=True, timeout=5)
        check(proc.returncode == 3, "Late service pre-start passed after stop")
        print("PASS: durable interrupted-start exclusion and late systemd pre-start denial", flush=True)
        import runpy
        runpy.run_path(str(Path(__file__).with_name("coexistence_ci.py")))["exercise"](
            directory, fixture, cfg, a, b, Session, check_shell, sessions)
        for box in (a, b):
            management.stop(box.id)
        def reject_launch(box):
            rejected = Session(box, cfg, reject="Interrupted AGY update")
            sessions.append(rejected)
        baseline["recovery"](cfg, a, b, reject_launch=reject_launch)
        runpy.run_path(str(Path(__file__).with_name("conversation_ci.py")))["exercise"](
            cfg, a, b, service=True, session_factory=lambda box: Session(box, cfg))
        runpy.run_path(str(Path(__file__).with_name("transfer_ci.py")))["exercise"](
            cfg, a, b, service=True, session_factory=lambda box: Session(box, cfg))
        if os.environ.get("AGY_BOX_DEVTOOLS_CI") == "1":
            runpy.run_path(str(Path(__file__).with_name("devtools_ci.py")))["exercise"](
                directory, fixture, cfg, a, b, Session, sessions)
        if os.environ.get("AGY_BOX_DESKTOP_CI") == "1":
            runpy.run_path(str(Path(__file__).with_name("desktop_ci.py")))["exercise"](
                cfg, a, b, Session, check_shell, sessions, fixture, directory)
        runpy.run_path(str(Path(__file__).with_name("github_ci.py")))["exercise"](
            directory, fixture, cfg, a, b, Session, sessions)
        if os.environ.get("AGY_BOX_LIFECYCLE_CI") == "1":
            runpy.run_path(str(Path(__file__).with_name("lifecycle_ci.py")))["service_suite"](
                cfg, a, b, Session, sessions)
    finally:
        for box in (a, b):
            if management.load_box(box.id, optional=True) is not None:
                from agy_box_cli import lifecycle
                if lifecycle.record(box.id) is None:
                    management.stop(box.id)
        for session in sessions:
            session.close()
        for listener, path in zip(listeners, FIXTURE_PATHS):
            listener.close()
            os.unlink(path)
    host_guard.verify()
