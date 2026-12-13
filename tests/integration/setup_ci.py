"""Actual bundled installer in a disposable enforcing Fedora KDE guest.

The only GitHub service substitute is an authenticated HTTPS fixture on the
guest's loopback, with a fixture-only CA and synthetic operator credential.
No real provider key/token or operator filesystem is used.
"""
import hashlib
from contextlib import contextmanager, nullcontext
import http.server
import json
import os
from pathlib import Path
import pty
import pwd
import re
import runpy
import select
import signal
import ssl
import stat
import subprocess
import sys
import tempfile
import termios
import threading
import time
import tomllib
from types import SimpleNamespace
from unittest.mock import patch


def check(ok, label):
    if not ok:
        raise AssertionError(label)


def command(*args, data=None, allowed=(0,), timeout=180, **who):
    result = subprocess.run(args, input=data, capture_output=True, timeout=timeout, **who)
    check(result.returncode in allowed, "Native setup fixture failed: " + args[0])
    return result.stdout


def owned_file(path, data, user, mode=0o600):
    path.parent.mkdir(parents=True, exist_ok=True)
    for parent in path.parents:
        if parent == Path(user.pw_dir):
            break
        os.chown(parent, user.pw_uid, user.pw_gid)
    path.write_bytes(data)
    path.chmod(mode)
    os.chown(path, user.pw_uid, user.pw_gid)


def drive(bundle, action, prompts, user, *, expected, hidden=(), required=(), forbidden=(), timeout=1000,
          wayland_display="wayland-0"):
    """Drive the public Bash entrypoint through a real PTY, never log transcript."""
    runtime = "/run/user/" + str(user.pw_uid)
    env = {"HOME": user.pw_dir, "USER": user.pw_name, "LOGNAME": user.pw_name,
           "PATH": "/usr/bin:/usr/sbin:/usr/local/bin", "LANG": "C.UTF-8",
           "TERM": "xterm", "XDG_RUNTIME_DIR": runtime,
           "WAYLAND_DISPLAY": wayland_display, "XDG_SESSION_TYPE": "wayland",
           "DBUS_SESSION_BUS_ADDRESS": "unix:path=" + runtime + "/bus"}
    pid, master = pty.fork()
    if pid == 0:
        try:
            os.setgroups(os.getgrouplist(user.pw_name, user.pw_gid))
            os.setgid(user.pw_gid)
            os.setuid(user.pw_uid)
            os.chdir(bundle)
            os.execve("/usr/bin/bash", ["/usr/bin/bash", str(bundle / "install.sh"), *action], env)
        except BaseException:
            os._exit(127)
    exit_status = None
    def poll():
        nonlocal exit_status
        if exit_status is None:
            ended, status = os.waitpid(pid, os.WNOHANG)
            if ended:
                exit_status = os.waitstatus_to_exitcode(status)
        return exit_status

    output = bytearray()
    sent = 0
    position = 0
    deadline = time.monotonic() + timeout
    try:
        while time.monotonic() < deadline:
            if select.select([master], [], [], 0.1)[0]:
                try:
                    chunk = os.read(master, 16384)
                except OSError:
                    break
                if not chunk:
                    break
                output.extend(chunk)
                check(len(output) <= 8 * 1024 * 1024, "Installer output exceeded fixture bound")
                for marker in forbidden:
                    check(marker not in output, "Unexpected setup prompt: " + marker.decode("ascii"))
            if sent < len(prompts):
                marker, answer = prompts[sent]
                index = output.find(marker, position)
                if index >= 0:
                    if marker == b"Paste now":
                        check(not (termios.tcgetattr(master)[3] & termios.ECHO),
                              "WireGuard paste offered before disabling echo")
                        for filename in ("cmdline", "environ"):
                            raw = Path(f"/proc/{pid}/{filename}").read_bytes()
                            check(not any(item in raw for item in hidden),
                                  "Secret appeared in installer process arguments/environment")
                    remaining = memoryview(answer)
                    while remaining:
                        remaining = remaining[os.write(master, remaining):]
                    sent += 1
                    position = index + len(marker)
            if poll() is not None and not select.select([master], [], [], 0)[0]:
                break
        end = time.monotonic() + 5
        while poll() is None and time.monotonic() < end:
            time.sleep(0.1)
        result = poll()
        if result != expected or sent != len(prompts):
            # Fixed categories only. Fixture never publishes a transcript,
            # even if a future regression accidentally echoes private input.
            categories = (b"Native operation refused", b"Native operation unavailable", b"Native operation timed out",
                          b"qualified RPM transaction", b"manager setup-status", b"manager list",
                          b"manager init", b"retaining native package removal",
                          b"Qualified RPM bytes changed", b"Qualified RPM package identity mismatch",
                          b"Invalid qualified RPM source", b"Package appeared before install",
                          b"sudo: a terminal is required", b"sudo: a password is required",
                          b"sudo: ", b"Failed to resolve", b"Error:", b"Installation incomplete",
                          b"Setup incomplete", b"Resolver SELinux policy: ERROR", b"AGY_BINARY: ERROR",
                          b"PACKAGE_MAINTENANCE: ERROR", b"HOST_GUARD: ERROR", b"BOX_STATE: ERROR",
                          b"INVENTORY: ERROR", b"BROWSER: ERROR", b"INITIALIZATION: ERROR",
                          b"WORKSPACE: ERROR", b"WIREGUARD: ERROR", b"Package/dependency verification: ERROR",
                          b"Cannot authenticate qualification through GitHub",
                          b"GitHub did not confirm the pinned full qualification",
                          b"GitHub qualification does not authenticate these exact distribution bytes",
                          b"Bundle does not match the pinned qualification",
                          b"GITHUB_SOURCE: ERROR", b"KDE_WAYLAND: ERROR")
            print("Synthetic installer failure categories:", [x.decode() for x in categories if x in output], flush=True)
            codes = re.findall(rb"Native operation refused \((manager [a-z-]+|qualified RPM transaction|native command), exit (-?[0-9]+)\)", output)
            print("Synthetic installer native exit codes:", [(a.decode(), int(b)) for a, b in codes], flush=True)
            if b"manager setup-status" in output and Path("/usr/bin/agy-box-cli").is_file():
                probe = subprocess.run(["/usr/bin/agy-box-cli", "setup-status"],
                                       capture_output=True, timeout=20)
                print("Independent root setup-status exit:", probe.returncode, flush=True)
                # No traceback text or command output; only fixed exception
                # categories and manager module line numbers.
                locations = re.findall(rb'File "[^"\n]*/agy_box_cli/([a-z_]+\.py)", line ([0-9]+)', probe.stderr)
                print("Manager failure locations:", [(a.decode(), int(b)) for a, b in locations], flush=True)
                print("Manager failure categories:", [x.decode() for x in
                      (b"Invalid management audit action", b"Protected state or native account resources unavailable",
                       b"Management directory must have mode 0700", b"Untrusted management directory",
                       b"PermissionError", b"ModuleNotFoundError", b"AttributeError", b"ImportError")
                      if x in probe.stderr], flush=True)
            if b"AGY_BINARY: ERROR" in output or b"manager agy-binary" in output:
                from agy_box_cli import agy_binary, management
                from agy_box_cli.state import StateError
                run = subprocess.run

                def version_status(argv, *args, **kwargs):
                    if argv[0] == "/usr/bin/systemd-run":
                        argv = (*argv[:1], "--unit=agy-ci-version-probe", *argv[1:])
                        kwargs["stderr"] = subprocess.PIPE
                    result = run(argv, *args, **kwargs)
                    if argv[0] == "/usr/bin/systemd-run":
                        print("Independent native version worker status:", result.returncode, flush=True)
                        print("Independent native version failure categories:", [value.decode() for value in (
                            b"Failed to parse", b"Invalid argument", b"Invalid address family",
                            b"Failed to start", b"Permission denied", b"ModuleNotFoundError", b"ImportError")
                            if value in result.stderr], flush=True)
                    return result

                try:
                    with patch.object(agy_binary.subprocess, "run", version_status):
                        version = agy_binary.verify_usable(management.load_config())
                    print("Independent native version check:", bool(version), flush=True)
                except StateError as error:
                    print("Independent native version check:", str(error), flush=True)
                journal = run(["/usr/bin/journalctl", "--no-pager", "-u", "agy-ci-version-probe",
                               "--output=cat", "-n", "15"], capture_output=True, timeout=10).stdout
                print("Independent native version unit statuses:", re.findall(rb"status=[0-9]+/[A-Z]+", journal),
                      flush=True)
        check(sent == len(prompts), f"Installer {action} missed prompt {sent}/{len(prompts)} (exit={result})")
        check(result == expected, f"Installer {action} returned {result}, expected {expected}")
        check(not any(item in output for item in hidden), "Private input appeared in installer transcript")
        for marker in required:
            check(marker in output, "Expected installer diagnostic absent: " + marker.decode("ascii"))
        for marker in forbidden:
            check(marker not in output, "Unexpected setup prompt: " + marker.decode("ascii"))
        return result
    finally:
        if poll() is None:
            os.killpg(pid, signal.SIGTERM)
            end = time.monotonic() + 5
            while poll() is None and time.monotonic() < end:
                time.sleep(0.1)
            if poll() is None:
                os.killpg(pid, signal.SIGKILL)
                os.waitpid(pid, 0)
        os.close(master)
        output[:] = b"\0" * len(output)


def setup_wg():
    private = command("/usr/bin/wg", "genkey").strip()
    peer = command("/usr/bin/wg", "genkey").strip()
    public = command("/usr/bin/wg", "pubkey", data=peer + b"\n").strip()
    config = (b"[Interface]\nPrivateKey = " + private +
              b"\nAddress = 10.64.10.1/32\n\n[Peer]\nPublicKey = " + public +
              b"\nEndpoint = 192.0.2.2:51820\nAllowedIPs = 0.0.0.0/0\n")
    return config, private


def qualification_fixture(bundle, directory):
    """Serve controlled GitHub evidence over actual TLS in the disposable guest."""
    record = dict(line.split("=", 1) for line in (bundle / "qualification.txt").read_text().splitlines())
    installer = runpy.run_path(str(bundle / "install.sh"))
    evidence = installer["acceptance_digest"](record)
    responses = {}

    def proof(run, attempt, workflow, names):
        origin = f"/repos/Neb963/agy-box-cli/actions/runs/{run}/attempts/{attempt}"
        responses[origin] = {
            "id": int(run), "run_attempt": int(attempt), "head_sha": record["source_commit"],
            "head_branch": "main", "head_repository": {"full_name": "Neb963/agy-box-cli"},
            "path": ".github/workflows/" + workflow, "event": "workflow_dispatch",
            "status": "completed", "conclusion": "success",
        }
        responses[origin + "/jobs?per_page=50"] = {
            "total_count": len(names),
            "jobs": [{"name": name, "head_sha": record["source_commit"], "status": "completed",
                      "conclusion": "success"} for name in sorted(names)],
        }

    proof(record["qualification_run"], record["qualification_attempt"], "fedora.yml",
          installer["guest_jobs"](record["fedora"]) | {f"Fedora {record['fedora']} acceptance evidence " + evidence})
    refs = installer["ci_references"](record["ci_evidence"])
    for index, (run, attempt) in enumerate(refs):
        if len(refs) == 1:
            names = installer["ci_jobs"](record["fedora"])
        else:
            names = installer["build_jobs"](record["fedora"]) if index == 0 else installer["ci_jobs"](record["fedora"]) - installer["build_jobs"](record["fedora"])
        proof(run, attempt, "ci.yml", names)
    server = None
    anchor = Path("/etc/pki/ca-trust/source/anchors/agy-setup-ci.crt")
    hosts = Path("/etc/hosts")
    previous = hosts.read_bytes()
    check(not anchor.exists(), "Unexpected preexisting synthetic trust anchor")
    token = hashlib.sha256(b"P17 disposable operator OAuth test").hexdigest().encode()
    ca = directory / "ca.crt"
    cert = directory / "server.crt"
    key = directory / "server.key"
    try:
        command("/usr/bin/openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                "-subj", "/CN=Disposable setup CA", "-keyout", str(directory / "ca.key"),
                "-out", str(ca), "-addext", "basicConstraints=critical,CA:TRUE",
                "-addext", "keyUsage=critical,keyCertSign,cRLSign")
        command("/usr/bin/openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes",
                "-subj", "/CN=api.github.com", "-keyout", str(key), "-out", str(directory / "server.csr"))
        ext = directory / "extensions"
        ext.write_text("subjectAltName=DNS:api.github.com\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n")
        command("/usr/bin/openssl", "x509", "-req", "-in", str(directory / "server.csr"),
                "-CA", str(ca), "-CAkey", str(directory / "ca.key"), "-CAcreateserial",
                "-days", "1", "-extfile", str(ext), "-out", str(cert))
        command("/usr/bin/openssl", "verify", "-x509_strict", "-verify_hostname", "api.github.com",
                "-CAfile", str(ca), str(cert))
        anchor.write_bytes(ca.read_bytes())
        command("/usr/bin/update-ca-trust")
        hosts.write_bytes(previous + b"\n127.0.0.1 api.github.com\n")
        class API(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass
            def do_GET(self):
                if self.path in responses:
                    body = json.dumps(responses[self.path]).encode()
                elif self.path == "/user" and self.headers.get("Authorization", "").encode() in (
                    b"token " + token, b"Bearer " + token, b"bearer " + token
                ):
                    body = b'{"login":"synthetic-ci","id":123}'
                else:
                    self.send_error(401)
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 443), API)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert, key)
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        yield token
    finally:
        if server is not None:
            server.shutdown()
            server.server_close()
        hosts.write_bytes(previous)
        anchor.unlink(missing_ok=True)
        command("/usr/bin/update-ca-trust")


def readiness_fixture(user, cfg, token):
    """Actual KWin session and native gh API/token reads, only server simulated."""
    desktop = runpy.run_path(str(Path(__file__).with_name("desktop_ci.py")))
    _, runtime, who = desktop["operator_session"](cfg)
    bus = None
    if not (runtime / "bus").exists():
        bus = subprocess.Popen(["/usr/bin/dbus-daemon", "--session", "--nofork", "--nopidfile",
                                "--address=" + who["env"]["DBUS_SESSION_BUS_ADDRESS"]],
                               stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, **who)
        desktop["wait_for"](lambda: (runtime / "bus").exists(), "Operator bus failed")
    kwin = None
    auth = Path(user.pw_dir) / ".config/gh/hosts.yml"
    check(not auth.exists(), "Unexpected preexisting synthetic credential fixture")
    try:
        kwin, _ = desktop["start_kwin"](user, runtime, who)
        owned_file(auth, b"github.com:\n    user: synthetic-ci\n    git_protocol: https\n"
                   b"    oauth_token: " + token + b"\n    users:\n        synthetic-ci:\n"
                   b"            oauth_token: " + token + b"\n", user)

        yield who["env"]["WAYLAND_DISPLAY"]
    finally:
        auth.unlink(missing_ok=True)
        desktop["terminate"](kwin)
        desktop["terminate"](bus)


def upgrade_observer(box_id):
    """Try native manager entry points after DNF's persistent intent appears."""
    probe = r"""
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
import sys
import time
from agy_box_cli import state

# Exercise the old or new installed entry point against the real installer
# lock without waiting through an entire ordinary 30-second retry budget.
lock = state.mutation_lock
def immediate(**options):
    return lock(**dict(options, timeout=0))
state.mutation_lock = immediate
from agy_box_cli import authorization, cli, management, transfer

marker = Path('/var/lib/agy-box-cli/package-maintenance')
deadline = time.monotonic() + 120
while not marker.is_file():
    if time.monotonic() >= deadline:
        raise SystemExit(4)
    time.sleep(0.02)

class Terminal(StringIO):
    def isatty(self):
        return True

sys.stdin = Terminal()
box = sys.argv[1]
for action in (['open', box], ['copy', box, 'deadbeefdeadbeef', '11111111-1111-4111-8111-111111111111']):
    captured = Terminal()
    with redirect_stdout(captured), redirect_stderr(captured):
        status = cli.main(action)
    if status != 3 or not any(reason in captured.getvalue() for reason in (
            'Busy with ', 'Management operation already in progress', 'Package maintenance pending')):
        raise SystemExit(5)
"""
    return subprocess.Popen([sys.executable, "-I", "-c", probe, box_id], stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def live_shell_fixture(receipt, legacy):
    """Run the exact installed baseline manager in a separate process."""
    from agy_box_cli import execution, management, relay
    from agy_box_cli.state import mutation_lock
    cfg = management.ensure_initialized()
    fixtures = Path(__file__).parent
    shells = runpy.run_path(str(fixtures / "execution_ci.py"))
    credential = runpy.run_path(str(fixtures / "credential_ci.py"))
    name = "se-got-wg-002"
    with mutation_lock(), patch.object(relay, "resolve_assignment",
                                       return_value=relay.Assignment(name, relay.socks_hostname(name), "10.64.0.3")):
        box = management._create_identity_locked(cfg, "Upgrade live", "#234567", name)
        # The incomplete-creation verification still uses the first identity.
        # This second synthetic box exercises live retained work like P05.
        management._remove(management.STATE_DIR, management._pending_name(box.id))
    if legacy:
        first = shells["Session"](box, cfg, expect="OFFLINE")
        try:
            unit, = shells["shell_units"](box)
            bash_pid = int(execution._info(unit)["MainPID"])
            check(os.path.samefile(Path("/proc") / str(bash_pid) / "exe", "/usr/bin/bash"),
                  "Historical managed PTY did not run the installed Bash")
            policy_args = ("/usr/bin/systemctl", "show", unit,
                           "--property=TimeoutStopFailureMode,TimeoutStopUSec")
            observed = command(*policy_args).splitlines()
            check(b"TimeoutStopUSec=5s" in observed, "Legacy service STOP duration differed")
            override = None
            if b"TimeoutStopFailureMode=abort" not in observed:
                override = Path("/run/systemd/system") / (unit + ".d") / "90-agy-ci-fedora43-abort.conf"
                override.parent.mkdir(mode=0o755)
                override.write_text("[Service]\nTimeoutStopFailureMode=abort\n")
                command("/usr/bin/systemctl", "daemon-reload")
            try:
                check(b"TimeoutStopFailureMode=abort" in command(*policy_args).splitlines(),
                      "Legacy fixture could not verify the workstation timeout mode")
                result = subprocess.run(["/usr/bin/agy-box-cli", "stop", box.id],
                                        capture_output=True, timeout=60)
                check(result.returncode in (0, 3), "Legacy Stop failed outside the manager result codes")
                shells["wait_for"](lambda: b"status=6/abrt" in shells["shell_stop_journal"](unit),
                                   "PID 1 did not terminate exact release-5 interactive Bash with SIGABRT", timeout=25)
                journal = shells["shell_stop_journal"](unit)
                check(b"code=dumped" in journal and b"timeout" in journal
                      and (b"sigabrt" in journal or b"signal abrt" in journal),
                      "Legacy PID 1 evidence omitted deliberate ABRT, dump or timeout classification")
                command("/usr/bin/agy-box-cli", "stop", box.id)
                print("PASS: release-5 native Bash reproduced shutdown timeout and PID 1 SIGABRT",
                      "with stock timeout mode" if override is None else "with scoped Fedora 43 timeout mode", flush=True)
                print("Legacy first Stop exit category:", "SUCCESS" if result.returncode == 0 else "ERROR", flush=True)
            finally:
                if override is not None:
                    override.unlink()
                    override.parent.rmdir()
                    command("/usr/bin/systemctl", "daemon-reload")
        finally:
            first.close()
    credential["pam_fixture"]()
    try:
        live = shells["Session"](box, cfg, expect="OFFLINE")
        try:
            live.run(credential["code"]("""
password = hashlib.sha256(b'p17 disposable update').hexdigest().encode('ascii')
unlock(password)
store()
lookup()
assert_encrypted()
(Path.home() / '.p17-retained-live').write_text('private saved workload')
"""))
            if not legacy:
                conversations = (fixtures / "conversation_fixture.py").read_text().partition(
                    'if __name__ == "__main__":')[0]
                live.run(conversations + """
create(Path.home())
profile = Path.home() / ".config/chromium/Default"
profile.mkdir(parents=True, mode=0o700, exist_ok=True)
(profile / "Preferences").write_text(json.dumps({"profile": {"name": "retained synthetic profile"}}))
""")
            unit, = shells["shell_units"](box)
            staged = receipt.with_suffix(".pending")
            staged.write_text(box.id + "\n" + unit + "\n")
            staged.replace(receipt)
            sys.stdin.buffer.read(1)
        finally:
            live.close()
    finally:
        credential["remove_pam_fixture"]()


@contextmanager
def live_upgrade_shell(legacy):
    with tempfile.TemporaryDirectory() as directory:
        receipt = Path(directory) / "ready"
        fixture = subprocess.Popen([sys.executable, "-I", __file__, "--upgrade-live", str(receipt), "legacy" if legacy else "current"],
                                   stdin=subprocess.PIPE)
        try:
            deadline = time.monotonic() + 180
            while not receipt.is_file() and fixture.poll() is None and time.monotonic() < deadline:
                time.sleep(0.1)
            check(receipt.is_file() and fixture.poll() is None, "Historical live shell fixture failed")
            yield receipt.read_text().splitlines()
        finally:
            fixture.stdin.close()
            try:
                fixture.wait(timeout=25)
            except subprocess.TimeoutExpired:
                fixture.terminate()
                fixture.wait(timeout=10)


def upgrade_snapshot(box_id):
    """Fingerprint synthetic data and numeric ownership across the native replacement."""
    from agy_box_cli import desktop, identity, management
    cfg = management.ensure_initialized()
    box = management.load_box(box_id)
    check(identity.check_box_identity(box, cfg.project_gid) == box,
          "Retained box UID, GID, subordinate ranges or home ownership changed")
    operator = Path(pwd.getpwnam(cfg.operator).pw_dir)
    home = Path(box.home)
    conversations = home / ".gemini" / "antigravity-cli"
    files = sorted(conversations.rglob("*.db"))
    check(len(files) == 5, "Synthetic conversation fixture missing after package maintenance")
    files.extend([home / ".config/chromium/Default/Preferences", home / ".p17-retained-live",
                  Path("/etc/agy-box-cli/config.toml"), Path("/etc/agy-box-cli/wireguard.conf"),
                  Path("/etc/sudoers.d/agy-box-cli"), Path(cfg.workspace_root) / "existing.txt"])
    files.extend(operator / ".local/share" / path for path in desktop.render(box.id, box.name, box.color))
    fingerprints = {}
    for path in files:
        info = path.stat()
        fingerprints[path] = (hashlib.sha256(path.read_bytes()).digest(),
                              info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode))
    # The parent runs this in a fresh process before and after the
    # replacement, so its native identity code comes from the installed RPM.
    print(hashlib.sha256(repr((box, fingerprints)).encode()).hexdigest())


def verify_live_upgrade(box_id, old_unit, before, legacy):
    from agy_box_cli import execution, management
    cfg = management.ensure_initialized()
    box = management.load_box(box_id)
    check(Path("/etc/agy-box-cli/boxes", box_id + ".toml").read_bytes() == before
          and not execution.units(box) and not execution.excluded(box_id)
          and not Path("/run/netns/agy-box-cli-" + box_id).exists(),
          "Historical Update left an execution or identity change")
    fixtures = Path(__file__).parent
    shells = runpy.run_path(str(fixtures / "execution_ci.py"))
    credential = runpy.run_path(str(fixtures / "credential_ci.py"))
    if legacy:
        journal = shells["shell_stop_journal"](old_unit)
        check((b"sigkill" in journal or b"status=9/kill" in journal) and b"sigabrt" not in journal
              and b"status=6/abrt" not in journal and b"dumped" not in journal,
              "Live historical Update did not use bounded legacy SIGKILL without ABRT")
        for path in Path("/run/systemd/system").glob("*.service.d/95-agy-box-cli-legacy-stop.conf"):
            check(box_id not in path.parent.name, "Historical Update left its runtime override")
    else:
        shells["check_graceful_stop"]([old_unit])
    for _ in range(2):
        opened = shells["Session"](box, cfg, expect="OFFLINE")
        try:
            opened.run(credential["code"]("""
password = hashlib.sha256(b'p17 disposable update').hexdigest().encode('ascii')
unlock(password)
lookup()
assert_encrypted()
assert (Path.home() / '.p17-retained-live').read_text() == 'private saved workload'
"""))
            names = shells["shell_units"](box)
            check(management.stop(box.id) == "GRACEFUL", "Reopened candidate shell did not exit gracefully")
            shells["check_graceful_stop"](names)
        finally:
            opened.close()
    print("PASS: live native Update, retained encrypted credential and two normal reopens",
          flush=True)


def main(bundle, previous, token, suite):
    check(os.environ.get("AGY_BOX_CI") == "1" and os.geteuid() == 0,
          "Disposable setup guest only")
    user = pwd.getpwnam("fedora")
    workspace = Path("/srv/agy-setup-ci")
    workspace.mkdir(mode=0o750)
    shared = workspace / "existing.txt"
    shared.write_text("preserved synthetic shared state")
    owned_file(Path(user.pw_dir) / ".local/bin/agy", b"""#!/usr/bin/python3 -I
import os
import socket
if os.environ.get('HOME') == '/tmp':
    for family in (socket.AF_UNIX, socket.AF_INET6):
        try:
            with socket.socket(family):
                raise SystemExit(44)
        except OSError:
            pass
    with socket.socket(socket.AF_INET) as address:
        address.settimeout(1)
        if address.connect_ex(('127.0.0.1', 443)) == 0:
            raise SystemExit(45)
print('agy 1.5.24')
""", user, 0o700)
    install_prompt = [(b"Install this exact package", b"y\n")]
    setup_prompts = [(b"Shared workspace", str(workspace).encode()+b"\n"),
                     (b"Approve collaboration permissions", b"y\n"),
                     (b"Authorize reuse", b"y\n")]
    old_release = None
    record = dict(line.split("=", 1) for line in (bundle / "qualification.txt").read_text().splitlines())
    maintenance = Path("/var/lib/agy-box-cli/package-maintenance")

    def record_interruption():
        with maintenance.open("xb") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write((record["rpm_release"] + " " + record["rpm_sha256"] + "\n").encode("ascii"))

    if previous is None:
        drive(bundle, ["doctor"], [], user, expected=3, required=(b"NOT INSTALLED",))
        # Cancel safely after the actual native dependency transaction.
        secret = b"synthetic-canceled-private-input"
        drive(bundle, [], [(b"Choose [1]:", b"typo\n"), (b"Unknown action.", b"1\n"),
                           *install_prompt, *setup_prompts,
                           (b"Paste now", secret+b"\nCANCEL\n")], user, expected=3,
              hidden=(secret,), required=(b"import canceled",))
        check(not Path("/etc/agy-box-cli/config.toml").exists(), "Canceled import initialized identities")
        # Fedora's npm dependency is a capability provided by nodejs-npm,
        # not necessarily a package literally named npm.
        for dependency in ("agy-box-cli", "nodejs", "npm", "python3-pip", "gcc", "make"):
            command("/usr/bin/rpm", "-q", "--whatprovides", dependency)
        for argv in (("/usr/bin/node", "--version"), ("/usr/bin/npm", "--version"),
                     ("/usr/bin/python3", "-m", "pip", "--version"),
                     ("/usr/bin/gcc", "--version"), ("/usr/bin/make", "--version")):
            check(bool(command(*argv).strip()), "Native dependency version unavailable: " + argv[0])
        drive(bundle, ["install"], [*setup_prompts, (b"Paste now", b"[Interface]\ninvalid\nEND\n")],
              user, expected=3)
        check(not Path("/etc/agy-box-cli/config.toml").exists(), "Invalid import initialized identities")
        oversize = (b"# " + b"synthetic-private-excess"*30 + b"\n") * 100
        drive(bundle, ["install"], [*setup_prompts, (b"Paste now", oversize+b"END\n")],
              user, expected=3, hidden=(b"synthetic-private-excess",),
              required=(b"exceeds the 64 KiB limit",))
        check(not Path("/etc/agy-box-cli/config.toml").exists(), "Oversize import initialized identities")
        long_line = b"# " + b"synthetic-private-excess" * 250 + b"\n"
        drive(bundle, ["install"], [*setup_prompts, (b"Paste now", long_line + b"END\n")],
              user, expected=3, hidden=(b"synthetic-private-excess",),
              required=(b"line at or beyond the terminal limit",))
        check(not Path("/etc/agy-box-cli/config.toml").exists(), "Truncated paste initialized identities")
        wireguard, private = setup_wg()
        drive(bundle, ["install"], [*setup_prompts, (b"Paste now", wireguard+b"END\n"),
                                  (b"Approve this exact executable", b"n\n")],
              user, expected=3, hidden=(private,), required=(b"AGY promotion not approved",))
        before_resume = Path("/etc/agy-box-cli/wireguard.conf").read_bytes()
        drive(bundle, ["install"], [(b"Approve this exact executable", b"y\n"),
                                  (b"Open gh's native browser login now", b"n\n")],
              user, expected=3, hidden=(private,), required=(b"GITHUB_SOURCE: ERROR", b"NOT READY"),
              forbidden=(b"Paste now", b"Shared workspace"))
        check(Path("/etc/agy-box-cli/wireguard.conf").read_bytes() == before_resume,
              "Resumed setup changed an approved WireGuard configuration")
        print("PASS: actual fresh Bash install, native dependencies, cancel/invalid private paste, "
              "oversize hidden paste, custom workspace, interrupted promotion/resume without reimport, "
              "AGY promotion, missing account diagnosis", flush=True)
    else:
        # Exact previous P17 acceptance RPM, not a reconstruction; exercise
        # the same native update path as the operator's installed candidate.
        command("/usr/bin/dnf", "-y", "--setopt=install_weak_deps=False", "install", str(previous), timeout=900)
        wireguard, private = setup_wg()
        path = Path(user.pw_dir) / ".setup-ci-wireguard.conf"
        owned_file(path, wireguard, user)
        try:
            command("/usr/bin/agy-box-cli", "init", "--operator", user.pw_name,
                    "--workspace", str(workspace), "--approve-workspace", "--wireguard", str(path))
        finally:
            path.unlink()
        source = Path(user.pw_dir) / ".local/bin/agy"
        command("/usr/bin/agy-box-cli", "agy-binary", "promote", "--sha256",
                hashlib.sha256(source.read_bytes()).hexdigest())
        # A separate native process runs the baseline implementation.
        script = """from agy_box_cli import management
from agy_box_cli.state import mutation_lock
from agy_box_cli.relay import Assignment, socks_hostname
from unittest.mock import patch
name="se-got-wg-001"
with mutation_lock(), patch("agy_box_cli.relay.resolve_assignment",return_value=Assignment(name,socks_hostname(name),"10.64.0.2")):
    cfg=management.ensure_initialized()
    box=management._create_identity_locked(cfg,"Upgrade retained","#123456",name)
    print(box.id)
"""
        old_id = command(sys.executable, "-I", "-c", script).decode().splitlines()[-1]
        old_config = Path("/etc/agy-box-cli/boxes", old_id + ".toml").read_bytes()
        old_release = command("/usr/bin/rpm", "-q", "--qf", "%{RELEASE}", "agy-box-cli")
        expected = {
            "setup-upgrade": (b"4.588d13413d43c22e6283cf1509636dbd733a0494.fc43", b"noarch"),
            "setup-upgrade-current": (b"5.824693e6deddc1ff58cc3ba8d0ea64f1947c193f.fc43", b"x86_64"),
            "setup-upgrade-fedora44": (b"7.260f27a88a6cace3ece1cb33f3b65708650e13f5.fc44", b"x86_64"),
            "migration": (record["rpm_release"].replace(".fc44", ".fc43").encode("ascii"), b"x86_64"),
        }[suite]
        check(old_release == expected[0], "Wrong exact P17 acceptance or migration RPM")
        check(command("/usr/bin/rpm", "-q", "--qf", "%{ARCH}", "agy-box-cli") == expected[1],
              "Installer upgrade baseline architecture differs")
        if suite == "migration":
            previous_evr = old_release.decode("ascii")
            target_evr = record["rpm_release"]
            check(command("/usr/bin/rpm", "--eval",
                          '%{lua:print(rpm.vercmp("' + previous_evr + '","' + target_evr + '"))}').strip() == b"-1",
                  "Native RPM did not order the matching Fedora 44 build after Fedora 43")
            print("PASS: native RPM ordering of the same-source Fedora 43 and Fedora 44 packages", flush=True)
        print("Installer upgrade credential library before:",
              command("/usr/bin/rpm", "-q", "libsecret.x86_64").decode().strip(), flush=True)
        record_interruption()
        drive(bundle, ["doctor"], [], user, expected=3, hidden=(private,),
              required=(b"Package maintenance: PENDING", b"NOT READY"))
        maintenance.unlink()
        legacy = suite == "setup-upgrade-current"
        modern = suite in ("setup-upgrade-fedora44", "migration")
        with live_upgrade_shell(legacy) if legacy or modern else nullcontext() as live:
            required = (b"NOT READY",)
            if live is not None:
                box_id, old_unit = live
                before = Path("/etc/agy-box-cli/boxes", box_id + ".toml").read_bytes()
                if legacy:
                    required += (b"Legacy interactive shells can require forced termination during Update.",)
                else:
                    snapshot = (sys.executable, "-I", __file__, "--upgrade-snapshot", box_id)
                    retained = command(*snapshot)
            # Exercise the durable old-RPM checkpoint after establishing the
            # live workload. Historical cases observe a newly acquired lock.
            if suite == "migration":
                record_interruption()
                observer = None
            else:
                observer = upgrade_observer(old_id)
            try:
                prompts = [(b"Upgrade to this package", b"y\n")]
                forbidden = (b"Paste now", b"Shared workspace")
                if modern:
                    saved_config = Path("/etc/agy-box-cli/config.toml").read_text()
                    session = readiness_fixture(user, SimpleNamespace(**tomllib.loads(saved_config)), token)
                    required += (b"GITHUB_SOURCE: OK", b"KDE_WAYLAND: OK", b"Incomplete box:")
                    forbidden += (b"Approve this exact executable", b"Open gh's native browser login now")
                else:
                    session = nullcontext("wayland-0")
                    prompts.extend([(b"Approve this exact executable", b"y\n"),
                                    (b"Open gh's native browser login now", b"n\n")])
                with session as wayland:
                    drive(bundle, ["update"], prompts, user, expected=3, hidden=(private, token),
                          required=required, forbidden=forbidden, wayland_display=wayland)
                if observer is not None:
                    check(observer.wait(timeout=10) == 0, "Late Open or Copy bypassed the native package maintenance lock")
                if live is not None:
                    verify_live_upgrade(box_id, old_unit, before, legacy)
                    if not legacy:
                        check(command(*snapshot) == retained, "Native Update changed protected state")
                        print("PASS: Update retained numeric identity, histories, profile, launchers, "
                              "native authorization, VPN configuration and shared workspace", flush=True)
            finally:
                if observer is not None and observer.poll() is None:
                    observer.terminate()
                    observer.wait(timeout=10)
        check(not maintenance.exists(), "Native Update left its maintenance marker")
        if suite == "migration":
            print("PASS: native same-source DNF Fedora 43 to 44 RPM transition and saved intent recovery on Fedora 44",
                  flush=True)
        else:
            print("PASS: native installer Update lock rejects late Open and Copy during historical replacement",
                  flush=True)
        check(Path("/etc/agy-box-cli/boxes", old_id + ".toml").read_bytes() == old_config,
              "Installer upgrade replaced existing box")
        check(command("/usr/bin/rpm", "-q", "--qf", "%{RELEASE}", "agy-box-cli") == record["rpm_release"].encode("ascii"),
              "Installer did not upgrade actual previous P17 package")
        print("PASS: actual installer update from exact previous P17 RPM with preserved incomplete box and setup", flush=True)

    command("/usr/bin/rpm", "-V", "agy-box-cli")
    check(command("/usr/bin/rpm", "-q", "--qf", "%{ARCH}", "agy-box-cli") == b"x86_64",
          "Installer did not install a single native candidate RPM")
    library = command("/usr/bin/rpm", "-q", "--qf", "%{VERSION}", "libsecret.x86_64").decode().strip()
    check(tuple(int(part) for part in library.split(".")) >= (0, 21, 8, 2),
          "Installer retained the pre-fix native credential library")
    print("Installer credential library after:", library, flush=True)
    from agy_box_cli import lifecycle, management, wireguard as wg
    from agy_box_cli.state import mutation_lock
    cfg = management.ensure_initialized()
    stored = Path("/etc/agy-box-cli/wireguard.conf")
    check(cfg.workspace_root == str(workspace) and cfg.operator == user.pw_name, "Wrong saved operator/workspace")
    check(stat.S_IMODE(stored.stat().st_mode) == 0o600 and stored.stat().st_uid == 0,
          "Imported key is not protected")
    saved = hashlib.sha256(stored.read_bytes()).digest()
    check(wg.load_tunnel().private_key.encode() == private, "Incorrect WireGuard import")
    check(shared.read_text() == "preserved synthetic shared state", "Shared file lost")
    with tempfile.TemporaryDirectory() as tmp:
        fixture = readiness_fixture(user, cfg, token)
        wayland = next(fixture)
        try:
            if previous is None:
                drive(bundle, ["doctor"], [], user, expected=0, hidden=(private, token), wayland_display=wayland,
                      required=(b"GITHUB_SOURCE: OK", b"KDE_WAYLAND: OK", b"READY for box creation"))
                from agy_box_cli.relay import Assignment, socks_hostname
                name = "se-got-wg-001"
                with mutation_lock(), patch("agy_box_cli.relay.resolve_assignment",
                                            return_value=Assignment(name, socks_hostname(name), "10.64.0.2")):
                    box = management._create_identity_locked(cfg, "Pending setup", None, name)
            else:
                box = management.load_box(old_id)
            marker = Path(box.home) / "retained-setup.txt"
            marker.write_text("preserved private state")
            os.chown(marker, box.uid, box.gid)
            drive(bundle, ["doctor"], [], user, expected=3, hidden=(private, token), wayland_display=wayland,
                  required=(b"KDE_WAYLAND: OK", b"GITHUB_SOURCE: OK", b"Incomplete box:", b"NOT READY"))
            record_interruption()
            drive(bundle, ["update"], [(b"Resume or repair the installed package", b"y\n")],
                  user, expected=3, hidden=(private, token), wayland_display=wayland,
                  required=(b"Incomplete box:",), forbidden=(b"Paste now", b"Shared workspace"))
            check(not maintenance.exists() and management.load_box(box.id) == box,
                  "Same-RPM interrupted maintenance did not resume and retain the identity")
            print("PASS: exact native DNF reinstall recovered an interrupted installed-package checkpoint", flush=True)
            drive(bundle, ["uninstall"], [(b"Remove the manager", b"y\n")], user, expected=0,
                  hidden=(private, token), required=(b"Manager removed",), wayland_display=wayland)
            drive(bundle, ["doctor"], [], user, expected=3, required=(b"NOT INSTALLED",), wayland_display=wayland)
            check(marker.read_text() == "preserved private state", "Uninstall removed private home")
            drive(bundle, ["install"], install_prompt, user, expected=3, hidden=(private, token), wayland_display=wayland,
                  required=(b"Incomplete box:",), forbidden=(b"Paste now", b"Shared workspace",
                                                            b"Approve this exact executable"))
            check(management.load_box(box.id) == box and management.pending_create(box.id) is not None,
                  "Retained installation did not preserve the incomplete identity")
            check(hashlib.sha256(stored.read_bytes()).digest() == saved, "Maintenance changed WireGuard key")
            check(marker.read_text() == "preserved private state" and shared.is_file(), "Maintenance lost data")
            lifecycle.delete(box.id, "retain")
            drive(bundle, ["doctor"], [], user, expected=0, hidden=(private, token), wayland_display=wayland,
                  required=(b"READY for box creation",))
            drive(bundle, ["update"], [], user, expected=0, hidden=(private, token), wayland_display=wayland,
                  required=(b"READY for box creation",), forbidden=(b"Paste now", b"Shared workspace"))
            print("PASS: real KWin and native gh source readiness, pending-box diagnosis, retaining uninstall, "
                  "reinstall and idempotent update without repasting secrets", flush=True)
        finally:
            fixture.close()


if __name__ == "__main__":
    check(os.environ.get("AGY_BOX_CI") == "1" and os.geteuid() == 0, "Disposable setup guest only")
    if len(sys.argv) == 4 and sys.argv[1] == "--upgrade-live":
        live_shell_fixture(Path(sys.argv[2]), sys.argv[3] == "legacy")
        raise SystemExit(0)
    if len(sys.argv) == 3 and sys.argv[1] == "--upgrade-snapshot":
        upgrade_snapshot(sys.argv[2])
        raise SystemExit(0)
    bundle = Path(sys.argv[1])
    previous = Path(sys.argv[2]) if len(sys.argv) == 4 else None
    suite = sys.argv[3] if previous is not None else "setup"
    with tempfile.TemporaryDirectory() as directory:
        fixture = qualification_fixture(bundle, Path(directory))
        token = next(fixture)
        try:
            main(bundle, previous, token, suite)
        finally:
            fixture.close()
