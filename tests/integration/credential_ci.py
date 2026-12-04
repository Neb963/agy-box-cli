"""AUTH-01/EXEC-01: actual native keyring, no real credentials.

Run within the public PTY path in the real Linux suite. U uses the same
native installed provider and production bus configuration in a disposable
userspace container, not a substitute for the systemd boundary or Fedora V.
"""
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

from agy_box_cli import credentials, execution, management, runtime
from agy_box_cli.config import BOX_DIR
from agy_box_cli.native import Tool
from agy_box_cli.state import StateError


def check(ok, message):
    if not ok:
        raise AssertionError(message)


# All values are synthetic, deterministically derived inside the test client.
# Native passwords and returned secrets travel only via subprocess pipes,
# never in process arguments, files created by the manager, or test output.
CLIENT = """
import hashlib, os, shlex, socket, stat, subprocess
from pathlib import Path
from agy_box_cli import credentials as c
from agy_box_cli.state import StateError
from agy_box_cli.native import Tool

password = hashlib.sha256(b'P07-disposable-unlock:' + os.environ['USER'].encode()).hexdigest().encode()
value = hashlib.sha256(b'P07-disposable-value:' + os.environ['USER'].encode()).hexdigest().encode()

def native(args, data=None, timeout=8):
    return subprocess.run(args, input=data if data is not None else b'',
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          timeout=timeout, check=False)

def unlock(secret, *, correct=True):
    result = native([Tool.KEYRING.value, '--unlock', '--components=secrets',
                     '--control-directory=' + os.environ['GNOME_KEYRING_CONTROL']], secret)
    if correct: assert result.returncode == 0, 'Native unlock command failed'

def require_denied():
    try: c.require_unlocked()
    except StateError: pass
    else: raise AssertionError('Unusable persistent collection certified')

def store():
    result = native([Tool.SECRET_TOOL.value, 'store', '--label=agy-ci fixture',
                     'application', 'agy-box-cli-ci', 'purpose', 'p07'], value)
    assert result.returncode == 0, 'Native libsecret store failed'

def lookup():
    result = native([Tool.SECRET_TOOL.value, 'lookup',
                     'application', 'agy-box-cli-ci', 'purpose', 'p07'])
    assert result.returncode == 0 and result.stdout.rstrip(b'\\n') == value, 'Native libsecret lookup mismatch'

def assert_encrypted():
    directory = Path(os.environ['XDG_DATA_HOME']) / 'keyrings'
    files = list(directory.glob('*.keyring'))
    assert files, 'No persistent native keyring file'
    for f in files:
        assert stat.S_IMODE(f.stat().st_mode) & 0o077 == 0, 'Nonprivate native keyring'
        raw = f.read_bytes()
        assert value not in raw and password not in raw, 'Plaintext fixture in keyring'
    assert any(f.read_bytes().startswith(b'GnomeKeyring\\n\\r\\x00\\n') for f in files), 'Native binary keyring format missing'
    assert not (Path.home() / '.gemini').exists(), 'Manager created AGY state'
"""

INITIALIZE = """
assert c.collection_status() == 'UNINITIALIZED', c.collection_status()
require_denied()
before = c.provider_pid()
unlock(password)
assert c.provider_pid() == before, 'Unlock started another provider'
assert c.collection_status() == 'UNLOCKED', c.collection_status()
c.require_unlocked()
store()
lookup()
assert_encrypted()
"""

REOPEN = """
assert c.collection_status() == 'LOCKED', c.collection_status()
require_denied()
# Wrong password must not make the old persistent collection available.
unlock(b'P07-disposable-incorrect', correct=False)
assert c.collection_status() == 'LOCKED', c.collection_status()
require_denied()
unlock(password)
assert c.collection_status() == 'UNLOCKED', c.collection_status()
lookup()
assert_encrypted()
"""

BUS_CONTRACT = """
names = shlex.split(c._daemon('ListActivatableNames').decode())
assert names[0] == 'as'
assert set(names[2:]) == {c.DBUS, *c.PROMPTERS}, 'Unexpected activation service'
for name in ('org.freedesktop.systemd1','org.freedesktop.portal.Desktop','org.freedesktop.secrets'):
    try: c._daemon('StartServiceByName','su',name,'0')
    except StateError: pass
    else:
        assert name == c.SECRET and c.provider_pid() > 0, 'Host service activated'
# No display inherited; only a validated private pathname may be published.
assert 'DISPLAY' not in os.environ and 'WAYLAND_DISPLAY' not in os.environ
for path in ('../outside','/run/host/wayland-0','missing-wayland-socket'):
    try: c.configure_prompt(path)
    except (StateError,OSError): pass
    else: raise AssertionError('Unvalidated display activation')
display = Path(os.environ['XDG_RUNTIME_DIR']) / 'wayland-ci-hook'
with socket.socket(socket.AF_UNIX) as s:
    s.bind(str(display))
    c.configure_prompt(display.name)
display.unlink()
# This is only the native activation-environment hook, not a GUI prompt test.
"""


def code(body):
    return CLIENT + "\n" + body


def actual_pids(box):
    rows = dict(execution.units(box))
    pids = []
    for kind, tool in (("bus", Tool.DBUS_DAEMON), ("keyring", Tool.KEYRING)):
        unit = credentials.unit_name(box.id, kind)
        pid = int(rows[unit]["MainPID"])
        proc = Path(f"/proc/{pid}")
        check(os.path.samefile(proc / "exe", tool.value), "Wrong native credential executable")
        check(f"Uid:\t{box.uid}\t{box.uid}\t{box.uid}\t{box.uid}" in (proc / "status").read_text(),
              "Credential process not running as box identity")
        check(os.stat(proc / "ns/net").st_ino == os.stat("/run/netns/agy-box-cli-" + box.id).st_ino,
              "Credential process outside network boundary")
        check(execution._proc_group(pid) == execution.cgroup(box.id) + "/" + unit,
              "Credential process outside managed cgroup")
        check(os.stat(proc / "root/run/user" / str(box.uid)).st_ino ==
              os.stat(Path(runtime.path(box)) / "run/user" / str(box.uid)).st_ino,
              "Credential process outside private runtime mount")
        pids.append(pid)
    return tuple(pids)


def exercise(fixture, cfg, a, b, first, second, other, Session, check_shell, sessions):
    a_pids, b_pids = actual_pids(a), actual_pids(b)
    check(not set(a_pids) & set(b_pids), "Box credential processes shared across identities")
    first.run(code(f"""
c.verify_local({a_pids[0]}, {a_pids[1]})
{BUS_CONTRACT}
{INITIALIZE}
"""), timeout=35)
    second.run(code(f"""
c.verify_local({a_pids[0]}, {a_pids[1]})
lookup()
"""))
    other.run(code(f"""
c.verify_local({b_pids[0]}, {b_pids[1]})
{INITIALIZE}
assert c.collection_status() == 'UNLOCKED'
for path in ('/run/user/{a.uid}/bus',
             {str(Path(runtime.path(a)) / "run/user" / str(a.uid) / "bus")!r},
             '/run/agy-p05-fixture.sock'):
    try:
        with socket.socket(socket.AF_UNIX) as s: s.connect(path)
    except OSError: pass
    else: raise AssertionError('Cross-box/host credential IPC accessible')
"""), timeout=35)
    first.run(code("lookup()"))
    check(actual_pids(a) == a_pids and actual_pids(b) == b_pids,
          "Opening tabs or native unlock replaced a shared provider")
    print("PASS: actual independent private D-Bus/GNOME Keyring identities, shared tabs, restricted activation names and prompt hook, native encrypted collection and distinct synthetic secrets", flush=True)

    # Stop all workloads and native helpers before deleting their private
    # sockets. Do not copy or modify persistent files as root.
    management.stop(a.id)
    check(not Path(runtime.path(a)).exists() and all(not Path(f"/proc/{pid}").exists() for pid in a_pids),
          "Credential processes or sockets survived stop")
    other.run(code("lookup()"))
    reopened = Session(a, cfg)
    sessions.append(reopened)
    check_shell(reopened, cfg, fixture.EXIT_A, fixture.TARGET, fixture.PORT)
    new_pids = actual_pids(a)
    check(new_pids != a_pids, "Stop did not recreate credential services")
    reopened.run(code(REOPEN), timeout=35)
    check(actual_pids(b) == b_pids, "Stop/reopen disturbed other credential runtime")
    print("PASS: real stop and recreation, collection locked, wrong password refused, normal unlock restores exact persisted native secret; other box unaffected", flush=True)

    # Death of the native provider must not implicitly start a replacement,
    # route to a host provider or accept a plaintext/session-only fallback.
    fixture.cmd(Tool.SYSTEMCTL.value, "kill", "--signal=KILL", credentials.unit_name(a.id, "keyring"))
    fixture.wait_for(lambda: credentials.status(a, execution.units(a)) == "UNAVAILABLE",
                     "Provider loss was not detected")
    reopened.run(code("""
assert c.collection_status() == 'UNAVAILABLE'
require_denied()
result = native([Tool.SECRET_TOOL.value, 'store', '--label=agy-ci missing provider',
                 'application', 'agy-box-cli-ci', 'purpose', 'must-not-store'], value)
assert result.returncode != 0, 'Native libsecret accepted storage without provider'
assert c.collection_status() == 'UNAVAILABLE', 'Unexpected provider auto-activation'
"""), timeout=20)
    check(management.diagnose(a.id)[0][1][-2] == "UNAVAILABLE", "Doctor failed to report provider loss")
    Session(a, cfg, reject="Private credential service unavailable; stop and reopen")
    management.stop(a.id)
    check(not execution.excluded(a.id) and not Path(runtime.path(a)).exists(),
          "Interrupted credential launch could not be recovered by stop")
    recovered = Session(a, cfg)
    sessions.append(recovered)
    recovered.run(code(REOPEN + """
result = native([Tool.SECRET_TOOL.value, 'lookup',
                 'application', 'agy-box-cli-ci', 'purpose', 'must-not-store'])
assert result.returncode != 0 and not result.stdout, 'Failed provider store persisted data'
"""), timeout=35)
    other.run(code("lookup()"))
    print("PASS: actual provider death, native secure storage refusal, doctor and authorized launcher refusal, stop recovery with unchanged encrypted state", flush=True)
    # P05 continues with the replacement pair of PTYs for A.
    sibling = Session(a, cfg)
    sessions.append(sibling)
    return recovered, sibling


def userspace():
    check(os.environ.get("AGY_BOX_CI") == "1" and os.geteuid() == 0
          and not Path("/run/systemd/system").is_dir(), "Disposable Fedora userspace only")
    box = management.load_box(next(Path(BOX_DIR).glob("*.toml")).stem)
    # Exercise the actual installed runtime constructor as root, then its
    # generated bus policy in the unprivileged native userspace test.
    runtime.prepare(box)
    root = Path(runtime.path(box)) / "run" / credentials.DIRECTORY
    check((root / "session.conf").read_bytes() == credentials.bus_configuration(box),
          "Installed runtime bus configuration mismatch")
    runtime.remove(box)
    base = Path(f"/run/user/{box.uid}")
    config = Path(credentials.CONFIG)
    check(not base.exists() and not config.parent.exists(), "Unexpected credential fixture resources")
    base.mkdir(parents=True, mode=0o700)
    os.chown(base, box.uid, box.gid)
    config.parent.mkdir(mode=0o755)
    config.write_bytes(credentials.bus_configuration(box))
    service_dir = Path(credentials.SERVICES)
    service_dir.mkdir(mode=0o755)
    for name in credentials.PROMPTERS:
        (service_dir / (name + ".service")).write_bytes(credentials.prompt_service(name))
    env = execution.clean_environment(box)
    who = {"user": box.uid, "group": box.gid, "extra_groups": [],
           "env": env, "cwd": box.home, "umask": 0o077}
    def child(args):
        return subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, **who)
    def client(body):
        result = subprocess.run([sys.executable, "-I", "-c", code(body)], stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=35, **who)
        # Assertions and state only; native secret/password pipes stay in client.
        check(result.returncode == 0, "Installed native credential test failed: " +
              result.stderr.decode(errors="replace")[-1600:])
    def stop(proc):
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
    def wait_for_native(pid, kind):
        check_code = ("import os; from agy_box_cli.credentials import _ready; "
                      f"os.environ['MAINPID']={str(pid)!r}; _ready({kind!r})")
        result = subprocess.run([sys.executable, "-I", "-c", check_code],
                                capture_output=True, timeout=15, **who)
        check(result.returncode == 0, f"Installed native {kind} readiness failed")
    for body in (BUS_CONTRACT + INITIALIZE, REOPEN):
        bus = keyring = None
        try:
            bus = child([Tool.DBUS_DAEMON.value, "--nofork", "--nopidfile", "--config-file=" + str(config)])
            wait_for_native(bus.pid, "bus")
            keyring = child([Tool.KEYRING.value, "--foreground", "--components=secrets",
                             "--control-directory=" + env["GNOME_KEYRING_CONTROL"]])
            wait_for_native(keyring.pid, "keyring")
            client(body)
        finally:
            stop(keyring)
            stop(bus)
        # Native processes have exited; recreate only the disposable socket
        # directory in userspace. Production uses its owned runtime cleanup.
        import shutil
        shutil.rmtree(base)
        base.mkdir(mode=0o700)
        os.chown(base, box.uid, box.gid)
    print("PASS: installed Fedora native private bus and GNOME Keyring, real encrypted libsecret storage, locked restart and unlock persistence (userspace only)", flush=True)


if __name__ == "__main__":
    userspace()
