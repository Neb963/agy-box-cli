"""AUTH-01/EXEC-01: actual native keyring, no real credentials.

Run within the public PTY path in the real Linux suite. U uses the same
native installed provider and production bus configuration in a disposable
userspace container, not a substitute for the systemd boundary or Fedora V.
"""
import os
from pathlib import Path
import runpy
import subprocess
import sys
import time

from agy_box_cli import credentials, execution, management, runtime
from agy_box_cli.config import BOX_DIR
from agy_box_cli.native import Tool
from agy_box_cli.state import StateError

PAM_DIR = Path("/etc/agy-box-cli-ci-pam")


def pam_fixture():
    # Test-only PAM configuration, never the system login stack. The packaged
    # pam_exec obtains the synthetic conversation response and provides its
    # native auth token to pam_gnome_keyring. No PAM session/logind/login,
    # no account password or production configuration changes.
    PAM_DIR.mkdir(mode=0o755)
    (PAM_DIR / "agy-ci").write_text(
        "auth required pam_exec.so expose_authtok quiet /usr/bin/true\n"
        "auth required pam_gnome_keyring.so\n")


def remove_pam_fixture():
    (PAM_DIR / "agy-ci").unlink()
    PAM_DIR.rmdir()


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
    # The native --unlock CLI initializes a new daemon, not an already
    # supervised provider. Exercise the distro's actual PAM unlock module
    # headlessly using its ordinary conversation and existing control socket.
    # This fixture never calls pam_open_session or modifies account passwords.
    import ctypes as t
    pam = t.CDLL('libpam.so.0')
    libc = t.CDLL('libc.so.6')
    class Msg(t.Structure):
        _fields_ = [('style',t.c_int),('message',t.c_char_p)]
    class Resp(t.Structure):
        _fields_ = [('response',t.c_void_p),('code',t.c_int)]
    Callback = t.CFUNCTYPE(t.c_int,t.c_int,t.POINTER(t.POINTER(Msg)),
                           t.POINTER(t.POINTER(Resp)),t.c_void_p)
    class Conv(t.Structure):
        _fields_ = [('callback',Callback),('data',t.c_void_p)]
    libc.calloc.argtypes = [t.c_size_t,t.c_size_t]
    libc.calloc.restype = t.c_void_p
    libc.strdup.argtypes = [t.c_char_p]
    libc.strdup.restype = t.c_void_p
    libc.free.argtypes = [t.c_void_p]
    @Callback
    def respond(n,messages,responses,data):
        if n != 1 or messages[0].contents.style != 1: return 19
        ptr = libc.calloc(1,t.sizeof(Resp))
        if not ptr: return 5
        row = t.cast(ptr,t.POINTER(Resp))
        row[0].response = libc.strdup(secret)
        if not row[0].response:
            libc.free(ptr)
            return 5
        responses[0] = row
        return 0
    handle = t.c_void_p()
    conv = Conv(respond,None)
    pam.pam_start_confdir.argtypes = [t.c_char_p,t.c_char_p,t.POINTER(Conv),
                                      t.c_char_p,t.POINTER(t.c_void_p)]
    pam.pam_putenv.argtypes = [t.c_void_p,t.c_char_p]
    pam.pam_authenticate.argtypes = [t.c_void_p,t.c_int]
    pam.pam_end.argtypes = [t.c_void_p,t.c_int]
    rc = pam.pam_start_confdir(b'agy-ci',os.environ['USER'].encode(),t.byref(conv),
                               b'/etc/agy-box-cli-ci-pam',t.byref(handle))
    assert rc == 0, 'Native test PAM initialization failed'
    try:
        for name in ('GNOME_KEYRING_CONTROL','XDG_RUNTIME_DIR'):
            assert pam.pam_putenv(handle,(name+'='+os.environ[name]).encode()) == 0
        rc = pam.pam_authenticate(handle,0)
    finally:
        pam.pam_end(handle,rc)
    assert (rc == 0) == correct, 'Native PAM keyring unlock result mismatch'

def require_denied():
    try: c.require_unlocked()
    except StateError: pass
    else: raise AssertionError('Unusable persistent collection certified')

def store():
    result = native([Tool.SECRET_TOOL.value, 'store', '--label=agy-ci fixture',
                     'application', 'agy-box-cli-ci', 'purpose', 'p07'], value)
    assert result.returncode == 0, 'Native libsecret store failed: ' + c.native_failure(result.stderr,result.returncode) + ' exit=' + str(result.returncode)

def lookup():
    result = native([Tool.SECRET_TOOL.value, 'lookup',
                     'application', 'agy-box-cli-ci', 'purpose', 'p07'])
    if result.returncode or result.stdout.rstrip(b'\\n') != value:
        # Fixed outcome categories only. Never log the native value,
        # returned data, password, item attributes or native stderr.
        reason = c.native_failure(result.stderr, result.returncode)
        outcome = 'EMPTY' if not result.stdout else 'MISMATCH'
        raise AssertionError('Native libsecret lookup failed: ' + reason +
                             ' exit=' + str(result.returncode) + ' result=' + outcome +
                             ' collection=' + c.collection_status())

def assert_encrypted(*, agy_initialized=False):
    directory = Path(os.environ['XDG_DATA_HOME']) / 'keyrings'
    files = list(directory.glob('*.keyring'))
    assert files, 'No persistent native keyring file'
    for f in files:
        assert stat.S_IMODE(f.stat().st_mode) & 0o077 == 0, 'Nonprivate native keyring'
        raw = f.read_bytes()
        assert value not in raw and password not in raw, 'Plaintext fixture in keyring'
    assert any(f.read_bytes().startswith(b'GnomeKeyring\\n\\r\\x00\\n') for f in files), 'Native binary keyring format missing'
    assert (Path.home() / '.gemini').exists() == agy_initialized, 'Unexpected AGY state in private home'
"""

INITIALIZE = """
assert c.collection_status() == 'UNINITIALIZED', c.collection_status()
require_denied()
before = c.provider_pid()
unlock(password)
assert c.provider_pid() == before, 'Unlock started another provider'
assert c.collection_status() == 'UNLOCKED', c.collection_status()
c.require_unlocked()
assert c.settled_collection((c.bus_peer(), before)) == 'UNLOCKED', 'Native collection did not settle'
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
assert 'DISPLAY' not in os.environ and 'WAYLAND_SOCKET' not in os.environ
assert os.environ['WAYLAND_DISPLAY'] == '/run/agy-box-display/wayland-agy'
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
    observe = runpy.run_path(str(Path(__file__).with_name("audit_ci.py")))["observe_domain"]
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
        observe(kind, pid)
        pids.append(pid)
    return tuple(pids)


def exercise(fixture, cfg, a, b, first, second, other, Session, check_shell, sessions):
    pam_fixture()
    try:
        return _exercise(fixture, cfg, a, b, first, second, other, Session, check_shell, sessions)
    finally:
        remove_pam_fixture()


def _exercise(fixture, cfg, a, b, first, second, other, Session, check_shell, sessions):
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

    # A foreground application uses libsecret directly on SIGTERM. A new
    # helper process would race systemd's required control-group termination.
    # Only fixed outcome codes are visible to the root test coordinator.
    shutdown = code("""
import ctypes as t
import signal
import time
secret = t.CDLL('libsecret-1.so.0')
secret.secret_schema_new.argtypes = [t.c_char_p, t.c_int]
secret.secret_schema_new.restype = t.c_void_p
secret.secret_password_lookup_sync.argtypes = [t.c_void_p, t.c_void_p, t.c_void_p]
secret.secret_password_lookup_sync.restype = t.c_void_p
secret.secret_password_store_sync.argtypes = [t.c_void_p, t.c_char_p, t.c_char_p, t.c_char_p, t.c_void_p, t.c_void_p]
secret.secret_password_store_sync.restype = t.c_int
secret.secret_password_free.argtypes = [t.c_void_p]
secret.secret_password_free.restype = None
# STRING attributes (0), matched by attributes independently of the schema
# name (SECRET_SCHEMA_DONT_MATCH_NAME) like the native secret-tool fixture.
schema = secret.secret_schema_new(b'org.agybox.CITest', 1 << 1, b'application', 0, b'purpose', 0, None)
assert schema
attributes = (b'application', b'agy-box-cli-ci', b'purpose')
stage = Path.home() / '.agy-ci-shutdown-complete'

def known_value():
    result = secret.secret_password_lookup_sync(schema, None, None, *attributes, b'p07', None)
    if not result:
        return False
    try:
        return t.string_at(result) == value
    finally:
        secret.secret_password_free(result)

def finish(*_):
    stage.write_text('TERM')
    time.sleep(6)
    if not known_value():
        stage.write_text('LOOKUP_FAILED')
        raise SystemExit(3)
    stage.write_text('LOOKUP_OK')
    if not secret.secret_password_store_sync(schema, None, b'agy-ci shutdown fixture',
            b'synthetic-shutdown', None, None, *attributes, b'shutdown', None):
        stage.write_text('STORE_FAILED')
        raise SystemExit(3)
    stage.write_text('COMPLETE')
    raise SystemExit(0)
assert known_value(), 'Native in-process fixture could not read the initial secret'
signal.signal(signal.SIGTERM, finish)
(Path(os.environ['XDG_RUNTIME_DIR']) / 'shutdown-ready').touch()
while True:
    time.sleep(0.05)
""")
    first.run(code(f"(Path(os.environ['XDG_RUNTIME_DIR']) / 'shutdown.py').write_text({shutdown!r})"))
    first.send('/usr/bin/python3 -I "$XDG_RUNTIME_DIR"/shutdown.py')
    ready = Path(runtime.path(a)) / "run/user" / str(a.uid) / "shutdown-ready"
    deadline = time.monotonic() + 8
    while not ready.exists() and time.monotonic() < deadline:
        time.sleep(0.05)
    check(ready.exists(), "Foreground shutdown fixture did not start")
    execution_tests = runpy.run_path(str(Path(__file__).with_name("execution_ci.py")))
    workload_units = execution_tests["shell_units"](a)
    before = time.monotonic()
    quality = management.stop(a.id)
    elapsed = time.monotonic() - before
    receipt = Path(a.home) / ".agy-ci-shutdown-complete"
    stage = receipt.read_text() if receipt.is_file() and receipt.stat().st_uid == a.uid else "NO_RECEIPT"
    if stage not in ("TERM", "LOOKUP_FAILED", "LOOKUP_OK", "STORE_FAILED", "COMPLETE", "NO_RECEIPT"):
        stage = "INVALID_RECEIPT"
    check(stage == "COMPLETE", "Workload could not finish native credential access before provider teardown: " + stage)
    receipt.unlink()
    check(quality == "GRACEFUL" and 6 <= elapsed < 18, "Delayed foreground workload failed the measured grace window")
    execution_tests["check_graceful_stop"](workload_units)
    print("PASS: existing native workload uses libsecret during Stop before its provider exits", flush=True)
    print("PASS: delayed foreground TERM cleanup consumed six seconds, finished gracefully before native provider Stop",
          flush=True)
    check(not Path(runtime.path(a)).exists() and all(not Path(f"/proc/{pid}").exists() for pid in a_pids),
          "Credential processes or sockets survived stop")
    check(actual_pids(b) == b_pids, "Stopping A changed B's credential processes")
    other.run(code(f"""
c.verify_local({b_pids[0]}, {b_pids[1]})
lookup()
c.verify_local({b_pids[0]}, {b_pids[1]})
"""))
    if os.environ.get("AGY_BOX_DESKTOP_CI") == "1":
        # Stress the same read-only metadata operation implicated in the
        # intermittent crash, without retrying failures or modifying data.
        other.run(code(f"""
for _ in range(256):
    state, reason = c.collection_metadata()
    assert state == 'UNLOCKED', 'Native metadata read failed: ' + state + ' ' + reason
    c.verify_local({b_pids[0]}, {b_pids[1]})
"""), timeout=180)
        check(actual_pids(b) == b_pids, "Metadata reads replaced native provider")
        print("PASS: 256 independent native alias/Locked reads, unchanged provider", flush=True)
    if os.environ.get("AGY_BOX_DESKTOP_CI") == "1":
        # Exercise 512 independent native libsecret sessions against B's
        # unchanged persistent collection. The historical GnuTLS DH
        # width bug can appear on random session establishment; do not
        # retry any failed read or relax the exact value assertion.
        other.run(code(f"""
c.verify_local({b_pids[0]}, {b_pids[1]})
assert c.collection_status() == 'UNLOCKED'
for _ in range(512):
    lookup()
c.verify_local({b_pids[0]}, {b_pids[1]})
assert c.collection_status() == 'UNLOCKED'
assert_encrypted()
"""), timeout=180)
        check(actual_pids(b) == b_pids, "Native stress reads replaced B's provider")
        print("PASS: 512 independent native libsecret lookups after stopping another box; same provider and exact persisted value", flush=True)
    reopened = Session(a, cfg)
    sessions.append(reopened)
    check_shell(reopened, cfg, fixture.EXIT_A, fixture.TARGET, fixture.PORT)
    new_pids = actual_pids(a)
    check(new_pids != a_pids, "Stop did not recreate credential services")
    reopened.run(code(REOPEN), timeout=35)
    reopened.run(code(r"""
result = native([Tool.SECRET_TOOL.value, 'lookup',
                 'application', 'agy-box-cli-ci', 'purpose', 'shutdown'])
assert result.returncode == 0 and result.stdout.rstrip(b'\n') == b'synthetic-shutdown', 'Shutdown write did not persist'
"""))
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
    pam_fixture()
    try:
        _userspace()
    finally:
        remove_pam_fixture()


def _userspace():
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
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120, **who)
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
    import runpy
    github_fixture = runpy.run_path(str(Path(__file__).with_name("github_ci.py")))
    metadata_stress = """
provider = (c.bus_peer(), c.provider_pid())
for _ in range(256):
    state, reason = c.collection_metadata()
    assert state == 'UNLOCKED', 'Native metadata read failed: ' + state + ' ' + reason
    c.verify_local(*provider)
"""
    for body in (BUS_CONTRACT + INITIALIZE + metadata_stress + github_fixture["LOCAL_INITIALIZE"],
                 REOPEN + github_fixture["LOCAL_REOPEN"]):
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
    print("PASS: installed Fedora native private bus and GNOME Keyring, real encrypted libsecret storage, 256 exact native metadata observations with unchanged provider, locked restart and unlock persistence (userspace only)", flush=True)
    print("PASS: installed native gh secure-storage reads and Git helper, controlled remote login/API, fallback/account refusal, refresh and local-only removal", flush=True)


if __name__ == "__main__":
    userspace()
