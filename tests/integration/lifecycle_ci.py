"""P14 real native identities, durable deletion and package lifecycle fixtures."""
import errno
import grp
import hashlib
import json
import os
from pathlib import Path
import pwd
import runpy
import stat
import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import patch

from agy_box_cli import activation, desktop, display, execution, identity, lifecycle, management, runtime
from agy_box_cli.config import BOX_DIR, CONFIG_DIR, RUNTIME_DIR, STATE_DIR, SUBID_COUNT
from agy_box_cli.state import atomic_write, mutation_lock, open_trusted_directory

A = "11111111-1111-4111-8111-111111111111"


def check(ok, message):
    if not ok:
        raise AssertionError(message)


def command(*args, expected=0, contains=None, timeout=120, **kwargs):
    proc = subprocess.run(args, cwd="/", capture_output=True, text=True, timeout=timeout, **kwargs)
    check(expected is None or proc.returncode == expected,
          f"{args[0]} returned {proc.returncode}, expected {expected}: {(proc.stdout + proc.stderr)[-1000:]}")
    if contains is not None:
        check(contains in proc.stdout + proc.stderr, "Missing expected diagnostic: " + contains)
    return proc


def cli(*args, **kwargs):
    return command("/usr/bin/agy-box-cli", *args, **kwargs)


def as_box(cfg, box, script, *args, expected=0):
    return command(sys.executable, "-I", "-c", script, *map(str, args), expected=expected,
                   user=box.uid, group=box.gid, extra_groups=[cfg.project_gid],
                   env=execution.clean_environment(box))


def private_fixture(cfg, box):
    shared = Path(cfg.workspace_root) / ("p14-shared-" + box.id)
    as_box(cfg, box, """
import errno, os, sys
from pathlib import Path
os.umask(0o002)
home, shared = Path.home(), Path(sys.argv[1])
shared.mkdir()
target = shared / 'owned'
target.write_text('shared-owner')
private = home / 'p14-private'
private.mkdir(mode=0o700)
(private / 'data').write_text('private-synthetic')
(private / 'mountpoint').mkdir()
(private / 'outside').symlink_to(shared, target_is_directory=True)
os.mkfifo(private / 'fifo')
try:
    os.link(target, private / 'hardlink')
except OSError as error:
    if error.errno != errno.EXDEV:
        raise
(private / 'readonly').mkdir()
(private / 'readonly' / 'nested').write_text('nested')
(private / 'readonly').chmod(0o500)
""", shared)
    return shared / "owned"


def reserved(cfg, box, *, retained):
    check(identity.check_box_identity(box, cfg.project_gid, require_home=False) == box,
          "Retirement lost native numeric ownership")
    check(identity.locked_shadow(box.account), "Retirement unlocked identity")
    check(pwd.getpwnam(box.account).pw_uid == box.uid and grp.getgrnam(box.account).gr_gid == box.gid,
          "Primary UID/GID reservation changed")
    entry = lifecycle.record(box.id)
    check(entry is not None and entry.box == box and entry.phase == "done"
          and entry.decision == ("retain" if retained else "purge"), "Retirement is not durable")
    info = (Path(STATE_DIR) / lifecycle.filename(box.id)).stat()
    check(info.st_uid == info.st_gid == 0 and stat.S_IMODE(info.st_mode) == 0o600,
          "Retirement record is not root-private")
    check(management.load_box(box.id, optional=True) is None and management.pending_create(box.id) is None,
          "Retired box still has active configuration")
    check(Path(box.home).is_dir() == retained, "Private home outcome disagrees with decision")
    check(box.id not in cli("list").stdout, "Completed retirement remains launchable in list")
    cli("doctor", box.id, contains="RETAINED" if retained else "PURGED")
    operator = pwd.getpwnam(cfg.operator)
    for action in ("open", "desktop"):
        command("/usr/bin/sudo", "-n", "--", "/usr/libexec/agy-box-cli-launch", action, box.id,
                user=operator.pw_uid, group=operator.pw_gid, extra_groups=[cfg.project_gid],
                expected=3, contains="retired")
    for relative in desktop.render(box.id, box.name, box.color):
        check(not os.path.lexists(Path(operator.pw_dir) / ".local/share" / relative),
              "Retired desktop resource remains")


def assert_shared(cfg, box, other, shared):
    check(shared.stat().st_uid == box.uid and shared.stat().st_gid == cfg.project_gid,
          "Shared numeric ownership changed")
    as_box(cfg, other, "from pathlib import Path; import sys; p=Path(sys.argv[1]); "
           "p.write_text(p.read_text()+'B')", shared)
    operator = pwd.getpwnam(cfg.operator)
    command(sys.executable, "-I", "-c",
            "from pathlib import Path; import sys; p=Path(sys.argv[1]); p.write_text(p.read_text()+'O')",
            str(shared), user=operator.pw_uid, group=operator.pw_gid, extra_groups=[])
    check(shared.read_text().startswith("shared-owner") and shared.stat().st_uid == box.uid,
          "Shared file did not preserve owner and collaborative access")


def identity_suite(cfg, a, b):
    shared = private_fixture(cfg, a)
    cli("delete", a.id, expected=3, contains="Choose --retain or --purge")
    cli("delete", a.id, "--purge", expected=3, contains="--confirm")
    cli("delete", a.id, "--purge", "--confirm", b.id, expected=3, contains=a.id)
    check(lifecycle.record(a.id) is None and management.load_box(a.id) == a,
          "Unconfirmed deletion changed canonical state")
    cli("delete", a.id, "--retain", contains="retain complete")
    reserved(cfg, a, retained=True)
    check((Path(a.home) / "p14-private/data").read_text() == "private-synthetic", "Retain lost private data")
    cli("delete", a.id, "--retain")
    # Allocate a replacement with the same human name and relay. The
    # unpublished GitHub stage is deliberately retained for a later deletion
    # test; only the identity stage is needed for these actual DAC checks.
    with mutation_lock():
        replacement = management._create_identity_locked(cfg, a.name, a.color, a.relay)
    check(replacement.id != a.id and replacement.uid != a.uid and replacement.gid != a.gid,
          "Replacement reused retired primary identity")
    for old, new in ((a.subuid, replacement.subuid), (a.subgid, replacement.subgid)):
        check(old + SUBID_COUNT <= new or new + SUBID_COUNT <= old,
              "Replacement reused retired subordinate range")
    as_box(cfg, replacement, "import os,sys; os.listdir(sys.argv[1])", a.home, expected=1)
    assert_shared(cfg, a, replacement, shared)
    assert_shared(cfg, a, b, shared)

    # A coordinator death after the last private unlink, with the original
    # active record already absent, must recover from the immutable tombstone.
    script = """
import os, sys
from agy_box_cli import lifecycle
original = lifecycle.purge_home
def interrupted(*args):
    original(*args)
    os._exit(79)
lifecycle.purge_home = interrupted
lifecycle.delete(sys.argv[1], 'purge', confirmation=sys.argv[1])
"""
    command(sys.executable, "-I", "-c", script, a.id, expected=79)
    check(not Path(a.home).exists() and lifecycle.record(a.id).phase == "remove",
          "Process death did not leave recoverable purge")
    cli("list", contains="DELETE_PENDING")
    cli("delete", a.id, "--retain", expected=3, contains="exact saved deletion decision")
    cli("delete", a.id, "--purge", "--confirm", a.id, contains="purge complete")
    reserved(cfg, a, retained=False)
    assert_shared(cfg, a, b, shared)
    cli("delete", replacement.id, "--purge", "--confirm", replacement.id)
    reserved(cfg, replacement, retained=False)
    check(management.load_box(b.id) == b, "Retirement affected surviving box")
    print("PASS: real locked retired primary/subordinate IDs, replacement DAC, explicit retain/purge, "
          "pending creation deletion, process-death purge recovery and shared ownership", flush=True)


def detached(session, box):
    session.run("""
import os, subprocess
from pathlib import Path
proc=subprocess.Popen(['/usr/bin/sleep','300'], stdin=subprocess.DEVNULL,
                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
(Path(os.environ['XDG_RUNTIME_DIR'])/'p14-detached.pid').write_text(str(proc.pid))
""")
    return int((Path(runtime.path(box)) / "run/user" / str(box.uid) / "p14-detached.pid").read_text())


def no_runtime(box):
    check(not os.path.lexists(runtime.path(box)) and not os.path.lexists(display.path(box.id))
          and activation._runtime(box.id) is None and not os.path.lexists("/run/netns/agy-box-cli-" + box.id),
          "Managed box runtime remains")
    check(not execution.units(box), "Managed box services remain")
    execution.verify_processes(box, [])


def service_suite(cfg, a, b, Session, sessions):
    sa, sb = Session(a, cfg), Session(b, cfg)
    sessions.extend((sa, sb))
    shared = private_fixture(cfg, a)
    pid = detached(sa, a)
    sa.close(exit_shell=True)
    check(Path(f"/proc/{pid}").exists(), "Detached fixture died before deletion")
    # Crash immediately after publication of durable exclusion, before
    # teardown. The actual late ExecStartPre must reject a stale authorization.
    script = """
import os, sys
from agy_box_cli import lifecycle, execution
execution.stop_locked = lambda box: os._exit(79)
lifecycle.delete(sys.argv[1], 'retain')
"""
    command(sys.executable, "-I", "-c", script, a.id, expected=79)
    check(lifecycle.record(a.id).phase == "stop" and Path(f"/proc/{pid}").exists(),
          "Deletion intent did not survive coordinator death")
    cli("list", contains="DELETE_PENDING")
    Session(a, cfg, reject="Box deletion incomplete").close()
    cli("config", a.id, "--name", "Never changed", expected=3, contains="deletion incomplete")
    cli("auth", "refresh", a.id, expected=3, contains="deletion incomplete")
    cli("copy", a.id, b.id, A, "--allow-incomplete", expected=3, contains="deletion incomplete")
    cli("agy-binary", "promote", "--sha256", "0"*64, expected=3, contains="deletion")
    intent = execution.Intent(a.id, "1234567890abcdef")
    with mutation_lock():
        execution._save(intent, "start")
    command(sys.executable, "-I", "-m", "agy_box_cli.execution", "check-start", intent.id, intent.nonce,
            expected=3, contains="deletion incomplete")
    unmanaged = subprocess.Popen(["/usr/bin/sleep", "60"], user=a.uid, group=a.gid,
                                 extra_groups=[cfg.project_gid], cwd="/", close_fds=True)
    try:
        cli("delete", a.id, "--retain", expected=3, contains="Unmanaged process")
        check(unmanaged.poll() is None, "Deletion killed unmanaged same-UID process")
        check(lifecycle.record(a.id).phase == "stop" and Path(a.home).exists(),
              "Deletion bypassed unfinished stop")
    finally:
        unmanaged.terminate()
        unmanaged.wait(timeout=10)
    cli("delete", a.id, "--retain")
    reserved(cfg, a, retained=True)
    no_runtime(a)
    check(not Path(f"/proc/{pid}").exists(), "Retirement leaked detached process")
    sb.run("assert True")
    # Same-filesystem bind mount cannot be distinguished by device alone;
    # fdinfo mount IDs must reject it before any unlink in the private tree.
    mountpoint = Path(a.home) / "p14-private/mountpoint"
    command("/usr/bin/mount", "--bind", str(shared.parent), str(mountpoint))
    try:
        cli("delete", a.id, "--purge", "--confirm", a.id, expected=3, contains="Unexpected mount")
        check((Path(a.home) / "p14-private/data").read_text() == "private-synthetic"
              and shared.read_text() == "shared-owner", "Purge crossed mount or partially deleted before preflight")
        check(lifecycle.record(a.id).phase == "remove", "Mount refusal lost recoverable decision")
    finally:
        command("/usr/bin/umount", str(mountpoint))
    cli("delete", a.id, "--purge", "--confirm", a.id)
    reserved(cfg, a, retained=False)
    no_runtime(a)
    assert_shared(cfg, a, b, shared)
    sb.run("assert True")
    # Keep a genuinely retained home for reboot and erase/reinstall tests.
    # Only external relay resolution is supplied from the already verified
    # fixture; native account allocation and retirement are unchanged.
    from agy_box_cli import relay
    with patch.object(relay, "resolve_assignment", return_value=relay.Assignment(
            a.relay, a.relay_hostname, a.relay_endpoint)):
        with mutation_lock():
            retained = management._create_identity_locked(cfg, a.name, a.color, a.relay)
    private_fixture(cfg, retained)
    cli("delete", retained.id, "--retain")
    reserved(cfg, retained, retained=True)
    print("PASS: running retain/purge, actual crash and late start exclusion, unmanaged PID refusal, "
          "same-device bind-mount refusal, detached cleanup and unaffected surviving box", flush=True)


REBOOT_DIR = Path("/var/lib/agy-box-cli-ci-lifecycle")
REBOOT_STATE = "reboot.json"
BOOT_ID = Path("/proc/sys/kernel/random/boot_id")
SUDO_RULE = Path("/etc/sudoers.d/agy-box-cli")
RPM = "/usr/bin/rpm"


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def fingerprints(cfg, active, retired):
    """Snapshot only known synthetic protected data, never print its contents."""
    from agy_box_cli import agy_binary, github
    paths = [Path(CONFIG_DIR) / "config.toml", Path(CONFIG_DIR) / "wireguard.conf",
             Path(agy_binary.BIN_DIR) / agy_binary.BINARY]
    for box in active:
        paths.append(Path(BOX_DIR) / (box.id + ".toml"))
        paths.append(Path(STATE_DIR) / ("github-" + box.id + ".toml"))
        paths.append(Path(box.home) / "p14-reboot-data")
        paths.extend(sorted((Path(box.home) / ".local/share/keyrings").glob("*.keyring")))
        paths.extend(sorted((Path(box.home) / ".config/gh").glob("hosts.yml")))
    payload_decisions = []
    for entry in retired:
        paths.append(Path(STATE_DIR) / lifecycle.filename(entry.id))
        # Other suites retire real identities here too. All tombstones must
        # survive, but only the lifecycle fixtures own these data canaries.
        shared = Path(cfg.workspace_root) / ("p14-shared-" + entry.id)
        if not shared.is_dir():
            continue
        payload_decisions.append(entry.decision)
        paths.append(shared / "owned")
        if entry.decision == "retain":
            paths.append(Path(entry.home) / "p14-private/data")
    check(sorted(payload_decisions) == ["purge", "retain"],
          "Missing data-bearing retain and purge lifecycle fixtures")
    check(all(path.is_file() for path in paths), "Expected persistent lifecycle fixture is missing")
    return {str(path): [digest(path), path.stat().st_uid, path.stat().st_gid,
                        stat.S_IMODE(path.stat().st_mode)] for path in paths}


def verify_fingerprints(expected):
    for name, old in expected.items():
        path = Path(name)
        check(path.is_file() and [digest(path), path.stat().st_uid, path.stat().st_gid,
                                 stat.S_IMODE(path.stat().st_mode)] == old,
              "Protected synthetic data or numeric ownership changed: " + name)


def fixture_modules(root=None):
    root = Path(__file__).parent if root is None else root
    network = SimpleNamespace(**runpy.run_path(str(root / "network_ci.py")))
    Session = runpy.run_path(str(root / "execution_ci.py"))["Session"]
    credential = runpy.run_path(str(root / "credential_ci.py"))
    github = runpy.run_path(str(root / "github_ci.py"))
    return network, Session, credential, github


def start_peer(fixture, directory, *, fresh):
    if fresh:
        directory.mkdir(mode=0o700)
        anchor, command_name = fixture.fixture_tls(directory)
        check(anchor == Path("/etc/pki/ca-trust/source/anchors/agy-ci.crt"),
              "Lifecycle reboot checkpoint requires Fedora CA layout")
    else:
        anchor = Path("/etc/pki/ca-trust/source/anchors/agy-ci.crt")
        check(anchor.read_bytes() == (directory / "ca.crt").read_bytes(),
              "Synthetic TLS trust changed across reboot")
        (directory / "ready").unlink()
    fixture.configure_peer(directory)
    process = subprocess.Popen([fixture.IP, "netns", "exec", fixture.PEER, sys.executable,
                                "-I", str(Path(__file__).with_name("network_fixture.py")), str(directory)],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                               stdin=subprocess.DEVNULL, start_new_session=True)
    fixture.wait_for(lambda: (directory / "ready").exists(), "Synthetic lifecycle peer did not start")
    return process


def open_persisted(Session, cfg, box, credential, github, *, original=False):
    session = Session(box, cfg)
    if original:
        session.run(credential["code"](credential["REOPEN"]), timeout=35)
    else:
        session.run(credential["CLIENT"] + "\nassert c.collection_status() == 'LOCKED'\nunlock(password)",
                    timeout=35)
    session.run(github["CLIENT"] + "\nverify(1)", timeout=35)
    return session


def prepare_reboot():
    from agy_box_cli import gateway, host_guard
    cfg = management.ensure_initialized()
    active, pending = management._all_records()
    check(not pending and len(active) == 2, "Unexpected lifecycle reboot box population")
    beta = next(box for box in active.values() if box.relay == "se-got-wg-002")
    other = next(box for box in active.values() if box.id != beta.id)
    retired = list(lifecycle.records().values())
    check({entry.decision for entry in retired} == {"retain", "purge"}, "Both retirement outcomes required")
    fixture, Session, credential, github = fixture_modules()
    REBOOT_DIR.mkdir(mode=0o700)
    peer = start_peer(fixture, REBOOT_DIR / "peer", fresh=True)
    credential["pam_fixture"]()
    try:
        sessions = [open_persisted(Session, cfg, beta, credential, github, original=True),
                    open_persisted(Session, cfg, other, credential, github)]
        for box, session in zip((beta, other), sessions):
            session.run("from pathlib import Path; (Path.home()/'p14-reboot-data').write_text('persistent synthetic data')")
            detached(session, box)
            session.close(exit_shell=True)
            check(execution.lifecycle(box) == "RUNNING", "Detached workload did not survive terminal exit")
        intent = execution.Intent(other.id, "9876543210abcdef")
        with mutation_lock():
            execution._save(intent, "start")
        Session(other, cfg, reject="Interrupted execution operation").close()
        marker = {"boot": BOOT_ID.read_text().strip(), "beta": beta.id, "other": other.id,
                  "files": fingerprints(cfg, [beta, other], retired), "intent": intent.nonce}
        with open_trusted_directory(str(REBOOT_DIR)) as fd:
            atomic_write(fd, REBOOT_STATE, json.dumps(marker, sort_keys=True).encode())
        check(peer.poll() is None and gateway._read(gateway.GATEWAY_RECORD, gateway.GatewayRecord) is not None,
              "Reboot did not start with live network/workload resources")
        host_guard.verify()
        print("PASS: prepared actual live detached workloads and durable interrupted start for kernel reboot",
              flush=True)
    finally:
        credential["remove_pam_fixture"]()
    # Do NOT stop manager-owned workloads or the peer here. The kernel reboot
    # is the event under test, not a clean manager stop followed by a reboot.


def legacy_fixture(cfg):
    """Synthetic resources in the old package's namespace; never migrate them."""
    # Exact paths from the separate legacy install.py (revision 8722524).
    # Inert synthetic files only; the rule grants no sudo authorization.
    paths = {
        Path("/opt/agy-box/agy-box"): ("#!/bin/sh\nexit 77\n", 0o755),
        Path("/opt/agy-box/owner.uid"): ("synthetic legacy owner\n", 0o600),
        Path("/var/lib/agy-box/p14-fixture"): ("synthetic untouched legacy data", 0o600),
        Path("/etc/sudoers.d/90-agy-box"): ("# synthetic legacy policy\n", 0o440),
        Path("/usr/share/applications/io.agybox.Manager.desktop"): (
            "[Desktop Entry]\nType=Application\nName=Legacy fixture\nExec=/opt/agy-box/agy-box\n", 0o644),
    }
    for path, (content, mode) in paths.items():
        check(not os.path.lexists(path), "Unexpected preexisting legacy fixture")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
        path.chmod(mode)
    return {str(path): [digest(path), path.stat().st_uid, path.stat().st_gid,
                        stat.S_IMODE(path.stat().st_mode)] for path in paths}


def reboot(rpm_path):
    from agy_box_cli import gateway, host_guard, transfer
    marker = json.loads((REBOOT_DIR / REBOOT_STATE).read_text())
    check(marker["boot"] != BOOT_ID.read_text().strip(), "Kernel boot ID did not change")
    cfg = management.ensure_initialized()
    beta, other = (management.load_box(marker[key]) for key in ("beta", "other"))
    active = [beta, other]
    retired = list(lifecycle.records().values())
    verify_fingerprints(marker["files"])
    for box in active:
        no_runtime(box)
        check(identity.check_box_identity(box, cfg.project_gid) == box,
              "Reboot changed active numeric identity")
    for entry in retired:
        reserved(cfg, entry.box, retained=entry.decision == "retain")
    check(gateway._read(gateway.GATEWAY_RECORD, gateway.GatewayRecord) is None
          and not os.path.lexists("/run/netns/" + gateway.GATEWAY), "Gateway autostarted")
    host_guard.verify()
    check(host_guard._unit_info("agy-box-cli-guard.service").get("ActiveState") == "active",
          "Initial-host guard not active after kernel reboot")
    check(execution._intent(other.id, "start") == execution.Intent(other.id, marker["intent"]),
          "Durable interrupted start did not survive reboot")
    fixture, Session, credential, github = fixture_modules()
    Session(other, cfg, reject="Interrupted execution operation").close()
    cli("stop", other.id)
    no_runtime(other)
    check(not execution.excluded(other.id), "Stop did not recover rebooted interrupted start")
    print("PASS: actual kernel reboot; no autostart, preserved numeric identities and protected data, "
          "guard restored, interrupted-start recovery", flush=True)

    peer = start_peer(fixture, REBOOT_DIR / "peer", fresh=False)
    credential["pam_fixture"]()
    sessions = []
    try:
        # A conflicting durable transfer must fail actual RPM preun, keeping
        # the installed package and active authorization intact. Recover with
        # the normal transfer worker, not by deleting the marker.
        with mutation_lock():
            transfer.save({"version": 1, "src": beta.id, "dst": other.id, "id": A,
                           "nonce": "1234567890abcdef", "phase": "started",
                           "manifest": None, "worker": None})
        refused = command(RPM, "-e", "agy-box-cli", expected=None)
        check(refused.returncode != 0 and "conversation transfer" in refused.stdout + refused.stderr,
              "Actual RPM erase did not refuse conflicting transfer")
        command(RPM, "-q", "agy-box-cli")
        check(SUDO_RULE.is_file() and lifecycle.uninstall_state() is None,
              "Refused RPM erase changed authorization or uninstall state")
        cli("copy", "--recover")
        check(transfer.pending() is None, "Transfer recovery did not finish")
        sessions.extend((open_persisted(Session, cfg, beta, credential, github, original=True),
                         open_persisted(Session, cfg, other, credential, github)))
        print("PASS: native keyring and GitHub credentials reopen after kernel reboot", flush=True)
        for box, session in zip(active, sessions):
            detached(session, box)
        legacy = legacy_fixture(cfg)
        # Capture after real stop/unlock writes, but only stable configuration,
        # encrypted keyrings and shared fixture data. The actual provider may
        # flush on graceful stop, so compare credential persistence using
        # actual unlock after reinstall instead of comparing ciphertext bytes.
        project = Path(cfg.workspace_root) / "p14-retained-project"
        relocated = project.with_name("p14-relocated-project")
        as_box(cfg, beta, "from pathlib import Path; import sys; Path(sys.argv[1]).mkdir(mode=0o775)", project)
        cli("config", beta.id, "--workdir", str(project))
        beta = management.load_box(beta.id)
        active = [beta, other]
        before = fingerprints(cfg, active, retired)
        stable = {path: value for path, value in before.items() if "/keyrings/" not in path}
        lock = Path(RUNTIME_DIR) / "mutation.lock"
        lock_identity = (lock.stat().st_dev, lock.stat().st_ino)
        release = command(RPM, "-q", "--qf", "%{RELEASE}", "agy-box-cli").stdout
        script = """
import os
from agy_box_cli import lifecycle, desktop
desktop.remove = lambda *args: os._exit(79)
lifecycle.uninstall()
"""
        command(sys.executable, "-I", "-c", script, expected=79)
        check(lifecycle.uninstall_state() == lifecycle.Uninstall("pending"),
              "Interrupted package teardown lost durable exclusion")
        cli("list", expected=3, contains="Package removal incomplete")
        Session(beta, cfg, reject="Package removal incomplete").close()
        command(RPM, "-q", "agy-box-cli")
        # An unknown native namespace is NOT owned simply because it has
        # a manager-shaped name. Refuse actual RPM erase and leave it alone.
        orphan = "agy-box-cli-ffffeeee11112222"
        fixture.ipcmd("netns", "add", orphan)
        try:
            refused = command(RPM, "-e", "agy-box-cli", expected=None, timeout=180)
            check(refused.returncode != 0 and "Unrecorded managed-name network namespace" in
                  refused.stdout + refused.stderr and os.path.lexists("/run/netns/" + orphan),
                  "Erase claimed success or removed an unrecorded namespace")
            command(RPM, "-q", "agy-box-cli")
            check(lifecycle.uninstall_state() == lifecycle.Uninstall("pending") and SUDO_RULE.exists(),
                  "Unowned-resource refusal lost protected recovery or authorization")
        finally:
            fixture.ipcmd("netns", "delete", orphan)
        # Actual final erase resumes the interrupted uninstall under the same
        # installed implementation. The fixture removes only its own unknown
        # namespace; manager records and authorization are not repaired manually.
        command(RPM, "-e", "agy-box-cli", timeout=180)
        command(RPM, "-q", "agy-box-cli", expected=1)
        check(not Path("/usr/bin/agy-box-cli").exists() and not SUDO_RULE.exists(),
              "Package erase left launcher authorization or command")
        check(lifecycle.uninstall_state() == lifecycle.Uninstall("complete"), "Erase not durable")
        check(host_guard._entries() is None and gateway._read(gateway.GATEWAY_RECORD, gateway.GatewayRecord) is None
              and not os.path.lexists("/run/netns/" + gateway.GATEWAY),
              "Package erase leaked owned firewall or gateway")
        check((lock.stat().st_dev, lock.stat().st_ino) == lock_identity, "Erase replaced mutation lock inode")
        verify_fingerprints(stable)
        verify_fingerprints(legacy)
        operator = pwd.getpwnam(cfg.operator)
        for box in active + [entry.box for entry in retired]:
            no_runtime(box)
            check(identity.check_box_identity(box, cfg.project_gid, require_home=False) == box,
                  "Erase lost native identity reservation")
            for relative in desktop.render(box.id, box.name, box.color):
                check(not os.path.lexists(Path(operator.pw_dir) / ".local/share" / relative),
                      "Erase left generated desktop resource")
        for session in sessions:
            session.close()
        sessions.clear()
        print("PASS: actual RPM refusal, interrupted uninstall recovery and final erase; "
              "runtime and authorization removed, legacy/shared/private data and IDs retained", flush=True)

        project.rename(relocated)
        command(RPM, "-i", str(rpm_path), timeout=180)
        check(command(RPM, "-q", "--qf", "%{RELEASE}", "agy-box-cli").stdout == release,
              "Reinstalled RPM is not the same candidate")
        command(RPM, "-V", "agy-box-cli")
        cli("list", expected=3, contains="Installation inactive")
        for box in active:
            no_runtime(box)
        cli("init", "--operator", cfg.operator, "--workspace", cfg.workspace_root,
            contains="needs an accessible project directory")
        check(lifecycle.uninstall_state() is None and SUDO_RULE.is_file(), "Explicit init did not restore authorization")
        host_guard.verify()
        check((lock.stat().st_dev, lock.stat().st_ino) == lock_identity, "Reinstall replaced mutation lock inode")
        verify_fingerprints(stable)
        verify_fingerprints(legacy)
        for entry in retired:
            reserved(cfg, entry.box, retained=entry.decision == "retain")
        for box in active:
            no_runtime(box)
            for relative, content in desktop.render(box.id, box.name, box.color).items():
                check((Path(operator.pw_dir) / ".local/share" / relative).read_text() == content,
                      "Explicit init did not restore active launcher")
        cli("doctor", beta.id, contains="WORKSPACE_ERROR")
        check(management.load_box(other.id) == other, "Inaccessible retained project affected the healthy peer")
        cli("config", beta.id, "--workdir", str(relocated))
        check(management.load_box(beta.id).workdir == str(relocated), "Retained box workdir did not recover")
        relocated.rename(project)
        cli("config", beta.id, "--workdir", str(project))
        sessions.extend((open_persisted(Session, cfg, beta, credential, github, original=True),
                         open_persisted(Session, cfg, other, credential, github)))
        for box in active:
            cli("stop", box.id)
            no_runtime(box)
        print("PASS: same exact RPM reinstalled, no automatic launch, original init restores only active "
              "authorization, real encrypted credentials reopened, legacy and ownership unchanged", flush=True)
    finally:
        for session in sessions:
            session.close()
        credential["remove_pam_fixture"]()
        fixture.terminate(peer)
        if fixture.OUTER in gateway._links():
            fixture.ipcmd("link", "delete", fixture.OUTER)
        if os.path.lexists("/run/netns/" + fixture.PEER):
            fixture.ipcmd("netns", "delete", fixture.PEER)
        anchor = Path("/etc/pki/ca-trust/source/anchors/agy-ci.crt")
        check(anchor.read_bytes() == (REBOOT_DIR / "peer/ca.crt").read_bytes(), "Unexpected test CA replacement")
        anchor.unlink()
        fixture.cmd("/usr/bin/update-ca-trust")


def prepare_upgrade_state(fixture, Session, credential, github):
    """Prepare real P16 state without requalifying the known-defective old RPM.

    Use the pinned baseline's external-provider fixtures and actual installed
    production creation, credential, authorization, deletion and AGY paths.
    No successful baseline refresh or removal is needed to prepare the
    two surviving identities; the corrected candidate's full suites test
    those mutations independently.
    """
    from agy_box_cli import github as native_github, relay
    root = Path(__file__).parent / "baseline"
    baseline_execution = runpy.run_path(str(root / "execution_ci.py"))
    operator_name = baseline_execution["OPERATOR"]
    fixture.cmd("/usr/sbin/useradd", "--no-create-home", "--no-log-init",
                "--user-group", "--shell", "/bin/bash", "--", operator_name, timeout=90)
    operator = pwd.getpwnam(operator_name)
    Path(operator.pw_dir).mkdir(mode=0o700)
    os.chown(operator.pw_dir, operator.pw_uid, operator.pw_gid)
    cfg = management.initialize(operator_name, baseline_execution["WORKSPACE"], False, False)
    runpy.run_path(str(root / "baseline_ci.py"))["adopt"](cfg)
    env = native_github.clean_env({"HOME": operator.pw_dir, "USER": operator.pw_name,
                                  "LOGNAME": operator.pw_name})
    who = {"user": operator.pw_uid, "group": operator.pw_gid, "extra_groups": [cfg.project_gid]}
    account = github["ACCOUNT"]
    for key, value in (("user.name", account.name), ("user.email", account.email)):
        native_github.quiet([native_github.GIT, "config", "--global", key, value], env, who=who)

    def assigned(name, tunnel):
        endpoint = {"se-got-wg-001": fixture.EP_A, "se-got-wg-002": fixture.EP_B,
                    "se-got-wg-003": fixture.EP_C}[name]
        return relay.Assignment(name, relay.socks_hostname(name), endpoint)

    source = native_github.source
    worker = github["fixture_worker"](execution.auth_arguments, credential, "ok", 1)
    with patch.object(relay, "resolve_assignment", side_effect=assigned), \
         patch.object(native_github, "source", side_effect=lambda config: source(
             config, runner=github["source_runner"](1, config))), \
         patch.object(execution, "auth_arguments", side_effect=worker):
        for name, color, selected in (("Upgrade Alpha", "#123456", "se-got-wg-001"),
                                      ("Upgrade Beta", "#234567", "se-got-wg-002")):
            github["public"]("create", "--name", name, "--color", color, "--relay", selected)
    active, pending = management._all_records()
    check(len(active) == 2 and not pending, "Baseline creation did not complete")
    for box in active.values():
        check(native_github.status(box.id) == "PROVISIONED_UNVERIFIED",
              "Baseline provisioning not durable")
        session = Session(box, cfg)
        try:
            session.run(github["CLIENT"] + "\nverify(1)", timeout=35)
            if box.relay == "se-got-wg-002":
                # Same real P07 native encrypted secret used by open_persisted.
                session.run(credential["code"](
                    "assert c.collection_status() == 'UNLOCKED'\nstore()\nlookup()\nassert_encrypted()"),
                    timeout=35)
        finally:
            management.stop(box.id)
            session.close()
        no_runtime(box)

    # Real reserved identities and actual retained/purged private data.
    # An incomplete identity is deliberately retired through the public
    # deletion command, as in the original P16 lifecycle fixture.
    for decision in ("retain", "purge"):
        with patch.object(relay, "resolve_assignment", side_effect=assigned), mutation_lock():
            retired = management._create_identity_locked(
                cfg, "Upgrade " + decision, "#345678", "se-got-wg-003")
        private_fixture(cfg, retired)
        if decision == "retain":
            cli("delete", retired.id, "--retain")
        else:
            cli("delete", retired.id, "--purge", "--confirm", retired.id)
        reserved(cfg, retired, retained=decision == "retain")
    print("PASS: exact historical RPM prepared two native credential identities, "
          "retained/purged numeric reservations and shared/private state", flush=True)


def upgrade(rpm_path, candidate_sha, candidate_digest, fedora):
    """Actual upgrade from the original P16 acceptance RPM with protected data and live workloads.

    The baseline is the identical previously qualified P16 artifact.
    The target is the exact same RPM as the full candidate's other V jobs.
    """
    from agy_box_cli import gateway, host_guard
    baseline_sha = "d113ba01aded22fadbf253f8e8c74f193064546c"
    check(len(candidate_sha) == 40 and all(c in "0123456789abcdef" for c in candidate_sha)
          and len(candidate_digest) == 64 and digest(rpm_path) == candidate_digest,
          "Upgrade candidate identity or bytes mismatch")
    old_release = "2." + baseline_sha + ".fc43"
    check(fedora in ("43", "44"), "Unexpected Fedora guest release")
    new_release = f"8.{candidate_sha}.fc{fedora}"
    check(command(RPM, "-q", "--qf", "%{RELEASE}", "agy-box-cli").stdout == old_release,
          "Upgrade did not start with the actual P16 RPM")
    check(command(RPM, "-qp", "--qf", "%{RELEASE}", str(rpm_path)).stdout == new_release,
          "Upgrade input has wrong RPM release")
    check(command(RPM, "-q", "--qf", "%{ARCH}", "agy-box-cli").stdout == "noarch"
          and command(RPM, "-qp", "--qf", "%{ARCH}", str(rpm_path)).stdout == "x86_64",
          "Live upgrade must use historical noarch and native candidate RPMs")
    fixture, Session, credential, github = fixture_modules(Path(__file__).parent / "baseline")
    REBOOT_DIR.mkdir(mode=0o700)
    peer = start_peer(fixture, REBOOT_DIR / "peer", fresh=True)
    credential["pam_fixture"]()
    sessions = []
    boxes = ()
    compatibility_link = None
    try:
        # The exact P16 RPM only understands the legacy CA paths. In an
        # isolated guest, let it use the same distributor trust bundle to
        # prepare live historical state. Remove the alias before upgrading.
        legacy = Path("/etc/pki/tls/certs/ca-bundle.crt")
        if not (legacy.is_file() or Path("/etc/ssl/certs/ca-certificates.crt").is_file()):
            bundle = Path("/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem")
            check(bundle.is_file() and not os.path.lexists(legacy),
                  "Cannot scope the historical CA compatibility fixture")
            legacy.symlink_to(bundle)
            compatibility_link = legacy
            print("Historical RPM uses the stock trust bundle through a temporary compatibility link", flush=True)
        prepare_upgrade_state(fixture, Session, credential, github)
        cfg = management.ensure_initialized()
        active, pending = management._all_records()
        check(not pending and len(active) == 2, "Unexpected upgrade box population")
        beta = next(box for box in active.values() if box.relay == "se-got-wg-002")
        other = next(box for box in active.values() if box.id != beta.id)
        boxes = (beta, other)
        retired = list(lifecycle.records().values())
        check({entry.decision for entry in retired} == {"retain", "purge"},
              "Missing retired identity upgrade fixtures")
        sessions.extend((open_persisted(Session, cfg, beta, credential, github, original=True),
                         open_persisted(Session, cfg, other, credential, github)))
        pids = []
        for box, session in zip(boxes, sessions):
            session.run("from pathlib import Path; (Path.home()/'p14-reboot-data').write_text('persistent synthetic data')")
            pids.append(detached(session, box))
        before = fingerprints(cfg, boxes, retired)
        stable = {path: value for path, value in before.items() if "/keyrings/" not in path}
        legacy = legacy_fixture(cfg)
        lock = Path(RUNTIME_DIR) / "mutation.lock"
        lock_identity = (lock.stat().st_dev, lock.stat().st_ino)
        authorization = digest(SUDO_RULE)
        operator = pwd.getpwnam(cfg.operator)
        launchers = {str(Path(operator.pw_dir) / ".local/share" / relative): digest(
            Path(operator.pw_dir) / ".local/share" / relative)
            for box in boxes for relative in desktop.render(box.id, box.name, box.color)}
        namespace = {box.id: os.stat("/run/netns/agy-box-cli-" + box.id).st_ino for box in boxes}
        units = {box.id: {unit: info["MainPID"] for unit, info in execution.units(box)}
                 for box in boxes}
        exits = {box.id: activation.observation(box).address for box in boxes}
        check(len(set(exits.values())) == 2, "Baseline boxes lack distinct exits")
        check(lifecycle.uninstall_state() is None, "Baseline already retiring")
        host_guard.verify()
        # Real dependency-resolving native upgrade; no downgrade, --force,
        # skipped dependency checks or fake uninstall hook. The fixture
        # uses the corrected Fedora credential library while retaining the
        # exact historical manager RPM and all native live workload checks.
        print("Live upgrade credential library before:", command(RPM, "-q", "libsecret.x86_64").stdout,
              flush=True)
        if compatibility_link is not None:
            compatibility_link.unlink()
            compatibility_link = None
            print("Historical CA compatibility link removed before native upgrade", flush=True)
        command("/usr/bin/dnf", "-y", "--setopt=install_weak_deps=False", "--setopt=timeout=30",
                "upgrade", str(rpm_path), timeout=600)
        print("Live upgrade credential library after:",
              command(RPM, "-q", "libsecret.x86_64").stdout, flush=True)
        check(command(RPM, "-q", "--qf", "%{RELEASE}", "agy-box-cli").stdout == new_release,
              "Native RPM upgrade did not install the candidate")
        check(command(RPM, "-q", "--qf", "%{ARCH}", "agy-box-cli").stdout == "x86_64",
              "Native RPM upgrade did not replace the historical architecture")
        command(RPM, "-V", "agy-box-cli")
        # From this point audit only the corrected package. The old domain
        # mismatch is already independently documented by the P17 audit.
        command(sys.executable, "-I", str(Path(__file__).with_name("audit_ci.py")), "--begin")
        check(digest(rpm_path) == candidate_digest and lifecycle.uninstall_state() is None,
              "Upgrade modified candidate or executed retirement")
        check((lock.stat().st_dev, lock.stat().st_ino) == lock_identity and digest(SUDO_RULE) == authorization,
              "Upgrade replaced mutation lock or launcher authorization")
        check(all(digest(path) == old for path, old in launchers.items()),
              "Upgrade replaced existing desktop launchers")
        verify_fingerprints(stable)
        verify_fingerprints(legacy)
        host_guard.verify()
        for entry in retired:
            reserved(cfg, entry.box, retained=entry.decision == "retain")
        for box, session, pid in zip(boxes, sessions, pids):
            check(management.load_box(box.id) == box and identity.check_box_identity(box, cfg.project_gid) == box,
                  "Upgrade changed active identity")
            check(Path(f"/proc/{pid}").exists() and execution.cgroup(box.id) in Path(f"/proc/{pid}/cgroup").read_text(),
                  "Upgrade stopped a live detached workload")
            check(os.stat("/run/netns/agy-box-cli-" + box.id).st_ino == namespace[box.id]
                  and {unit: info["MainPID"] for unit, info in execution.units(box)} == units[box.id],
                  "Upgrade replaced live namespace or service")
            session.run(github["CLIENT"] + "\nverify(1)", timeout=35)
            output = cli("doctor", box.id).stdout
            lines = output.splitlines()
            header = next(line.split("\t") for line in lines if line.startswith("ID\tRELAY\t"))
            values = next(line.split("\t") for line in lines if line.startswith(box.id + "\t"))
            row = dict(zip(header, values, strict=True))
            print("Live upgrade doctor:", row["RUNTIME"], row["NETWORK"], row["ENABLED"], row["DETAIL"], flush=True)
            check((row["RUNTIME"], row["NETWORK"], row["LAST_EXIT"]) == ("RUNNING", "OFFLINE", exits[box.id])
                  and row["ENABLED"] == "no" and row["DETAIL"] == "RESOLVER_DOMAIN"
                  and not execution.excluded(box.id),
                  "Candidate doctor failed to close the old incorrectly confined resolver path")
        print("PASS: actual P16-to-candidate RPM upgrade, live services and detached workloads, "
              "old resolver paths closed by doctor, protected state/ownership, authorization, legacy and numeric reservations unchanged",
              flush=True)
        for box, session in zip(boxes, sessions):
            cli("stop", box.id)
            session.close()
            no_runtime(box)
        sessions.clear()
        # A fresh process launches the installed candidate, not an already
        # imported baseline Python module. Native collections unlock normally.
        sessions.extend((open_persisted(Session, cfg, beta, credential, github, original=True),
                         open_persisted(Session, cfg, other, credential, github)))
        check_shell = runpy.run_path(str(Path(__file__).with_name("execution_ci.py")))["check_shell"]
        for box, session in zip(boxes, sessions):
            expected = fixture.EXIT_B if box.relay == "se-got-wg-002" else fixture.EXIT_A
            check_shell(session, cfg, expected, fixture.TARGET, fixture.PORT)
            cli("stop", box.id)
            no_runtime(box)
        verify_fingerprints(stable)
        verify_fingerprints(legacy)
        host_guard.verify()
        print("PASS: fresh candidate launches after upgrade, actual isolated network and private credential "
              "reopen, clean owned stop and preserved data", flush=True)
    finally:
        if compatibility_link is not None:
            compatibility_link.unlink()
        for box in boxes:
            if management.load_box(box.id, optional=True) is not None:
                management.stop(box.id)
        for session in sessions:
            session.close()
        credential["remove_pam_fixture"]()
        fixture.terminate(peer)
        if fixture.OUTER in gateway._links():
            fixture.ipcmd("link", "delete", fixture.OUTER)
        if os.path.lexists("/run/netns/" + fixture.PEER):
            fixture.ipcmd("netns", "delete", fixture.PEER)
        anchor = Path("/etc/pki/ca-trust/source/anchors/agy-ci.crt")
        check(anchor.read_bytes() == (REBOOT_DIR / "peer/ca.crt").read_bytes(),
              "Unexpected test CA replacement")
        anchor.unlink()
        fixture.cmd("/usr/bin/update-ca-trust")


if __name__ == "__main__":
    check(os.environ.get("AGY_BOX_CI") == "1" and os.environ.get("AGY_BOX_LIFECYCLE_CI") == "1"
          and os.geteuid() == 0, "Disposable Fedora lifecycle checkpoint only")
    if sys.argv[1:] == ["--prepare-reboot"]:
        prepare_reboot()
    elif len(sys.argv) == 3 and sys.argv[1] == "--reboot":
        reboot(Path(sys.argv[2]))
    elif len(sys.argv) == 6 and sys.argv[1] == "--upgrade":
        upgrade(Path(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5])
    else:
        raise SystemExit("Select prepare-reboot, reboot or upgrade with exact candidate")
