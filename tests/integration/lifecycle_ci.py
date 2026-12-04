"""P14 real native identities, durable deletion and package lifecycle fixtures."""
import errno
import grp
import os
from pathlib import Path
import pwd
import stat
import subprocess
import sys

from agy_box_cli import activation, desktop, display, execution, identity, lifecycle, management, runtime
from agy_box_cli.config import STATE_DIR, SUBID_COUNT
from agy_box_cli.state import mutation_lock

A = "11111111-1111-4111-8111-111111111111"


def check(ok, message):
    if not ok:
        raise AssertionError(message)


def command(*args, expected=0, contains=None, timeout=120, **kwargs):
    proc = subprocess.run(args, cwd="/", capture_output=True, text=True, timeout=timeout, **kwargs)
    check(proc.returncode == expected,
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
    print("PASS: running retain/purge, actual crash and late start exclusion, unmanaged PID refusal, "
          "same-device bind-mount refusal, detached cleanup and unaffected surviving box", flush=True)
