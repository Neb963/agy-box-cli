"""P12 actual installed worker, distinct UIDs, SQLite/WAL, and recovery.

Only disposable synthetic data. Fedora userspace runs the real per-UID
workers; the Linux execution suite additionally runs the public command
through real systemd services, exclusion and process interruption.
"""
import contextlib
from dataclasses import replace
import errno
import hashlib
import io
import json
import os
from pathlib import Path
import pwd
import shutil
import stat
import subprocess
import sys
import tempfile
from unittest.mock import patch

from agy_box_cli import execution, management, transfer, transfer_worker as worker
from agy_box_cli.state import StateError, mutation_lock

A = "11111111-1111-4111-8111-111111111111"
B = "22222222-2222-4222-8222-222222222222"
C = "33333333-3333-4333-8333-333333333333"
D = "44444444-4444-4444-8444-444444444444"
E = "55555555-5555-4555-8555-555555555555"
NONCE = "abcd1234abcd1234"
FIXTURE = Path(__file__).with_name("conversation_fixture.py")


def check(ok, message):
    if not ok:
        raise AssertionError(message)


def app(home):
    return Path(home) / ".gemini" / "antigravity-cli"


def as_user(cfg, box, args, data=None, *, home=None, timeout=90):
    env = execution.clean_environment(box)
    if home is not None:
        env["HOME"] = str(home)
    return subprocess.run(args, cwd="/", input=data, capture_output=True, timeout=timeout,
                          user=box.uid, group=box.gid, extra_groups=[cfg.project_gid],
                          env=env, umask=0o077)


def code(cfg, box, script, *, home=None):
    proc = as_user(cfg, box, [sys.executable, "-I", "-"], script.encode(), home=home)
    check(proc.returncode == 0, "Synthetic user fixture failed: " + proc.stderr.decode(errors="replace")[-800:])
    return proc.stdout


def snapshot(root):
    """Test-only observation of synthetic data, including modes and mtime."""
    if not root.exists():
        return {}
    result = {}
    for path in sorted(root.rglob("*")):
        relative = str(path.relative_to(root))
        info = path.lstat()
        if stat.S_ISDIR(info.st_mode):
            # Publishing/restoring selected children changes parent mtime.
            result[relative] = ("dir", info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode))
        elif stat.S_ISREG(info.st_mode):
            with path.open("rb") as stream:
                digest = hashlib.file_digest(stream, "sha256").hexdigest()
            result[relative] = ("file", info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode),
                                info.st_mtime_ns, digest)
        else:
            result[relative] = ("special", info.st_mode, os.readlink(path) if path.is_symlink() else None)
    return result


def make_source(cfg, box, home=None):
    home = home or box.home
    script = FIXTURE.read_text().split('if __name__ == "__main__":')[0] + r"""
import os
root = create(Path.home())
for identifier in (A, C):
    brain = root / "brain" / identifier / "nested"
    brain.mkdir(parents=True)
    file = brain / "working memory.txt"
    file.write_text("synthetic " + identifier)
    file.chmod(0o700)
    os.utime(file, ns=(1700000000123456789, 1700000000123456789))
(root / "annotations").mkdir()
(root / "annotations" / (A + ".pbtxt")).write_text("synthetic annotation")
(root / "settings.json").write_text("synthetic source settings")
(root / "precompact").mkdir()
(root / "precompact" / (A + ".db")).write_text("not copied")
with sqlite3.connect(root / "conversation_summaries.db") as db:
    db.execute("INSERT INTO conversation_summaries(conversation_id,title,parent_conversation_id) VALUES(?,?,?)",
               ("55555555-5555-4555-8555-555555555555", "Missing child", A))
"""
    code(cfg, box, script, home=home)
    # Force a real committed WAL to survive writer process death. The native
    # source is never opened by the manager's SQLite connection.
    code(cfg, box, r"""
import os, sqlite3
from pathlib import Path
p = Path.home()/".gemini/antigravity-cli/conversations/11111111-1111-4111-8111-111111111111.db"
db = sqlite3.connect(p)
assert db.execute("PRAGMA journal_mode=WAL").fetchone() == ("wal",)
db.execute("PRAGMA wal_autocheckpoint=0")
db.execute("INSERT INTO steps(idx, step_payload) VALUES(?, ?)", (7, b"committed WAL fixture"))
db.commit()
os._exit(0)
""", home=home)
    root = app(home)
    check((root / "conversations" / (A + ".db-wal")).stat().st_size > 32,
          "Fixture did not leave actual committed WAL")
    # The main file alone must not contain the committed row.
    code(cfg, box, r"""
import sqlite3, shutil, tempfile
from pathlib import Path
source = Path.home()/".gemini/antigravity-cli/conversations/11111111-1111-4111-8111-111111111111.db"
with tempfile.TemporaryDirectory() as temp:
    target = Path(temp)/"raw.db"
    shutil.copyfile(source, target)
    db = sqlite3.connect(target)
    assert db.execute("SELECT idx FROM steps WHERE idx=7").fetchall() == []
    db.close()
""", home=home)
    return root


def make_destination(cfg, box, home=None):
    home = home or box.home
    code(cfg, box, r"""
from pathlib import Path
import sqlite3
root = Path.home()/".gemini/antigravity-cli"
(root/"conversations").mkdir(parents=True)
for identifier in ("11111111-1111-4111-8111-111111111111",
                   "22222222-2222-4222-8222-222222222222"):
    with sqlite3.connect(root/"conversations"/(identifier+".db")) as db:
        db.execute("CREATE TABLE old_state(value TEXT)")
        db.execute("INSERT INTO old_state VALUES ('old synthetic state')")
(root/"conversations"/"11111111-1111-4111-8111-111111111111.db-wal").write_bytes(b"old synthetic WAL")
(root/"conversations"/"11111111-1111-4111-8111-111111111111.db-shm").write_bytes(b"old synthetic SHM")
# Collision only in a child's stale sidecar, no child database.
(root/"conversations"/"33333333-3333-4333-8333-333333333333.db-journal").write_bytes(b"stale child sidecar")
(root/"brain"/"11111111-1111-4111-8111-111111111111").mkdir(parents=True)
(root/"brain"/"11111111-1111-4111-8111-111111111111"/"old.txt").write_text("old brain")
(root/"annotations").mkdir()
(root/"annotations"/"33333333-3333-4333-8333-333333333333.pbtxt").write_text("old child annotation")
(root/"conversation_summaries.db").write_bytes(b"untouched destination global index")
(root/"settings.json").write_text("untouched destination settings")
(root/"cache").mkdir()
(root/"cache"/"last_conversations.json").write_text("untouched destination cache")
""", home=home)
    return app(home)


def call_worker(cfg, box, action, payload, data=None, *, home=None, nonce=NONCE, expected=0, contains=None):
    proc = as_user(cfg, box, [sys.executable, "-I", "-m", "agy_box_cli.transfer_worker",
                             action, nonce, json.dumps(payload)], data, home=home)
    stderr = proc.stderr.decode(errors="replace")
    check(proc.returncode == expected, f"Installed {action} returned {proc.returncode}: {stderr[-500:]}")
    if contains:
        check(contains in stderr, f"Missing {action} refusal category: {stderr[-300:]}")
    if expected:
        return None
    return proc.stdout if action == "export" else json.loads(proc.stdout)


def verify_copied(cfg, box, root, source, before, *, home=None):
    check((root/"brain"/A/"nested"/"working memory.txt").read_text() == "synthetic " + A,
          "Brain artifact not preserved")
    check((root/"brain"/C/"nested"/"working memory.txt").read_text() == "synthetic " + C,
          "Identifiable child brain missing")
    check((root/"annotations"/(A+".pbtxt")).read_text() == "synthetic annotation",
          "Optional annotation missing")
    check(not (root/"annotations"/(C+".pbtxt")).exists(), "Stale child annotation mixed into new state")
    for identifier in (A, C):
        for suffix in ("-wal", "-shm", "-journal"):
            check(not (root/"conversations"/(identifier+".db"+suffix)).exists(), "Old sidecar remains visible")
    check(not (root/"conversations"/(D+".db")).exists(), "Unrelated source database copied")
    check(not (root/"precompact").exists(), "Unrelated source backup copied")
    for relative in ("conversations/"+B+".db", "conversation_summaries.db", "settings.json",
                     "cache/last_conversations.json"):
        check(snapshot(root)[relative] == before[relative], "Unrelated destination state changed")
    for identifier in (A, C):
        path = root/"brain"/identifier/"nested"/"working memory.txt"
        info = path.stat()
        check(info.st_uid == box.uid and stat.S_IMODE(info.st_mode) == 0o700
              and info.st_mtime_ns == 1700000000123456789, "Destination ownership/metadata mismatch")
        check(info.st_uid != (source/"brain"/identifier/"nested"/"working memory.txt").stat().st_uid,
              "Source owner was imported")
    code(cfg, box, r"""
import sqlite3
from pathlib import Path
root = Path.home()/".gemini/antigravity-cli/conversations"
a = sqlite3.connect((root/"11111111-1111-4111-8111-111111111111.db").as_uri()+"?mode=ro", uri=True)
assert a.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
assert a.execute("PRAGMA journal_mode").fetchone() == ("delete",)
assert a.execute("SELECT step_payload FROM steps WHERE idx=7").fetchone() == (b"committed WAL fixture",)
a.close()
c = sqlite3.connect((root/"33333333-3333-4333-8333-333333333333.db").as_uri()+"?mode=ro", uri=True)
assert c.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
assert c.execute("SELECT cascade_id FROM trajectory_meta").fetchone() == ("33333333-3333-4333-8333-333333333333",)
c.close()
""", home=home)


def verify_backup(root, nonce, manifest, before):
    stage = root/worker.stage_name(nonce)
    check(stat.S_IMODE(stage.stat().st_mode) == 0o700 and not (stage/"new").exists(),
          "Committed overwrite backup not private/finished")
    check(json.loads((stage/"manifest.json").read_text()) == manifest, "Wrong retained manifest")
    paths = worker.components(manifest["ids"])
    for slot, ((parent, name), directory) in enumerate(paths):
        source = parent+"/"+name
        backup = stage/"old"/str(slot)
        check(backup.exists() == manifest["old"][slot], "Backup slot existence incorrect")
        if not backup.exists():
            continue
        if directory:
            for relative, expected in before.items():
                if relative.startswith(source+"/"):
                    result = snapshot(backup)[relative[len(source)+1:]]
                    check(result == expected, "Old brain tree was not preserved")
        else:
            check(hashlib.sha256(backup.read_bytes()).hexdigest() == before[source][-1],
                  "Old database/sidecar/annotation bytes not preserved")


def cleanup_home(home):
    # Test fixture only; no operator paths. Root is allowed to remove its
    # own synthetic fixture after both workers have stopped.
    path = Path(home)/".gemini"
    if path.exists():
        shutil.rmtree(path)


def direct_suite(cfg, a, b, *, homes=None):
    ah, bh = homes or (a.home, b.home)
    check(not (Path(ah)/".gemini").exists() and not (Path(bh)/".gemini").exists(),
          "Refusing pre-existing AGY state in transfer fixture")
    try:
        src = make_source(cfg, a, ah)
        before_src = snapshot(src)
        plan = call_worker(cfg, a, "plan", A, home=ah)
        check(plan["ids"] == [A, C] and plan["workspace"] == ["/srv/projects/alpha"]
              and plan["unresolved"] == ["database:"+E], "Source plan or dependency report incorrect")
        archive = call_worker(cfg, a, "export", plan["ids"], home=ah)
        check(snapshot(src) == before_src, "Source export modified original DB/WAL or metadata")
        call_worker(cfg, b, "stage", {"ids": plan["ids"], "overwrite": False},
                    archive, home=bh, expected=3, contains="not initialized")
        check(not (Path(bh)/".gemini").exists(), "Transfer initialized destination")
        dst = make_destination(cfg, b, bh)
        before_dst = snapshot(dst)
        preflight = call_worker(cfg, b, "preflight", plan["ids"], home=bh)
        check(preflight["old"][7] and not preflight["old"][4],
              "Preflight did not inspect the child-only stale sidecar")
        call_worker(cfg, b, "stage", {"ids": plan["ids"], "overwrite": False},
                    archive, home=bh, expected=3, contains="Destination collision")
        check(snapshot(dst) == before_dst, "Collision changed destination")
        manifest = call_worker(cfg, b, "stage", {"ids": plan["ids"], "overwrite": True}, archive, home=bh)
        check(manifest["ids"] == [A, C] and manifest["old"][7] and not manifest["old"][4],
              "Child-only stale sidecar not included in collision manifest")
        call_worker(cfg, b, "publish", manifest, home=bh)
        verify_copied(cfg, b, dst, src, before_dst, home=bh)
        call_worker(cfg, b, "rollback", manifest, home=bh)
        # Repeated rollback is safe until the durable marker can advance.
        call_worker(cfg, b, "rollback", manifest, home=bh)
        call_worker(cfg, b, "discard", None, home=bh)
        check(snapshot(dst) == before_dst, "Actual rollback did not restore original destination")
        manifest = call_worker(cfg, b, "stage", {"ids": plan["ids"], "overwrite": True}, archive, home=bh)
        call_worker(cfg, b, "publish", manifest, home=bh)
        call_worker(cfg, b, "finish", manifest, home=bh)
        call_worker(cfg, b, "finish", manifest, home=bh)
        verify_copied(cfg, b, dst, src, before_dst, home=bh)
        verify_backup(dst, NONCE, manifest, before_dst)
        check(snapshot(src) == before_src, "Source changed after publication/recovery")
        # A stale destination picker can detach an already copied child
        # and point the root at a different workspace. The next stopped
        # source review reports the disagreement instead of trusting it.
        code(cfg, b, f"""
from pathlib import Path
import sqlite3
path = Path.home() / ".gemini/antigravity-cli/conversation_summaries.db"
path.unlink()
with sqlite3.connect(path) as db:
    db.execute("CREATE TABLE conversation_summaries (conversation_id TEXT PRIMARY KEY, title TEXT, workspace_uris TEXT, parent_conversation_id TEXT)")
    db.execute("INSERT INTO conversation_summaries VALUES (?,?,?,NULL)", (
        {A!r}, "Synthetic old picker", '["file:///srv/projects/beta"]'))
""", home=bh)
        next_plan = call_worker(cfg, b, "plan", A, home=bh)
        check(next_plan["workspace"] is None and f"lineage:{A}" in next_plan["unresolved"]
              and f"workspace:{A}" in next_plan["unresolved"]
              and f"lineage:{C}" in next_plan["unresolved"]
              and (dst / "conversations" / (C + ".db")).is_file(),
              "Repeated handoff silently trusted a conflicting workspace or lineage")
        # A checked picker generated by the synthetic vendor repairs the
        # disagreement. The manager must then carry the child on to a third
        # private home with a distinct native UID, without rewriting either
        # source picker or removing the first overwrite backup.
        code(cfg, b, f"""
from pathlib import Path
import sqlite3
path = Path.home() / ".gemini/antigravity-cli/conversation_summaries.db"
with sqlite3.connect(path) as db:
    db.execute("UPDATE conversation_summaries SET workspace_uris=? WHERE conversation_id=?", (
        '["file:///srv/projects/alpha"]', {A!r}))
    db.execute("INSERT INTO conversation_summaries VALUES (?,?,?,?)", (
        {C!r}, "Synthetic child", '["file:///srv/projects/alpha"]', {A!r}))
""", home=bh)
        next_plan = call_worker(cfg, b, "plan", A, home=bh)
        check(next_plan["ids"] == [A, C] and not next_plan["unresolved"]
              and next_plan["workspace"] == ["/srv/projects/alpha"],
              "Recognized workspace and lineage did not restore a complete plan")
        before_second = snapshot(dst)
        second = call_worker(cfg, b, "export", next_plan["ids"], home=bh)
        operator = pwd.getpwnam(cfg.operator)
        third = replace(a, uid=operator.pw_uid, gid=operator.pw_gid)
        check(len({a.uid, b.uid, third.uid}) == 3, "Expected three distinct handoff fixture UIDs")
        with tempfile.TemporaryDirectory(prefix="agy-handoff-ci-") as temporary:
            path = Path(temporary)
            path.chmod(0o711)
            third_home = path / "home"
            third_home.mkdir(mode=0o700)
            os.chown(third_home, third.uid, third.gid)
            target = make_destination(cfg, third, third_home)
            before_third = snapshot(target)
            receipt = call_worker(cfg, third, "stage", {"ids": next_plan["ids"], "overwrite": True},
                                  second, home=third_home)
            call_worker(cfg, third, "publish", receipt, home=third_home)
            call_worker(cfg, third, "finish", receipt, home=third_home)
            verify_copied(cfg, third, target, dst, before_third, home=third_home)
            verify_backup(target, NONCE, receipt, before_third)
        check(snapshot(dst) == before_second and snapshot(src) == before_src,
              "Repeated handoff changed source history or the first retained backup")
        check(not os.access(src, os.W_OK) or os.geteuid() == 0, "Unexpected test observer")
        print("PASS: real per-UID SQLite WAL snapshot, child and brain/annotation, collision and complete backup, idempotent rollback; source/unrelated state unchanged", flush=True)
        print("PASS: chained native overwrite preserves the selected child and both receipts across three private UIDs", flush=True)
    finally:
        cleanup_home(ah)
        cleanup_home(bh)


def cli(*args, expected=0, contains=None):
    proc = subprocess.run(["/usr/bin/agy-box-cli", *args], cwd="/", capture_output=True,
                          text=True, timeout=150)
    check(proc.returncode == expected,
          f"Public {args[0]} returned {proc.returncode}: {proc.stderr[-500:]}")
    if contains:
        check(contains in proc.stdout + proc.stderr, f"Missing public refusal: {proc.stderr[-500:]}")
    return proc.stdout


def no_pending(a, b):
    check(transfer.pending() is None, "Unexpected durable transfer marker")
    for box in (a, b):
        check(not execution.excluded(box.id) and not execution.units(box)
              and execution.lifecycle(box) == "STOPPED", "Transfer leaked or excluded a stopped runtime")


def refused(a, b, *args, contains=None):
    cli("copy", a.id, b.id, A, *args, expected=3, contains=contains)
    no_pending(a, b)


def interrupt(a, b, point):
    """Kill the actual coordinator before/after commit, or the real worker
    after two individually flushed renames. No fault switch ships in code."""
    source = r"""
import os, sys
from agy_box_cli import transfer as t
point, src, dst, identifier = sys.argv[1:]
original_worker, original_args = t.run_worker, t.arguments
def injected(box, marker, action, payload=None, **kw):
    if point == "mid" and action == "publish":
        def args(*a, **k):
            argv = list(original_args(*a, **k))
            i = argv.index("agy_box_cli.transfer_worker")
            worker_code = '''
import os
from agy_box_cli import transfer_worker as w
original=w.Tree.rename
count=0
def rename(self,*a):
    global count
    original(self,*a)
    count+=1
    if count==2:
        os._exit(79)
w.Tree.rename=rename
raise SystemExit(w.main())
'''
            argv[i-1:i+1] = ["-c", worker_code]
            return tuple(argv)
        t.arguments = args
        try:
            original_worker(box, marker, action, payload, **kw)
        finally:
            os._exit(79)
    if point == "after" and action == "finish":
        os._exit(79)
    result = original_worker(box, marker, action, payload, **kw)
    if point == "before" and action == "publish":
        os._exit(79)
    return result
t.run_worker=injected
t.copy(src, dst, identifier, overwrite=True, allow_incomplete=True)
raise AssertionError("Did not reach injection")
"""
    proc = subprocess.run([sys.executable, "-I", "-c", source, point, a.id, b.id, A],
                          cwd="/", capture_output=True, timeout=150)
    check(proc.returncode == 79,
          "Actual interruption checkpoint failed: "+proc.stderr.decode(errors="replace")[-600:])
    marker = transfer.pending()
    check(marker is not None and marker["phase"] == ("committed" if point == "after" else "prepared"),
          "Interruption did not preserve the correct durable phase")
    return marker


def exclusion(cfg, a, b, marker):
    operator = pwd.getpwnam(cfg.operator)
    for box in (a, b):
        check(execution.lifecycle(box) == "TRANSFER_PENDING", "Pending state not reported")
        proc = subprocess.run(["/usr/bin/sudo", "-n", "--", "/usr/libexec/agy-box-cli-launch", "open", box.id],
                              user=operator.pw_uid, group=operator.pw_gid, extra_groups=[cfg.project_gid],
                              capture_output=True, timeout=10)
        check(proc.returncode == 3 and b"copy --recover" in proc.stderr, "Authorized launcher bypassed transfer exclusion")
        cli("config", box.id, "--name", "Never changed", expected=3, contains="copy --recover")
        cli("stop", box.id, expected=3, contains="copy --recover")
        cli("delete", box.id, "--retain", expected=3, contains="copy --recover")
    cli("agy-binary", "promote", "--sha256", "0"*64, expected=3, contains="copy --recover")
    cli("copy", a.id, b.id, A, "--overwrite", "--allow-incomplete", expected=3, contains="copy --recover")
    if marker["worker"]:
        lease = marker["worker"]
        check(lease["action"] in ("publish", "finish"), "Unexpected interrupted action")
    denied = subprocess.run([sys.executable, "-I", "-m", "agy_box_cli.transfer",
                             "check-worker", b.id, NONCE, "publish"], capture_output=True, timeout=10)
    check(denied.returncode == 3, "Unauthorized late transfer service pre-start allowed")


def service_suite(cfg, a, b, session_factory):
    check(not (Path(a.home)/".gemini").exists() and not (Path(b.home)/".gemini").exists(),
          "Refusing pre-existing AGY state in transfer fixture")
    try:
        src = make_source(cfg, a)
        before_src = snapshot(src)
        # Refuse running work; never implicitly stop or activate.
        session = session_factory(a)
        try:
            cli("copy", a.id, b.id, A, "--allow-incomplete", expected=3, contains="must be stopped")
            session.run("assert True")
            check(execution.lifecycle(a) == "RUNNING", "Copy stopped ordinary work")
        finally:
            management.stop(a.id)
            session.close()
        proc = subprocess.Popen(["/usr/bin/sleep", "60"], user=a.uid, group=a.gid,
                                extra_groups=[cfg.project_gid], cwd="/", close_fds=True)
        try:
            cli("copy", a.id, b.id, A, "--allow-incomplete", expected=3, contains="Unmanaged process")
            check(proc.poll() is None, "Copy killed unmanaged process")
        finally:
            proc.terminate()
            proc.wait(timeout=10)
        cli("copy", a.id, a.id, A, expected=3, contains="distinct")
        cli("copy", a.id, b.id, "../etc", expected=3, contains="UUID")
        refused(a, b, "--allow-incomplete", contains="not initialized")
        check(not (Path(b.home)/".gemini").exists(), "Transfer initialized uninitialized destination")
        dst = make_destination(cfg, b)
        before_dst = snapshot(dst)
        shown = cli("copy", a.id, b.id, A, "--plan")
        check("database:" + E in shown and C + ".db-journal" in shown, "Review missed a refused artifact")
        no_pending(a, b)
        starts = []
        native_worker = transfer.run_worker

        def count_export(box, marker, action, *args, **kwargs):
            if action == "export":
                starts.append(box.id)
            return native_worker(box, marker, action, *args, **kwargs)

        def decline(plan):
            with mutation_lock(timeout=0):
                check(transfer.pending() is None, "Copy retained its intent while awaiting consent")
                check(plan["destination"] == b.id and "database:" + E in plan["unresolved"]
                      and "conversations/" + C + ".db-journal" in plan["collisions"],
                      "Review omitted destination, dependency or child collision")
            return False

        def change_reviewed_file(plan):
            decline(plan)
            sidecar = dst / "conversations" / (C + ".db-journal")
            info = sidecar.stat()
            os.utime(sidecar, ns=(info.st_atime_ns, info.st_mtime_ns))  # Change ctime only.
            return True

        with patch.object(transfer, "run_worker", side_effect=count_export):
            check(transfer.copy(a.id, b.id, A, review=decline) is None,
                  "Declining review should cancel Copy")
            try:
                transfer.copy(a.id, b.id, A, review=change_reviewed_file)
            except StateError as error:
                check("scope changed" in str(error), "Unexpected changed-review refusal")
            else:
                raise AssertionError("Changed scope reused stale consent")
        check(not starts, "Declined or stale plan started an export worker")
        check(snapshot(dst) == before_dst, "Refused review changed selected artifacts")
        no_pending(a, b)
        refused(a, b, contains="Unresolved dependencies: database:"+E)
        refused(a, b, "--allow-incomplete", contains="Destination collision")
        check(snapshot(dst) == before_dst, "Unacknowledged or colliding transfer changed state")
        # No symlink/special/hardlink access, including source tree children.
        for create, remove in (
                ("p.symlink_to('/etc/passwd')", "p.unlink()"),
                ("os.mkfifo(p)", "p.unlink()"),
                ("os.link(p.with_name('working memory.txt'), p)", "p.unlink()")):
            prefix = "import os\nfrom pathlib import Path\np=Path.home()/'.gemini/antigravity-cli/brain/"+A+"/nested/bad'\n"
            code(cfg, a, prefix+create)
            try:
                refused(a, b, "--allow-incomplete", "--overwrite", contains="Unsafe")
            finally:
                code(cfg, a, prefix+remove)
            check(snapshot(dst) == before_dst, "Unsafe source altered destination")
        # Real nested bind mount, including same-filesystem mount IDs.
        nested = src/"brain"/A/"nested"
        subprocess.run(["/usr/bin/mount", "--bind", str(nested), str(nested)], check=True, timeout=10)
        try:
            refused(a, b, "--allow-incomplete", "--overwrite", contains="Unsafe")
        finally:
            subprocess.run(["/usr/bin/umount", str(nested)], check=True, timeout=10)
        check(snapshot(dst) == before_dst, "Unexpected mount changed destination")
        # Replace an unselected DB temporarily, then explicitly select it.
        corrupt = "from pathlib import Path\np=Path.home()/'.gemini/antigravity-cli/conversations/"+B+".db'\n"
        code(cfg, a, corrupt+"p.rename(p.with_suffix('.save')); p.write_bytes(b'not SQLite')")
        try:
            cli("copy", a.id, b.id, B, "--allow-incomplete", "--overwrite", expected=3, contains="Invalid SQLite")
            no_pending(a, b)
        finally:
            code(cfg, a, corrupt+"p.unlink(); p.with_suffix('.save').rename(p)")
        check(snapshot(dst) == before_dst and snapshot(src) == before_src, "Failed source validation changed data")
        for point in ("mid", "before", "after"):
            marker = interrupt(a, b, point)
            exclusion(cfg, a, b, marker)
            stage = dst/worker.stage_name(marker["nonce"])
            check((stage/"old"/"0").exists(), "Actual publication rename did not happen")
            if point == "mid":
                check((dst/"conversations"/(A+".db-wal")).exists()
                      and (stage/"new"/"4").exists(), "Worker was not interrupted mid-publication")
            elif point == "before":
                verify_copied(cfg, b, dst, src, before_dst)
            receipt = cli("copy", "--recover", contains="retained" if point == "after" else "rolled back")
            no_pending(a, b)
            if point == "after":
                check(worker.stage_name(marker["nonce"]) in receipt and b.id in receipt,
                      "Committed recovery lost the matching private backup locator")
                verify_copied(cfg, b, dst, src, before_dst)
                verify_backup(dst, marker["nonce"], marker["manifest"], before_dst)
            else:
                check(snapshot(dst) == before_dst, "Pre-commit recovery did not restore exact old set")
            check(snapshot(src) == before_src, "Interrupted transfer changed source")
        # Exercise successful public CLI separately without overwrite against
        # an initialized empty destination (absent brain/annotation parents).
        cleanup_home(b.home)
        code(cfg, b, "from pathlib import Path\n(Path.home()/'.gemini/antigravity-cli/conversations').mkdir(parents=True)")
        output = cli("copy", a.id, b.id, A, "--allow-incomplete")
        check(A in output and C in output and E in output and "/srv/projects/alpha" in output,
              "Public copy did not report copied IDs, workspace and acknowledged missing dependency")
        check((dst/"brain"/C/"nested"/"working memory.txt").exists()
              and (dst/"annotations"/(A+".pbtxt")).exists()
              and not list(dst.glob(worker.STAGE_PREFIX+"*")), "New parents not published or stage leaked")
        no_pending(a, b)
        cli("copy", "--recover", expected=3, contains="No interrupted")
        check(snapshot(src) == before_src, "Successful public command modified source")
        print("PASS: actual offline systemd source/destination workers, running/unmanaged/unsafe/corrupt refusals, explicit dependency acknowledgement, process death mid-publication and before/after durable commit, activation/update exclusion and recovery", flush=True)
    finally:
        if transfer.pending() is not None:
            # Only disposable synthetic input reaches this diagnostic path.
            # Production exposes only fixed allowlisted refusal messages.
            relay = transfer.stream_worker

            def diagnostic(*args, **kwargs):
                code, data, errors = relay(*args, **kwargs)
                if code:
                    print("Synthetic transfer recovery worker stderr:",
                          errors.decode(errors="replace")[-2000:], flush=True)
                return code, data, errors

            with patch.object(transfer, "stream_worker", diagnostic):
                transfer.recover()
        cleanup_home(a.home)
        cleanup_home(b.home)


def btrfs_suite(cfg, a, b):
    # Phase P12 requires Btrfs where the real runner supports it. The
    # actual kernel mount is probed, not simulated; unsupported runners
    # retain the explicitly assigned P14 guest check.
    required = "ID=fedora" in Path("/etc/os-release").read_text().splitlines()
    filesystems = Path("/proc/filesystems").read_text().split()
    if "btrfs" not in filesystems:
        subprocess.run(["/usr/sbin/modprobe", "btrfs"], capture_output=True, timeout=15)
        filesystems = Path("/proc/filesystems").read_text().split()
    if "btrfs" not in filesystems:
        check(not required, "Required Fedora Btrfs kernel support missing")
        print("DEFERRED: runner kernel does not expose Btrfs; required in Fedora guest", flush=True)
        return
    check(shutil.which("mkfs.btrfs") is not None, "Btrfs runner missing required mkfs.btrfs")
    with tempfile.TemporaryDirectory(prefix="agy-p12-btrfs-") as temporary:
        root = Path(temporary)
        root.chmod(0o711)
        image = root/"image"
        with image.open("xb") as stream:
            stream.truncate(256*1024*1024)
        subprocess.run(["/usr/sbin/mkfs.btrfs", "-q", "-f", str(image)], check=True, timeout=30)
        mount = root/"mount"
        mount.mkdir()
        result = subprocess.run(["/usr/bin/mount", "-o", "loop", str(image), str(mount)],
                                capture_output=True, timeout=20)
        if result.returncode:
            check(not required, "Required Fedora Btrfs loop mount failed")
            print("DEFERRED: runner cannot mount disposable Btrfs loop filesystem; required in Fedora guest", flush=True)
            return
        try:
            check(subprocess.check_output(["/usr/bin/findmnt", "-n", "-o", "FSTYPE", "--target", str(mount)]).strip() == b"btrfs",
                  "Btrfs fixture not actually mounted")
            mount.chmod(0o711)
            homes = []
            for name, box in (("a", a), ("b", b)):
                home = mount/name
                home.mkdir(mode=0o700)
                os.chown(home, box.uid, box.gid)
                homes.append(home)
            direct_suite(cfg, a, b, homes=homes)
            print("PASS: actual Btrfs committed-WAL transfer, backup and rollback under distinct UIDs", flush=True)
        finally:
            subprocess.run(["/usr/bin/umount", str(mount)], check=True, timeout=30)


def exhausted_filesystem(cfg, a, b):
    with tempfile.TemporaryDirectory(prefix="agy-transfer-space-ci-") as temporary:
        mount = Path(temporary)
        subprocess.run(["/usr/bin/mount", "-t", "tmpfs", "-o", "size=8m,nr_inodes=4096,mode=0711",
                        "tmpfs", str(mount)], check=True, timeout=20)
        try:
            # Allocate the real anonymous spool before building or filling
            # the fixture. The intended failure is a data write, not creation
            # of the spool inode or incidental directory entries.
            with (mount / "fill").open("w+b", buffering=0) as fill, \
                    tempfile.TemporaryFile(dir=mount, buffering=0) as spool:
                homes = (mount / "source", mount / "destination")
                for home, box in zip(homes, (a, b)):
                    home.mkdir(mode=0o700)
                    os.chown(home, box.uid, box.gid)
                src = make_source(cfg, a, homes[0])
                dst = make_destination(cfg, b, homes[1])
                before_src, before_dst = snapshot(src), snapshot(dst)
                ids = call_worker(cfg, a, "plan", A, home=homes[0])["ids"]
                archive = call_worker(cfg, a, "export", ids, home=homes[0])
                stage = {"ids": ids, "overwrite": True}
                space = os.fstatvfs(fill.fileno())
                print("Disposable transfer filesystem before exhaustion: blocks/inodes available",
                      space.f_bavail, space.f_favail, flush=True)
                check(space.f_bavail > 0 and space.f_favail > 16,
                      "Transfer fixture already exhausted before filling the byte budget")
                os.posix_fallocate(fill.fileno(), 0, space.f_bavail * space.f_frsize)
                try:
                    os.pwrite(fill.fileno(), b"x", space.f_bavail * space.f_frsize)
                except OSError as error:
                    check(error.errno == errno.ENOSPC, "Fixture filesystem did not return ENOSPC")
                else:
                    raise AssertionError("Fixture filesystem still had room to allocate")
                args = ("/usr/bin/setpriv", f"--reuid={a.uid}", f"--regid={a.gid}",
                        f"--groups={cfg.project_gid}", "/usr/bin/env", "-i", "HOME=" + str(homes[0]),
                        "PATH=/usr/bin:/usr/sbin", "LANG=C.UTF-8", sys.executable, "-I", "-m",
                        "agy_box_cli.transfer_worker", "export", NONCE, json.dumps(ids))
                # The worker streams through a pipe. The coordinator owns the
                # spool and sees exhaustion directly from the kernel write.
                try:
                    transfer.stream_worker(args, output_file=spool)
                except OSError as error:
                    check(error.errno == errno.ENOSPC, "Unexpected native export spool error")
                else:
                    raise AssertionError("Native export did not encounter its exhausted spool")
                call_worker(cfg, b, "stage", stage, archive, home=homes[1],
                            expected=3, contains=worker.CAPACITY_ERROR)
                for _ in range(2):
                    call_worker(cfg, b, "discard", None, home=homes[1])
                check(snapshot(dst) == before_dst, "Exhausted stage or discard changed destination")

                fill.truncate(0)
                manifest = call_worker(cfg, b, "stage", stage, archive, home=homes[1])
                space = os.fstatvfs(fill.fileno())
                os.posix_fallocate(fill.fileno(), 0, space.f_bavail * space.f_frsize)
                # With the destination parents present, publication moves data
                # into its precreated slots and preserves backups at capacity.
                call_worker(cfg, b, "publish", manifest, home=homes[1])
                for _ in range(2):
                    call_worker(cfg, b, "finish", manifest, home=homes[1])
                verify_backup(dst, NONCE, manifest, before_dst)
                verify_copied(cfg, b, dst, src, before_dst, home=homes[1])
                check(snapshot(src) == before_src, "Capacity failure changed source artifacts")
            print("PASS: ENOSPC during native export and stage; repeat discard and backup finish at capacity preserve data",
                  flush=True)
        finally:
            subprocess.run(["/usr/bin/umount", str(mount)], check=True, timeout=20)


def exercise(cfg, a, b, *, service=False, session_factory=None):
    check(os.environ.get("AGY_BOX_CI") == "1" and os.geteuid() == 0, "Disposable CI only")
    if service:
        check(session_factory is not None, "Missing real runtime fixture")
        service_suite(cfg, a, b, session_factory)
        btrfs_suite(cfg, a, b)
        exhausted_filesystem(cfg, a, b)
    else:
        direct_suite(cfg, a, b)
