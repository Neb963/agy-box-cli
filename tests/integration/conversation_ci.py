"""P11 real native AGY and SQLite, synthetic homes only.

The official 1.5.24 archive SHA-512 and extracted SHA-256 were independently
observed in run 47364492934. No binary is committed, cached or uploaded.
"""
import hashlib
import json
import os
from pathlib import Path
import pty
import runpy
import select
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request

from agy_box_cli import activation, execution, management, runtime
from agy_box_cli.state import StateError, mutation_lock

ARCHIVE = "https://storage.googleapis.com/antigravity-public/antigravity-cli/1.5.24-5270640559783936/linux-x64/cli_linux_x64.tar.gz"
ARCHIVE_HASH = "00366289579d1e30e65a8b98ffff59ede938f3c2faf0b216701e2c78f0e9b71406026a93fced86aec98746e52f4c509cf7f5a2a96831d0441de1f34da1e20fe4"
BINARY_HASH = "4ac9bb6eb4814e0e9ecaa24b0b053214274cf17913e0395b288ed787f7fb29b9"
SHARED = Path("/usr/local/bin/agy")
FIXTURE = Path(__file__).with_name("conversation_fixture.py")


def check(ok, message):
    if not ok:
        raise AssertionError(message)


def download(directory):
    archive = directory / "archive"
    digest = hashlib.sha512()
    with urllib.request.urlopen(ARCHIVE, timeout=30) as response, archive.open("xb") as output:
        check(response.geturl() == ARCHIVE, "Unexpected vendor archive redirect")
        total = 0
        while data := response.read(1024 * 1024):
            total += len(data)
            check(total <= 200 * 1024 * 1024, "Vendor archive exceeded bound")
            digest.update(data)
            output.write(data)
    check(digest.hexdigest() == ARCHIVE_HASH, "Vendor archive digest mismatch")
    candidate = directory / "candidate"
    with tarfile.open(archive, "r:gz") as source:
        entries = [item for item in source if item.name.removeprefix("./") == "antigravity"]
        check(len(entries) == 1 and entries[0].isfile()
              and 0 < entries[0].size < 500 * 1024 * 1024, "Unexpected vendor archive member")
        with source.extractfile(entries[0]) as stream, candidate.open("xb") as output:
            shutil.copyfileobj(stream, output)
    with candidate.open("rb") as stream:
        check(hashlib.file_digest(stream, "sha256").hexdigest() == BINARY_HASH,
              "Vendor executable digest mismatch")
    candidate.chmod(0o755)
    return candidate


def as_box(cfg, box, args, data=None):
    return subprocess.run(args, cwd="/", input=data, capture_output=True, timeout=45,
                          user=box.uid, group=box.gid, extra_groups=[cfg.project_gid],
                          env=execution.clean_environment(box), umask=0o077)


def make_fixture(cfg, box):
    result = as_box(cfg, box, [sys.executable, "-I", "-", box.home], FIXTURE.read_bytes())
    check(result.returncode == 0, "Synthetic native metadata fixture failed")
    return Path(box.home) / ".gemini" / "antigravity-cli"


def snapshot(root):
    result = {}
    for path in root.rglob("*"):
        if path.is_file():
            with path.open("rb") as stream:
                result[str(path.relative_to(root))] = hashlib.file_digest(stream, "sha256").hexdigest()
    return result


def direct(cfg, box):
    result = as_box(cfg, box, [sys.executable, "-I", "-m", "agy_box_cli.conversations"])
    if result.returncode:
        # Synthetic fixture only: diagnose native command directly, without
        # ever logging an operator conversation or account.
        native = as_box(cfg, box, [str(SHARED), "conversations", "list", "--limit", "0"])
        print("Synthetic native diagnostic:", native.returncode,
              repr(native.stdout[:1024]), repr(native.stderr[:512]), flush=True)
    check(result.returncode == 0, "Installed worker failed as real box UID: " +
          result.stdout.decode("ascii", errors="replace")[:200])
    return json.loads(result.stdout)


def cli(box, expected=0):
    result = subprocess.run(["/usr/bin/agy-box-cli", "conversations", box.id],
                            cwd="/", capture_output=True, text=True, timeout=75)
    check(result.returncode == expected, "Public conversation command failed: " + result.stderr[:300])
    return result.stdout


def copy_from_menu(a, b, identifier, *, approval=None):
    """Use installed menu action 7 and select the printed recent-history row."""
    master, slave = pty.openpty()
    try:
        process = subprocess.Popen(["/usr/bin/agy-box-cli"], cwd="/", stdin=slave, stdout=slave, stderr=slave)
    finally:
        os.close(slave)
    output = bytearray()
    offset = 0

    def wait_for(prompt):
        nonlocal offset
        deadline = time.monotonic() + 90
        while (match := output.find(prompt, offset)) < 0:
            remaining = deadline - time.monotonic()
            check(remaining > 0 and select.select([master], [], [], remaining)[0],
                  "Installed copy menu did not present " + prompt.decode())
            output.extend(os.read(master, 8192))
            check(len(output) <= 65536, "Installed copy menu output exceeded fixture bound")
        previous = bytes(output[offset:match])
        offset = match + len(prompt)
        return previous

    try:
        wait_for(b"Select: ")
        os.write(master, b"7\n")
        wait_for(b"Stopped source box (number, name or ID): ")
        os.write(master, (a.name + "\n").encode())
        rows = wait_for(b"History number or UUID (n/p page, f filter, q cancel): ")
        # Match the displayed UUID and row number independently of the
        # formatting of the intervening native date and terminal line end.
        selected = [fields[0] for line in rows.splitlines() if (fields := line.split())
                    and fields[0].isdigit() and identifier.encode() in fields[1:]]
        if len(selected) != 1:
            print("Synthetic picker output:", repr(rows[-2000:]), flush=True)
            raise AssertionError("Known native history not selectable by a unique row")
        os.write(master, selected[0] + b"\n")
        destinations = wait_for(b"Stopped destination box (number, name or ID): ")
        check(a.name.encode() not in destinations and b.name.encode() in destinations,
              "Installed menu did not hide the source as a destination")
        os.write(master, (b.name + "\n").encode())
        if approval is not None:
            marker, response = approval
            review = wait_for(marker + b" [y/N]: ")
            check(identifier.encode() in review and b.id.encode() in review,
                  "Consent was requested before showing the selected history and destination")
            os.write(master, response + b"\n")
        wait_for(b"Select: ")
        os.write(master, b"0\n")
        check(process.wait(timeout=10) == 0 and b"Command exited with status" not in output,
              "Installed copy menu command failed")
        check(output.count(b"[y/N]") == int(approval is not None),
              "Installed copy menu asked for an unexpected number of confirmations")
        return bytes(output)
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=5)
        os.close(master)


def exercise(cfg, a, b, *, service=False, session_factory=None):
    check(os.environ.get("AGY_BOX_CI") == "1" and os.geteuid() == 0, "Disposable CI only")
    for box in (a, b):
        check(not (Path(box.home) / ".gemini").exists(), "Unexpected existing AGY fixture data")
    if service:
        check("Uninitialized" in cli(a), "Public uninitialized result missing")
        check(activation._runtime(a.id) is None and not Path(runtime.path(a)).exists(),
              "Listing activated stopped runtime")
    else:
        check(direct(cfg, a) == {"initialized": False, "conversations": []},
              "Uninitialized worker result missing")
    check(not (Path(a.home) / ".gemini").exists(), "Inspection initialized AGY")
    root = make_fixture(cfg, a)
    print("Synthetic private and inherited directory modes:",
          [oct(stat.S_IMODE(path.stat().st_mode)) for path in
           (Path(a.home), root.parent, root, root / "conversations")], flush=True)
    # Exercise ordinary inherited collaboration modes below a verified private
    # home without relaxing owner, symlink or hardlink checks.
    mode_probe = as_box(cfg, a, [sys.executable, "-I", "-c",
        "from pathlib import Path; p=Path.home()/'.gemini/antigravity-cli'; "
        "p.chmod(0o775); (p/'conversations').chmod(0o775); "
        "next((p/'conversations').glob('*.db')).chmod(0o664)"])
    check(mode_probe.returncode == 0, "Synthetic inherited-mode fixture failed")
    ids = runpy.run_path(str(FIXTURE))
    first, second, child, other = (ids[key] for key in ("A", "B", "C", "D"))
    if service:
        seeded = as_box(cfg, a, [sys.executable, "-I", "-c",
            "from pathlib import Path; (Path.home()/'.gemini/antigravity-cli/brain'/" + repr(second) +
            ").mkdir(parents=True, mode=0o700)"])
        check(seeded.returncode == 0, "Complete conversation brain fixture could not be seeded")
    expected = {first, second, child, other}
    before = snapshot(root)
    with tempfile.TemporaryDirectory(dir=SHARED.parent) as temp:
        directory = Path(temp)
        candidate = download(directory)
        original = directory / "original"
        # Test fixture only: preserve the previous synthetic baseline
        # executable and atomically install the independently verified vendor
        # binary at the real production path. Never publish it in an artifact.
        os.replace(SHARED, original)
        try:
            if service:
                probe = directory / "probe"
                probe_text = """#!/usr/bin/python3 -I
import os, socket, sys
from pathlib import Path
if os.geteuid() == 0 or sys.argv[1:] != ['conversations','list','--limit','0']:
    sys.exit(41)
if Path('/run/systemd/private').exists():
    sys.exit(42)
for endpoint in (Path(os.environ['XDG_RUNTIME_DIR']) / 'bus',
                 Path(os.environ['XDG_RUNTIME_DIR']) / 'keyring' / 'control',
                 Path('/run/agy-box-display/wayland-agy')):
    with socket.socket(socket.AF_UNIX) as connection:
        try:
            connection.connect(str(endpoint))
        except OSError:
            pass
        else:
            sys.exit(46)
if 'nameserver 127.0.0.1' not in Path('/etc/resolv.conf').read_text():
    sys.exit(43)
if os.access(Path.home()/'.gemini', os.W_OK):
    sys.exit(44)
try:
    socket.socket(socket.AF_INET, socket.SOCK_STREAM)
except OSError:
    pass
else:
    sys.exit(45)
print('Saved conversations: 1 (total 1 B)')
print('ID SIZE MODIFIED STATUS TITLE')
print('11111111-1111-4111-8111-111111111111 1 B 2026-01-01 10:00 idle probe')
"""
                probe.write_text(probe_text)
                probe.chmod(0o755)
                os.replace(probe, SHARED)
                check("probe" in cli(a), "Actual inspection isolation probe failed")
            os.replace(candidate, SHARED)
            if service:
                check(execution.lifecycle(a) == "STOPPED", "Inspection left active runtime")
                result = cli(a)
                rows = {}
                for line in result.splitlines()[1:]:
                    identifier, title, workspace, modified, status, size, children = line.split("\t")
                    rows[identifier] = {"title": json.loads(title) if title != "unknown" else None,
                                        "workspace": json.loads(workspace) if workspace != "unknown" else None,
                                        "status": status, "modified": modified, "size": size,
                                        "children": json.loads(children) if children != "unknown" else None}
                check("Uninitialized" in cli(b), "Other box inventory leaked")
                check(activation._runtime(a.id) is None and not Path(runtime.path(a)).exists(),
                      "Native listing started a stopped box")
            else:
                data = direct(cfg, a)
                check(data["initialized"], "Initialized worker result missing")
                rows = {row["id"]: row for row in data["conversations"]}
                check(direct(cfg, b) == {"initialized": False, "conversations": []},
                      "Other UID inventory leaked")
            # Actual current native empty-store output, distinct from an
            # uninitialized home. Nothing may be added by listing.
            empty_root = Path(b.home) / ".gemini" / "antigravity-cli"
            created = as_box(cfg, b, [sys.executable, "-I", "-c",
                "from pathlib import Path; (Path.home()/'.gemini/antigravity-cli/conversations').mkdir(parents=True, mode=0o700)"])
            check(created.returncode == 0, "Initialized empty native fixture failed")
            try:
                if service:
                    output = cli(b)
                    check(output.startswith("ID\tTITLE\t") and len(output.splitlines()) == 1,
                          "Initialized-empty public result incorrect")
                else:
                    check(direct(cfg, b) == {"initialized": True, "conversations": []},
                          "Initialized-empty native worker result incorrect")
                check(snapshot(empty_root) == {}, "Empty native listing created AGY state")
                if service:
                    check(b"Copied IDs: " + second.encode() in copy_from_menu(a, b, second),
                          "Complete conflict-free copy did not finish through the installed menu")
                    copied = snapshot(empty_root)
                    check(set(copied) == {"conversations/" + second + ".db"},
                          "Installed menu wrote an unexpected file during conflict-free copy")
                    declined = copy_from_menu(a, b, other, approval=(b"Copy with the listed omissions?", b"n"))
                    check(b"brain:" + other.encode() in declined and b"Copy canceled." in declined
                          and snapshot(empty_root) == copied,
                          "Installed menu failed to disclose or safely decline missing dependencies")
                    replaced = copy_from_menu(a, b, second, approval=(b"Overwrite?", b"y"))
                    check(b"conversations/" + second.encode() + b".db" in replaced
                          and b"Copied IDs: " + second.encode() in replaced
                          and b"Private overwrite backup:" in replaced,
                          "Installed menu did not disclose the collision or publish a backup receipt")
                    check(snapshot(root) == before and execution.lifecycle(a) == execution.lifecycle(b) == "STOPPED",
                          "Installed copy menu changed the source or started a box")
                    print("PASS: real installed copy menu selected a native recent-history row, copied without "
                          "a routine prompt, disclosed omitted dependencies and requested one informed overwrite",
                          flush=True)
            finally:
                shutil.rmtree(Path(b.home) / ".gemini")
            check(set(rows) == expected, "Native inventory does not include every history")
            check(rows[first]["title"] == "First fixture" and rows[second]["title"] == "Second fixture",
                  "Native picker title metadata missing")
            check(rows[first]["workspace"] == rows[second]["workspace"] == ["/srv/projects/alpha"]
                  and rows[other]["workspace"] == ["/srv/projects/beta"], "Incorrect workspace scoping")
            check(rows[first]["children"] == [{"id": child, "present": True}],
                  "Identifiable child dependency missing")
            check(all(row["status"] == "idle" and row["size"].endswith(" KB")
                      and row["modified"] for row in rows.values()), "Native scalar fields missing")
            check(snapshot(root) == before, "Read-only inspection modified native fixture bytes")
            # An absent picker index must not hide native conversations;
            # per-history metadata provides known workspace when available.
            index = root / "conversation_summaries.db"
            os.rename(index, index.with_suffix(".hidden"))
            try:
                if service:
                    output = cli(a)
                    check(first in output and '["/srv/projects/alpha"]' in output
                          and "unknown" in output, "Native workspace fallback missing")
                else:
                    fallback = {row["id"]: row for row in direct(cfg, a)["conversations"]}
                    check(fallback[first]["workspace"] == ["/srv/projects/alpha"]
                          and fallback[first]["children"] is None, "Metadata fallback incorrect")
            finally:
                os.rename(index.with_suffix(".hidden"), index)
            check(snapshot(root) == before, "Fallback inspection modified native state")
            if service:
                check(session_factory is not None, "Missing real active-runtime fixture")
                session = session_factory(a)
                try:
                    check(first in cli(a) and execution.lifecycle(a) == "RUNNING",
                          "Listing disturbed an already-running box")
                    active_binary = directory / "active-agy"
                    os.replace(SHARED, active_binary)
                    try:
                        probe.write_text(probe_text)
                        probe.chmod(0o755)
                        os.replace(probe, SHARED)
                        check("probe" in cli(a), "Offline reader reached the active private provider or display")
                    finally:
                        os.replace(active_binary, SHARED)
                    session.run("assert True")
                    check(snapshot(root) == before, "Active-runtime listing changed AGY bytes")
                    # Generate real native 1.5.24 histories through the same
                    # actual box UID/cgroup/network, with an isolated synthetic
                    # HOME and a loopback-only model provider. No operator data.
                    script = Path(cfg.workspace_root) / ".p11-native-probe.py"
                    check(not os.path.lexists(script), "Unexpected native writer fixture path")
                    script.write_bytes(Path(__file__).with_name("conversation_native_probe.py").read_bytes())
                    script.chmod(0o644)
                    try:
                        output = session.run(
                            "import subprocess,sys,tempfile\nfrom pathlib import Path\n"
                            "with tempfile.TemporaryDirectory(dir=Path.home()) as temp:\n"
                            "    subprocess.run([sys.executable,'-I'," + repr(str(script)) +
                            ",temp,'/usr/local/bin/agy'],check=True,timeout=100)", timeout=115)
                        check(b"PASS: actual 1.5.24 credential-free writer" in output,
                              "Actual native writer assertions did not run")
                        print("PASS: real native writer in box boundary, three histories in two workspaces, "
                              "native picker and per-conversation workspace metadata agree", flush=True)
                    finally:
                        script.unlink()
                    check(snapshot(root) == before, "Native writer fixture modified existing history")
                finally:
                    management.stop(a.id)
                    session.close()
                intent = execution.Intent(a.id, "0123456789abcdef")
                with mutation_lock():
                    execution._save(intent, "inspect")
                cli(a, expected=3)
                management.stop(a.id)
                check(not execution.excluded(a.id), "Stop did not recover inspection intent")
                denied = subprocess.run([sys.executable, "-I", "-m", "agy_box_cli.execution",
                                         "check-inspect", intent.id, intent.nonce],
                                        capture_output=True, timeout=5)
                check(denied.returncode == 3, "Late inspection start allowed")
            print("PASS: actual digest-pinned AGY 1.5.24 listing, real SQLite workspace/title/child metadata, "
                  "unknown fallback, source hashes and UID separation" +
                  (", actual read-only offline systemd service and recovery" if service else
                   ", installed unprivileged worker (userspace)") , flush=True)
        finally:
            os.replace(original, SHARED)
    # Only the disposable synthetic test data is removed, never operator data.
    shutil.rmtree(Path(a.home) / ".gemini")
