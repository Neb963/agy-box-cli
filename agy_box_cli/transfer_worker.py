"""P12 fixed data worker. All native data I/O occurs as a box UID.

The only transported artifacts are selected self-contained SQLite snapshots,
brain trees and optional annotations. The private destination stage is on the
same mount as the final paths. Root never opens native databases or archives.
"""
from contextlib import contextmanager, closing
from decimal import Decimal
import errno
import json
import os
from pathlib import Path
import hashlib
import sqlite3
import stat
import sys
import tarfile
import tempfile
import time

from . import conversations as metadata
from .config import validate_box_id
from .state import StateError

MAX_IDS = 128
MAX_FILES = 100000
MAX_BYTES = 16 * 1024 ** 3
MAX_CONTROL = 1024 * 1024
DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
FILE = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
PARENTS = ("conversations", "brain", "annotations")
SUFFIXES = (".db", ".db-wal", ".db-shm", ".db-journal")
SQLITE_HEADER = b"SQLite format 3\x00"
STAGE_PREFIX = ".agy-box-cli-transfer-"
CAPACITY_ERROR = "Insufficient private transfer filesystem capacity"


def fail(message):
    raise StateError(message)


def ids_valid(ids):
    if (not isinstance(ids, list) or not 1 <= len(ids) <= MAX_IDS
            or len(set(metadata.validate_id(value) for value in ids)) != len(ids)):
        fail("Invalid or oversized transfer ID set")
    return ids


def components(ids):
    """Stable slot order; sidecars never appear in the new artifact set."""
    return [(("conversations", identifier + suffix), False)
            for identifier in ids_valid(ids) for suffix in SUFFIXES] + [
                (("brain", identifier), True) for identifier in ids] + [
                (("annotations", identifier + ".pbtxt"), False) for identifier in ids]


def validate_manifest(value):
    if not isinstance(value, dict) or set(value) != {"ids", "parents", "old", "new"}:
        fail("Invalid transfer manifest")
    paths = components(value["ids"])
    for key, count in (("parents", len(PARENTS)), ("old", len(paths)), ("new", len(paths))):
        flags = value[key]
        if (not isinstance(flags, list) or len(flags) != count
                or any(type(flag) is not bool for flag in flags)):
            fail("Invalid transfer manifest flags")
    if not value["parents"][0]:
        fail("Destination AGY conversation directory was not initialized")
    for slot, (path, _) in enumerate(paths):
        parent = PARENTS.index(path[0])
        if value["old"][slot] and not value["parents"][parent]:
            fail("Invalid transfer manifest parent")
        if parent == 0:
            if value["new"][slot] != path[1].endswith(".db"):
                fail("Invalid transfer database/sidecar manifest")
    return value


def stage_name(nonce):
    return STAGE_PREFIX + validate_box_id(nonce)


def name_valid(name):
    if (not isinstance(name, str) or name in ("", ".", "..")
            or "/" in name or "\x00" in name):
        fail("Unsafe transfer path component")
    return name


def mount_id(fd):
    with open(f"/proc/self/fdinfo/{fd}", encoding="ascii") as stream:
        values = [line.split()[1] for line in stream if line.startswith("mnt_id:")]
    if len(values) != 1:
        fail("Cannot verify transfer mount identity")
    return int(values[0])


class Tree:
    """One validated mount, owner and no-follow descriptor walk."""

    def __init__(self, fd):
        self.fd = fd
        self.uid = os.geteuid()
        self.device = os.fstat(fd).st_dev
        self.mount = mount_id(fd)
        self.check(fd, True)

    def check(self, fd, directory):
        info = os.fstat(fd)
        if (info.st_uid != self.uid or info.st_dev != self.device or mount_id(fd) != self.mount
                or (not stat.S_ISDIR(info.st_mode) if directory else
                    not stat.S_ISREG(info.st_mode) or info.st_nlink != 1)):
            fail("Unsafe transfer ownership, type, link or mount")
        return info

    @contextmanager
    def opened(self, path, directory, *, missing=False):
        if not path:
            if not directory:
                fail("Invalid transfer root file")
            yield self.fd
            return
        with self.opened(path[:-1], True, missing=missing) as parent:
            if parent is None:
                yield None
                return
            try:
                name = name_valid(path[-1])
                info = os.stat(name, dir_fd=parent, follow_symlinks=False)
                # Refuse special devices before opening them, as well as
                # verifying the actual opened descriptor after the open.
                if (info.st_uid != self.uid or info.st_dev != self.device
                        or (not stat.S_ISDIR(info.st_mode) if directory else
                            not stat.S_ISREG(info.st_mode) or info.st_nlink != 1)):
                    fail("Unsafe transfer ownership, type, link or mount")
                fd = os.open(name, DIR if directory else FILE, dir_fd=parent)
            except FileNotFoundError:
                if missing:
                    yield None
                    return
                raise
            try:
                self.check(fd, directory)
                yield fd
            finally:
                os.close(fd)

    def exists(self, path, directory):
        with self.opened(path, directory, missing=True) as fd:
            return fd is not None

    def mkdir(self, path):
        with self.opened(path[:-1], True) as parent:
            os.mkdir(name_valid(path[-1]), 0o700, dir_fd=parent)
            os.fsync(parent)
        with self.opened(path, True) as fd:
            os.fchmod(fd, 0o700)
            os.fsync(fd)

    @contextmanager
    def new_file(self, path):
        with self.opened(path[:-1], True) as parent:
            fd = os.open(name_valid(path[-1]), os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                         os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=parent)
            try:
                self.check(fd, False)
                yield fd
                os.fsync(fd)
                os.fsync(parent)
            finally:
                os.close(fd)

    def list(self, path):
        with self.opened(path, True) as fd:
            return sorted(os.listdir(fd))

    def children(self, path):
        with self.opened(path, True) as fd:
            for name in sorted(os.listdir(fd)):
                name_valid(name)
                info = os.stat(name, dir_fd=fd, follow_symlinks=False)
                if stat.S_ISDIR(info.st_mode):
                    directory = True
                elif stat.S_ISREG(info.st_mode):
                    directory = False
                else:
                    fail("Unsafe special file or symlink in transfer tree")
                child = (*path, name)
                with self.opened(child, directory):
                    yield child, directory

    def walk(self, path, directory, depth=0):
        if depth > 64:
            fail("Transfer tree nesting exceeds bound")
        with self.opened(path, directory) as fd:
            yield path, directory, fd, self.check(fd, directory)
        if directory:
            for child, isdir in self.children(path):
                yield from self.walk(child, isdir, depth + 1)

    def rename(self, old, new, directory):
        # Both endpoints are verified on the same mount and the destination
        # must not exist. No user-controlled process runs concurrently.
        if self.exists(new, directory):
            fail("Unexpected transfer rename collision")
        with self.opened(old, directory), self.opened(old[:-1], True) as src, \
                self.opened(new[:-1], True) as dst:
            os.rename(old[-1], new[-1], src_dir_fd=src, dst_dir_fd=dst)
            os.fsync(src)
            os.fsync(dst)

    def remove(self, path, directory):
        # Recursion is only used on our private stage, under the destination
        # UID. Never follow links or cross a mount, even during cleanup.
        with self.opened(path, directory) as fd:
            if directory:
                for child, isdir in self.children(path):
                    self.remove(child, isdir)
                os.fsync(fd)
            with self.opened(path[:-1], True) as parent:
                if directory:
                    os.rmdir(path[-1], dir_fd=parent)
                else:
                    os.unlink(path[-1], dir_fd=parent)
                os.fsync(parent)

    def rmdir(self, path):
        with self.opened(path, True), self.opened(path[:-1], True) as parent:
            os.rmdir(path[-1], dir_fd=parent)
            os.fsync(parent)


@contextmanager
def app_tree(home, *, optional=False):
    if os.geteuid() == 0:
        fail("Transfer worker must never execute as root")
    fd = os.open(home, DIR)
    try:
        private = Tree(fd)
        if stat.S_IMODE(os.fstat(fd).st_mode) != 0o700:
            fail("Unsafe private home")
        with private.opened((".gemini", "antigravity-cli"), True, missing=True) as app:
            if app is None:
                if not optional:
                    fail("AGY conversation store is not initialized")
                yield None
                return
            tree = Tree(app)
            if not optional and not tree.exists(("conversations",), True):
                fail("AGY conversation store is not initialized")
            yield tree
    finally:
        os.close(fd)


class Budget:
    def __init__(self):
        self.bytes = self.files = 0

    def add(self, size):
        if size < 0:
            fail("Invalid transfer file size")
        self.bytes += size
        self.files += 1
        if self.bytes > MAX_BYTES or self.files > MAX_FILES:
            fail("Transfer exceeds size or entry bound")


def copy_fd(src, dst, size):
    remaining = size
    while remaining:
        data = os.read(src, min(1024 * 1024, remaining))
        if not data:
            fail("Transfer input changed while reading")
        view = memoryview(data)
        while view:
            view = view[os.write(dst, view):]
        remaining -= len(data)
    if os.read(src, 1):
        fail("Transfer input grew while reading")


def write_exact(fd, data):
    pending = memoryview(data)
    while pending:
        pending = pending[os.write(fd, pending):]


def clone_raw(tree, path, target, budget):
    with tree.opened(path, False) as source:
        info = tree.check(source, False)
        budget.add(info.st_size)
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            copy_fd(source, fd, info.st_size)
            os.fsync(fd)
        finally:
            os.close(fd)
        return info


def stage_raw(tree, path, scratch, budget):
    """Copy DB and WAL, validate SHM but rebuild it; refuse rollback journals."""
    main = scratch / path[-1]
    info = clone_raw(tree, path, main, budget)
    with main.open("rb") as stream:
        if stream.read(len(SQLITE_HEADER)) != SQLITE_HEADER:
            fail("Invalid SQLite database header")
    for suffix in ("-wal", "-shm", "-journal"):
        side = (*path[:-1], path[-1] + suffix)
        if tree.exists(side, False):
            if suffix == "-journal":
                fail("Unexpected SQLite rollback journal; recover AGY before copying")
            if suffix == "-wal":
                clone_raw(tree, side, main.with_name(main.name + suffix), budget)
    return main, info


def configure_sqlite(db, deadline):
    db.execute("PRAGMA trusted_schema=OFF")
    db.set_progress_handler(lambda: int(time.monotonic() > deadline), 10000)


def integrity(db):
    if db.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
        fail("SQLite integrity check failed")


def snapshot(tree, path, scratch, budget):
    """Never open the source database with SQLite. Use staged WAL and backup."""
    with tempfile.TemporaryDirectory(dir=scratch) as raw:
        staged, info = stage_raw(tree, path, Path(raw), budget)
        target = scratch / path[-1]
        deadline = time.monotonic() + 120
        def progress(*_):
            if time.monotonic() > deadline:
                fail("SQLite snapshot timed out")
        with closing(sqlite3.connect(staged.as_uri() + "?mode=ro", uri=True, timeout=1)) as src, \
                closing(sqlite3.connect(target, timeout=1)) as dst:
            configure_sqlite(src, deadline)
            configure_sqlite(dst, deadline)
            src.backup(dst, pages=256, progress=progress, sleep=0.01)
            if dst.execute("PRAGMA journal_mode=DELETE").fetchone() != ("delete",):
                fail("Cannot produce self-contained SQLite snapshot")
            integrity(dst)
        if any(target.with_name(target.name + suffix).exists() for suffix in ("-wal", "-shm", "-journal")):
            fail("SQLite snapshot retained a sidecar")
        os.chmod(target, 0o600)
        os.utime(target, ns=(info.st_mtime_ns, info.st_mtime_ns))
        with target.open("rb") as stream:
            os.fsync(stream.fileno())
        return target


def source_plan(tree, identifier):
    metadata.validate_id(identifier)
    path = ("conversations", identifier + ".db")
    if not tree.exists(path, False):
        fail("Requested source conversation does not exist")
    unresolved = []
    with tempfile.TemporaryDirectory() as temporary:
        scratch = Path(temporary)
        index = None
        if tree.exists(("conversation_summaries.db",), False):
            try:
                stage_raw(tree, ("conversation_summaries.db",), scratch, Budget())
                index = metadata.summary(scratch)
            except (sqlite3.Error, ValueError):
                index = None
        links = metadata.dependency_links(index)
        meta = index.get(identifier) if index is not None else None
        with tempfile.TemporaryDirectory(dir=scratch) as raw:
            staged, _ = stage_raw(tree, path, Path(raw), Budget())
            workspace, conflict = metadata.reconcile_workspace(
                meta[1] if meta else None, metadata.conversation_workspace(staged, identifier))
        # Traverse only observed lineage, and explicitly report absent rows,
        # missing children and absent associated brain directories.
        ids = [identifier]
        if meta is None or conflict:
            unresolved.append("lineage:" + identifier)
        if conflict:
            unresolved.append("workspace:" + identifier)
        seen = {identifier}
        queue = list(links.get(identifier, ()))
        while queue:
            child = queue.pop()
            if child in seen:
                unresolved.append("cycle:" + child)
                continue
            seen.add(child)
            if len(seen) > MAX_IDS:
                fail("Transfer dependency count exceeds bound")
            if tree.exists(("conversations", child + ".db"), False):
                ids.append(child)
            else:
                unresolved.append("database:" + child)
            queue.extend(links.get(child, ()))
        ids = [identifier, *sorted(ids[1:])]
        for item in ids:
            if not tree.exists(("brain", item), True):
                unresolved.append("brain:" + item)
            # Validate optional source artifact and sidecar types even when
            # their contents are not required.
            tree.exists(("annotations", item + ".pbtxt"), False)
        # A completed overwrite receipt is positive evidence of a prior
        # selected set. If the picker now drops one of those children,
        # report the loss of agreement even when the workspace is unchanged.
        prior = prior_transfer_children(tree, identifier)
        unresolved.extend("lineage:" + child for child in prior.difference(ids))
    paths = [*components(ids), *((("conversation_summaries.db" + ext,), False)
                                for ext in ("", "-wal", "-shm", "-journal"))]
    _, generation, budget, largest_database = fingerprints(tree, paths)
    return {"ids": ids, "workspace": workspace, "unresolved": sorted(set(unresolved)),
            "generation": generation, "size": budget.bytes, "entries": budget.files,
            "largest_database": largest_database, "scratch_space": filesystem_space(tempfile.gettempdir())}


def prior_transfer_children(tree, identifier):
    seen = set()
    scanned = 0
    for name in tree.list(()):
        if not name.startswith(STAGE_PREFIX):
            continue
        try:
            if stage_name(name.removeprefix(STAGE_PREFIX)) != name:
                continue
        except ValueError:
            continue
        scanned += 1
        if scanned > MAX_FILES:
            fail("Transfer exceeds size or entry bound")
        try:
            if tree.exists((name, "new"), True) or not tree.exists((name, "old"), True):
                continue
            with tree.opened((name, "manifest.json"), False) as fd:
                raw = os.read(fd, MAX_CONTROL + 1)
            if len(raw) > MAX_CONTROL:
                continue
            receipt = validate_manifest(json.loads(raw))
        except (OSError, StateError, ValueError, UnicodeError):
            continue
        if receipt["ids"][0] == identifier and any(receipt["old"]):
            seen.update(receipt["ids"][1:])
            if len(seen) > MAX_IDS:
                fail("Transfer dependency count exceeds bound")
    return seen


def fingerprints(tree, paths):
    """Validate selected entries and describe their generation without reading bodies."""
    digest = hashlib.sha256()
    budget = Budget()
    databases = {}
    present = []
    for path, directory in paths:
        exists = tree.exists(path, directory)
        present.append(exists)
        if exists:
            for name, is_dir, _, info in tree.walk(path, directory):
                budget.add(0 if is_dir else info.st_size)
                if path[0] == "conversations" and path[1].endswith((".db", ".db-wal")):
                    identifier = path[1].split(".", 1)[0]
                    databases[identifier] = databases.get(identifier, 0) + info.st_size
                digest.update(json.dumps((name, info.st_ino, info.st_dev, info.st_mode, info.st_size,
                                          info.st_mtime_ns, info.st_ctime_ns)).encode("ascii") + b"\n")
    return present, digest.hexdigest(), budget, max(databases.values(), default=0)


def filesystem_space(path):
    space = os.statvfs(path)
    return {"available": space.f_bavail * space.f_frsize, "block_size": space.f_frsize,
            "filesystem": space.f_fsid}


def destination_plan(tree, ids):
    if not tree.exists(("conversations",), True):
        fail("Destination AGY conversation directory was not initialized")
    old, generation, _, _ = fingerprints(tree, components(ids))
    return {"old": old, "generation": generation, "space": filesystem_space(tree.fd)}


def tar_entry(archive, path, directory, fd, info, budget):
    budget.add(0 if directory else info.st_size)
    item = tarfile.TarInfo("/".join(path))
    item.type = tarfile.DIRTYPE if directory else tarfile.REGTYPE
    item.size = 0 if directory else info.st_size
    item.mode = 0o700 if directory else 0o600 | (info.st_mode & 0o100)
    item.mtime = info.st_mtime_ns // 10 ** 9
    item.pax_headers["mtime"] = str(Decimal(info.st_mtime_ns) / Decimal(10 ** 9))
    if directory:
        archive.addfile(item)
    else:
        with os.fdopen(os.dup(fd), "rb") as stream:
            archive.addfile(item, stream)
            if stream.read(1):
                fail("Transfer input grew while exporting")


def export(tree, ids, output):
    budget = Budget()
    with tempfile.TemporaryDirectory() as temporary, \
            tarfile.open(fileobj=output, mode="w|", format=tarfile.PAX_FORMAT) as archive:
        scratch = Path(temporary)
        for identifier in ids_valid(ids):
            path = ("conversations", identifier + ".db")
            target = snapshot(tree, path, scratch, budget)
            with target.open("rb") as stream:
                tar_entry(archive, path, False, stream.fileno(), target.stat(), budget)
            target.unlink()
            for path, directory in ((("brain", identifier), True),
                                    (("annotations", identifier + ".pbtxt"), False)):
                if tree.exists(path, directory):
                    for child, isdir, fd, info in tree.walk(path, directory):
                        tar_entry(archive, child, isdir, fd, info, budget)


def archive_path(name):
    if not isinstance(name, str) or name.startswith("/") or len(name) > 4096:
        fail("Unsafe archive path")
    path = tuple(name.split("/"))
    if len(path) > 66:
        fail("Oversized archive path")
    for part in path:
        name_valid(part)
    return path


def set_metadata(fd, item, directory):
    # Preserve the native modification timestamp and owner execute bit,
    # never import foreign ownership, privileged bits or writable ACLs.
    ns = int(Decimal(item.pax_headers.get("mtime", str(item.mtime))) * Decimal(10 ** 9))
    if not 0 <= ns <= 2 ** 63 - 1:
        fail("Invalid archive modification time")
    os.fchmod(fd, 0o700 if directory else 0o600 | (item.mode & 0o100))
    os.utime(fd, ns=(ns, ns))
    os.fsync(fd)


def slot_path(stage, group, slot):
    return (stage, group, str(slot))


def stage_import(tree, nonce, ids, overwrite, input_stream):
    paths = components(ids)
    stage = stage_name(nonce)
    parent_flags = [tree.exists((parent,), True) for parent in PARENTS]
    old = [tree.exists(path, directory) for path, directory in paths]
    if any(old) and not overwrite:
        fail("Destination collision; use --overwrite only after reviewing the transfer set")
    # Validate all old trees and flush their existing data before publication;
    # the complete backup will be moved, never merged or recursively chowned.
    budget = Budget()
    for present, (path, directory) in zip(old, paths):
        if present:
            for _, isdir, fd, info in tree.walk(path, directory):
                budget.add(0 if isdir else info.st_size)
                os.fsync(fd)
    tree.mkdir((stage,))
    tree.mkdir((stage, "new"))
    tree.mkdir((stage, "old"))
    slots = {path: slot for slot, (path, _) in enumerate(paths)
             if path[0] != "conversations" or path[1].endswith(".db")}
    new = [False] * len(paths)
    seen = set()
    directories = []
    budget = Budget()
    with tarfile.open(fileobj=input_stream, mode="r|") as archive:
        for item in archive:
            path = archive_path(item.name)
            top = path[:2]
            slot = slots.get(top)
            if slot is None or path in seen or len(path) < 2:
                fail("Unexpected or duplicate archive artifact")
            directory = item.isdir()
            if not (directory or item.isreg()) or item.islnk() or item.issym() or item.sparse:
                fail("Unsafe archive member type")
            expected = paths[slot][1]
            if len(path) == 2:
                if directory != expected:
                    fail("Archive artifact type mismatch")
                new[slot] = True
            elif not expected or path[:-1] not in seen:
                fail("Archive member lacks validated parent")
            seen.add(path)
            budget.add(0 if directory else item.size)
            dest = (*slot_path(stage, "new", slot), *path[2:])
            if directory:
                if item.size:
                    fail("Invalid archive directory size")
                tree.mkdir(dest)
                directories.append((dest, item))
            else:
                with archive.extractfile(item) as source, tree.new_file(dest) as fd:
                    left = item.size
                    while left:
                        data = source.read(min(left, 1024 * 1024))
                        if not data:
                            fail("Truncated transfer archive")
                        write_exact(fd, data)
                        left -= len(data)
                    set_metadata(fd, item, False)
    for path, item in reversed(directories):
        with tree.opened(path, True) as fd:
            set_metadata(fd, item, True)
    manifest = validate_manifest({"ids": ids, "parents": parent_flags, "old": old, "new": new})
    # Independently validate each staged DB in the destination filesystem.
    # SQLite sees only our fresh private staged snapshot, never a native
    # source or a stale destination WAL.
    for slot, (path, _) in enumerate(paths):
        if new[slot] and path[0] == "conversations":
            with tree.opened(slot_path(stage, "new", slot), False) as fd:
                with closing(sqlite3.connect(f"file:/proc/self/fd/{fd}?mode=ro",
                                             uri=True, timeout=1)) as db:
                    configure_sqlite(db, time.monotonic() + 120)
                    integrity(db)
    with tree.new_file((stage, "manifest.json")) as fd:
        write_exact(fd, json.dumps(manifest, separators=(",", ":"), ensure_ascii=True).encode())
    with tree.opened((stage,), True) as fd:
        os.fsync(fd)
    os.fsync(tree.fd)
    return manifest


def publish(tree, nonce, manifest):
    validate_manifest(manifest)
    stage = stage_name(nonce)
    paths = components(manifest["ids"])
    # Create only missing parents that will receive an artifact. Root's
    # prepared marker already records whether they existed.
    for index, parent in enumerate(PARENTS):
        if not manifest["parents"][index] and any(
                flag and path[0] == parent for flag, (path, _) in zip(manifest["new"], paths)):
            tree.mkdir((parent,))
    for slot, (path, directory) in enumerate(paths):
        if manifest["old"][slot]:
            tree.rename(path, slot_path(stage, "old", slot), directory)
        elif tree.exists(path, directory):
            fail("Unexpected destination collision during publication")
        if manifest["new"][slot]:
            tree.rename(slot_path(stage, "new", slot), path, directory)
    os.fsync(tree.fd)


def rollback(tree, nonce, manifest):
    """Idempotent reverse of each individual rename before durable commit."""
    validate_manifest(manifest)
    stage = stage_name(nonce)
    paths = components(manifest["ids"])
    for slot in reversed(range(len(paths))):
        path, directory = paths[slot]
        old, new = (slot_path(stage, group, slot) for group in ("old", "new"))
        backed = tree.exists(old, directory)
        staged = tree.exists(new, directory)
        live = tree.exists(path, directory)
        had, has = manifest["old"][slot], manifest["new"][slot]
        if backed:
            if not had:
                fail("Unexpected old backup in transfer rollback")
            if live:
                if not has or staged:
                    fail("Inconsistent new artifact during rollback")
                tree.rename(path, new, directory)
            elif has and not staged:
                fail("Missing new artifact during rollback")
            tree.rename(old, path, directory)
        elif had:
            if not live or (has and not staged):
                fail("Missing original artifact during rollback")
        else:
            if live:
                if not has or staged:
                    fail("Unexpected live artifact during rollback")
                tree.rename(path, new, directory)
            elif has and not staged:
                fail("Missing staged artifact during rollback")
    for index, parent in reversed(list(enumerate(PARENTS))):
        if not manifest["parents"][index] and tree.exists((parent,), True):
            tree.rmdir((parent,))
    os.fsync(tree.fd)


def discard(tree, nonce):
    stage = (stage_name(nonce),)
    if tree.exists(stage, True):
        tree.remove(stage, True)


def finish(tree, nonce, manifest):
    """After durable commit retain only the complete private overwrite backup."""
    validate_manifest(manifest)
    stage = stage_name(nonce)
    if not any(manifest["old"]):
        discard(tree, nonce)
        return
    if not tree.exists((stage, "old"), True):
        fail("Committed overwrite backup is missing")
    if set(tree.list((stage, "old"))) != {
            str(slot) for slot, flag in enumerate(manifest["old"]) if flag}:
        fail("Committed overwrite backup is inconsistent")
    for slot, (path, directory) in enumerate(components(manifest["ids"])):
        if manifest["old"][slot] and not tree.exists(slot_path(stage, "old", slot), directory):
            fail("Committed overwrite backup is incomplete")
        if tree.exists(path, directory) != manifest["new"][slot]:
            fail("Committed destination artifact is inconsistent")
    if tree.exists((stage, "new"), True):
        tree.rmdir((stage, "new"))
    with tree.opened((stage, "manifest.json"), False):
        pass
    os.fsync(tree.fd)


def worker(action, nonce, payload, home, stdin, stdout):
    stage_name(nonce)
    with app_tree(home, optional=action == "discard") as tree:
        if action == "plan":
            result = source_plan(tree, payload)
        elif action == "preflight":
            result = destination_plan(tree, payload)
        elif action == "export":
            export(tree, payload, stdout)
            return
        elif action == "stage":
            if not isinstance(payload, dict) or set(payload) != {"ids", "overwrite"} or type(payload["overwrite"]) is not bool:
                fail("Invalid staging arguments")
            result = stage_import(tree, nonce, payload["ids"], payload["overwrite"], stdin)
        elif action in ("publish", "rollback", "finish"):
            {"publish": publish, "rollback": rollback, "finish": finish}[action](tree, nonce, payload)
            result = None
        elif action == "discard" and payload is None:
            if tree is not None:
                discard(tree, nonce)
            result = None
        else:
            fail("Invalid transfer worker action")
    data = json.dumps(result, ensure_ascii=True, separators=(",", ":")).encode()
    if len(data) > MAX_CONTROL:
        fail("Transfer control response exceeds bound")
    stdout.write(data + b"\n")


def main():
    if os.geteuid() == 0 or len(sys.argv) != 4:
        return 3
    try:
        action, nonce, raw = sys.argv[1:]
        if len(raw) > MAX_CONTROL:
            fail("Transfer control arguments exceed bound")
        worker(action, nonce, json.loads(raw), os.environ["HOME"], sys.stdin.buffer, sys.stdout.buffer)
        return 0
    except StateError as error:
        # Fixed messages only; no native paths, contents or SQLite errors.
        print(str(error), file=sys.stderr)
    except (OSError, sqlite3.Error, ValueError, TypeError, KeyError, tarfile.TarError, ArithmeticError) as error:
        exhausted = (getattr(error, "errno", None) in (errno.ENOSPC, errno.EDQUOT)
                     or getattr(error, "sqlite_errorcode", None) == sqlite3.SQLITE_FULL)
        print(CAPACITY_ERROR if exhausted else "Private transfer filesystem, archive or SQLite operation refused",
              file=sys.stderr)
    return 3


if __name__ == "__main__":
    raise SystemExit(main())
