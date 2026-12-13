"""Read-only native conversation inspection, under the managed box UID.

No replica index. The native list is the inventory and source of size,
modified time and status. The native summary index supplies picker metadata.
Only the observed metadata columns and workspace URI fields are interpreted.
"""
from contextlib import closing
from dataclasses import dataclass
import datetime
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import subprocess
import sys
import tempfile
from urllib.parse import unquote_to_bytes, urlsplit

from . import agy_binary
from .state import StateError

UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.ASCII)
SIZE = r"[0-9]+(?:\.[0-9]+)? (?:B|KB|MB|GB|TB|PB)"
ROW = re.compile(r"(" + UUID.pattern + r")\s+(" + SIZE +
                 r")\s+([0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2})\s+(active|idle)\s+(.*)")
HEADER = re.compile(r"Saved conversations: ([0-9]+) \(total " + SIZE + r"\)")
MAX_OUTPUT = 16 * 1024 * 1024
MAX_META = 1024 * 1024


@dataclass(frozen=True)
class Conversation:
    id: str
    size: str
    modified: str
    status: str
    title: str


def validate_id(value):
    if not isinstance(value, str) or not UUID.fullmatch(value):
        raise StateError("Expected complete canonical conversation UUID")
    return value


def parse_list(raw):
    """AGY 1.5.24 observed table format; reject partial or ambiguous output."""
    if len(raw) > MAX_OUTPUT:
        raise StateError("Native conversation listing exceeds safe output bound")
    lines = raw.decode("utf-8").splitlines()
    lines = [line for line in lines if line.strip()]
    if lines in (["No saved conversations found."], ["No saved conversations."], ["No saved conversations"]):
        return []
    if not lines or not (header := HEADER.fullmatch(lines[0])):
        raise StateError("Unsupported native AGY conversation list format")
    count = int(header[1])
    if count == 0 and len(lines) == 1:
        return []
    if len(lines) < 2 or lines[1].split() != ["ID", "SIZE", "MODIFIED", "STATUS", "TITLE"]:
        raise StateError("Unsupported native AGY conversation columns")
    rows = []
    for line in lines[2:]:
        match = ROW.fullmatch(line)
        if not match:
            raise StateError("Malformed native AGY conversation row")
        identifier, size, modified, status, title = match.groups()
        datetime.datetime.strptime(modified, "%Y-%m-%d %H:%M")
        rows.append(Conversation(identifier, size, modified, status, title))
    if len(rows) != count or len({row.id for row in rows}) != count:
        raise StateError("Incomplete or duplicate native conversation listing")
    return rows


def _directory(path, *, private=False):
    info = path.lstat()
    # The canonical private home is the traversal boundary. Native AGY
    # subdirectories may inherit collaboration/default ACL mode bits; those
    # do not grant access through a 0700 home. Keep owner and no-link checks.
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
            or (private and stat.S_IMODE(info.st_mode) != 0o700)):
        raise StateError("Unsafe conversation directory")


def _regular(path):
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
            or info.st_nlink != 1):
        raise StateError("Unsafe conversation metadata file")


def _open_db(path):
    # All user-data access is already inside the unprivileged read-only
    # service. Do not follow symlinks or intentionally create SQLite files.
    _regular(path)
    for suffix in ("-wal", "-shm", "-journal"):
        try:
            _regular(path.with_name(path.name + suffix))
        except FileNotFoundError:
            pass
    db = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=1)
    try:
        db.execute("PRAGMA query_only=ON")
        db.execute("PRAGMA trusted_schema=OFF")
        db.enable_load_extension(False) if hasattr(db, "enable_load_extension") else None
        db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, MAX_META)
        return db
    except BaseException:
        db.close()
        raise


def _columns(db, table, needed):
    # Fixed internal table names only. Refuse views and missing columns.
    if db.execute("SELECT type FROM sqlite_master WHERE name=?", (table,)).fetchall() != [("table",)]:
        raise StateError("Unsupported AGY metadata table")
    columns = {row[1]: row for row in db.execute("PRAGMA table_info(" + table + ")")}
    if not needed <= columns.keys():
        raise StateError("Unsupported AGY metadata columns")
    return columns


def workspace_uri(value):
    if (not isinstance(value, str) or len(value) > 16384
            or any(ord(char) < 32 or ord(char) == 127 for char in value)):
        raise ValueError("Invalid workspace URI")
    uri = urlsplit(value)
    if uri.scheme != "file" or uri.netloc not in ("", "localhost") or uri.query or uri.fragment:
        raise ValueError("Not a local workspace URI")
    if re.search(r"%(?![0-9a-fA-F]{2})", uri.path):
        raise ValueError("Invalid URI escape")
    path = unquote_to_bytes(uri.path).decode("utf-8")
    if not path.startswith("/") or path.startswith("//") or os.path.normpath(path) != path or "\x00" in path:
        raise ValueError("Not a canonical local workspace path")
    return path


def _workspaces(value):
    if value is None or value == "":
        return None
    entries = json.loads(value)
    if not isinstance(entries, list) or not entries or len(entries) > 64:
        raise ValueError("Invalid workspace list")
    return list(dict.fromkeys(workspace_uri(uri) for uri in entries))


def summary(root):
    """Observed conversation_summaries columns; never query previews or bodies."""
    try:
        with closing(_open_db(root / "conversation_summaries.db")) as db:
            cols = _columns(db, "conversation_summaries",
                            {"conversation_id", "title", "workspace_uris", "parent_conversation_id"})
            if cols["conversation_id"][5] != 1:
                raise StateError("Unsupported conversation summary key")
            rows = {}
            # Read bounded values only, including children absent from the
            # inventory so that incomplete dependency sets are detectable.
            for identifier, title, uris, parent in db.execute(
                    "SELECT conversation_id, CASE WHEN length(title)<=4096 THEN title END,"
                    "CASE WHEN length(workspace_uris)<=65536 THEN workspace_uris END,"
                    "parent_conversation_id FROM conversation_summaries LIMIT 100001"):
                if len(rows) >= 100000:
                    raise StateError("Conversation metadata exceeds safe row bound")
                validate_id(identifier)
                if parent not in (None, ""):
                    validate_id(parent)
                if identifier in rows:
                    raise StateError("Duplicate conversation metadata")
                try:
                    paths = _workspaces(uris)
                except (ValueError, TypeError, UnicodeError):
                    paths = None
                rows[identifier] = (title if isinstance(title, str) and title else None,
                                    paths, parent or None)
            return rows
    except (OSError, sqlite3.Error, StateError, ValueError):
        return None


def _varint(raw, offset):
    value = 0
    for shift in range(0, 70, 7):
        if offset >= len(raw):
            raise ValueError("Truncated metadata")
        octet = raw[offset]
        offset += 1
        value |= (octet & 127) << shift
        if not octet & 128:
            if value >= 1 << 64:
                raise ValueError("Invalid metadata integer")
            return value, offset
    raise ValueError("Invalid metadata varint")


def _fields(raw):
    """Bounded protobuf wire scan; no unrelated payload decoding."""
    if not isinstance(raw, bytes) or len(raw) > MAX_META:
        raise ValueError("Invalid metadata size")
    offset = 0
    while offset < len(raw):
        key, offset = _varint(raw, offset)
        number, wire = key >> 3, key & 7
        if not 0 < number < 1 << 29:
            raise ValueError("Invalid field")
        if wire == 0:
            _, offset = _varint(raw, offset)
            continue
        if wire == 2:
            length, offset = _varint(raw, offset)
        elif wire in (1, 5):
            length = 8 if wire == 1 else 4
        else:
            raise ValueError("Unsupported wire type")
        end = offset + length
        if end > len(raw):
            raise ValueError("Truncated metadata field")
        if wire == 2:
            yield number, raw[offset:end]
        offset = end


def conversation_workspace(path, identifier):
    """Per-conversation fallback for histories absent from the picker index.

    Observed 1.4.12 main trajectory metadata: root conversation field 6 and
    workspace file URI field 7. Do not infer the path from the current cwd.
    """
    try:
        with closing(_open_db(path)) as db:
            _columns(db, "trajectory_meta", {"cascade_id", "trajectory_type", "source"})
            _columns(db, "trajectory_metadata_blob", {"id", "data"})
            if db.execute("SELECT cascade_id FROM trajectory_meta WHERE trajectory_type=4 AND source=17").fetchall() != [(identifier,)]:
                return None
            rows = db.execute("SELECT data FROM trajectory_metadata_blob WHERE id='main'").fetchall()
            if len(rows) != 1:
                return None
            fields = list(_fields(rows[0][0]))
            if [value for number, value in fields if number == 6] != [identifier.encode("ascii")]:
                return None
            uris = [value.decode("utf-8") for number, value in fields if number == 7]
            return list(dict.fromkeys(workspace_uri(uri) for uri in uris)) or None
    except (OSError, sqlite3.Error, StateError, ValueError, UnicodeError):
        return None


def reconcile_workspace(indexed, native):
    """Keep provenance uncertainty when the picker and selected history differ."""
    if indexed is not None and native is not None and set(indexed) != set(native):
        return None, True
    return native if native is not None else indexed, False


def dependency_links(index):
    links = {}
    for child, (_, _, parent) in (index or {}).items():
        if parent:
            links.setdefault(parent, []).append(child)
    return links


def dependencies(index, identifier, available, links=None):
    """Return identifiable descendant UUIDs, never assert completeness.

    Native clean preview on the tested synthetic child fixture did not
    include the child. Picker lineage is a positive hint only; P12 must
    revalidate the stopped transfer set and report unresolved dependencies.
    """
    if index is None or identifier not in index:
        return None
    links = dependency_links(index) if links is None else links
    seen = {identifier}
    todo = list(links.get(identifier, ()))
    found = []
    while todo:
        child = todo.pop()
        if child in seen:
            return None
        seen.add(child)
        found.append({"id": child, "present": child in available})
        todo.extend(links.get(child, ()))
    return sorted(found, key=lambda row: row["id"])


def native_list():
    try:
        agy_binary.verify_installed()
    except (StateError, OSError):
        raise StateError("Shared AGY binary is untrusted or unavailable") from None
    # Temporary output bounds memory and avoids writing conversation data
    # to the journal. Service runtime and file-size limits provide hard bounds.
    with tempfile.TemporaryFile() as output:
        try:
            result = subprocess.run([agy_binary.BIN_DIR + "/" + agy_binary.BINARY,
                                     "conversations", "list", "--limit", "0"],
                                    stdin=subprocess.DEVNULL, stdout=output,
                                    stderr=subprocess.DEVNULL, close_fds=True,
                                    cwd="/", timeout=20)
        except subprocess.TimeoutExpired:
            raise StateError("Native AGY conversation list timed out") from None
        if result.returncode:
            raise StateError(f"Native AGY conversation list failed (exit {result.returncode})")
        output.seek(0)
        return parse_list(output.read(MAX_OUTPUT + 1))


def inspect(home):
    """Must run under box identity with a read-only home mount."""
    if os.geteuid() == 0:
        raise StateError("Conversation inspection must never run as root")
    gemini = home / ".gemini"
    root = gemini / "antigravity-cli"
    _directory(home, private=True)
    try:
        _directory(gemini)
        _directory(root)
    except FileNotFoundError:
        return {"initialized": False, "conversations": []}
    store = root / "conversations"
    try:
        _directory(store)
    except FileNotFoundError:
        return {"initialized": True, "conversations": []}
    # Refuse unexpected matching native files before invoking the vendor
    # reader. This is read-only inspection, not P12's transfer validator.
    for entry in store.iterdir():
        if entry.name.endswith((".db", ".db-wal", ".db-shm", ".db-journal")):
            _regular(entry)
    rows = native_list()
    ids = {row.id for row in rows}
    index = summary(root)
    links = dependency_links(index)
    result = []
    output_size = 0
    for row in rows:
        meta = index.get(row.id) if index is not None else None
        paths, conflict = reconcile_workspace(
            meta[1] if meta else None, conversation_workspace(store / (row.id + ".db"), row.id))
        title = row.title if row.title not in ("", "(untitled)") else (
            meta[0] if meta and meta[0] else None)
        result.append({"id": row.id, "title": title, "workspace": paths,
                       "modified": row.modified, "status": row.status, "size": row.size,
                       "children": None if conflict else dependencies(index, row.id, ids, links)})
        output_size += len(json.dumps(result[-1], ensure_ascii=True))
        if output_size > MAX_OUTPUT:
            raise StateError("Conversation listing exceeds safe output bound")
    return {"initialized": True, "conversations": result}


def validate_result(data):
    """Validate the untrusted service response before root renders fields."""
    if (not isinstance(data, dict) or set(data) != {"initialized", "conversations"}
            or type(data["initialized"]) is not bool or not isinstance(data["conversations"], list)
            or (not data["initialized"] and data["conversations"])):
        raise StateError("Invalid conversation worker output")
    seen = set()
    for row in data["conversations"]:
        if not isinstance(row, dict) or set(row) != {
                "id", "title", "workspace", "modified", "status", "size", "children"}:
            raise StateError("Invalid conversation worker row")
        identifier = validate_id(row["id"])
        if identifier in seen or row["status"] not in ("idle", "active"):
            raise StateError("Invalid conversation worker identity or status")
        seen.add(identifier)
        if (not isinstance(row["size"], str) or not re.fullmatch(SIZE, row["size"])
                or not isinstance(row["modified"], str)
                or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}", row["modified"])
                or (row["title"] is not None and not isinstance(row["title"], str))):
            raise StateError("Invalid conversation worker scalar")
        paths = row["workspace"]
        if paths is not None and (not isinstance(paths, list) or not paths
                                  or any(not isinstance(path, str) or not path.startswith("/")
                                         or "\x00" in path for path in paths)):
            raise StateError("Invalid conversation worker workspace")
        children = row["children"]
        if children is not None:
            if not isinstance(children, list):
                raise StateError("Invalid conversation worker dependencies")
            child_ids = set()
            for child in children:
                if (not isinstance(child, dict) or set(child) != {"id", "present"}
                        or type(child["present"]) is not bool):
                    raise StateError("Invalid conversation worker dependency")
                child_id = validate_id(child["id"])
                if child_id == identifier or child_id in child_ids:
                    raise StateError("Invalid conversation worker dependency identity")
                child_ids.add(child_id)
    return data


def refusal_reason(value):
    return value in (
        "Unsafe conversation directory", "Unsafe conversation metadata file",
        "Shared AGY binary is untrusted or unavailable",
        "Native AGY conversation list timed out",
        "Native conversation listing exceeds safe output bound",
        "Unsupported native AGY conversation list format",
        "Unsupported native AGY conversation columns",
        "Malformed native AGY conversation row",
        "Incomplete or duplicate native conversation listing",
        "Conversation listing exceeds safe output bound",
        "Private filesystem or metadata unavailable", "Inspection failed",
    ) or bool(re.fullmatch(r"Native AGY conversation list failed \(exit -?[0-9]{1,3}\)", value))


VERSION = r"[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}(?:[-+][A-Za-z0-9.-]{1,40})?"


def parse_version(raw):
    if len(raw) > 256:
        return None
    match = re.fullmatch(r"(?:[Aa][Gg][Yy] )?(" + VERSION + r")\s*", raw.decode("ascii").strip())
    return match.group(1) if match else None


def native_version():
    """Fixed version query under the same offline read-only identity boundary."""
    try:
        agy_binary.verify_installed()
        with tempfile.TemporaryFile() as output:
            result = subprocess.run([agy_binary.BIN_DIR + "/" + agy_binary.BINARY, "--version"],
                                    stdin=subprocess.DEVNULL, stdout=output,
                                    stderr=subprocess.DEVNULL, close_fds=True,
                                    cwd="/", timeout=10)
            output.seek(0)
            raw = output.read(257)
        if not result.returncode:
            return parse_version(raw) or "UNKNOWN"
    except (StateError, OSError, ValueError, subprocess.TimeoutExpired):
        pass
    return "UNKNOWN"


def diagnose(home):
    version = native_version()
    try:
        data = inspect(home)
        metadata = "READABLE" if data["initialized"] else "UNINITIALIZED"
    except (StateError, OSError, ValueError, sqlite3.Error):
        metadata = "ERROR"
    return {"version": version, "metadata": metadata}


def validate_diagnostic(data):
    if (not isinstance(data, dict) or set(data) != {"version", "metadata"}
            or not isinstance(data["version"], str)
            or not (data["version"] == "UNKNOWN" or re.fullmatch(VERSION, data["version"]))
            or data["metadata"] not in ("READABLE", "UNINITIALIZED", "ERROR")):
        raise StateError("Invalid AGY diagnostic response")
    return data


def main():
    if sys.argv[1:] not in ([], ["diagnose"]) or os.geteuid() == 0:
        return 3
    try:
        home = Path(os.environ["HOME"])
        result = diagnose(home) if sys.argv[1:] else inspect(home)
        payload = json.dumps(result, ensure_ascii=True, separators=(",", ":"))
        if len(payload) > MAX_OUTPUT:
            raise StateError("Conversation listing exceeds safe output bound")
        print(payload)
    except StateError as error:
        # Only fixed, redacted diagnostic categories cross the pipe.
        reason = str(error)
        print("REFUSED\t" + (reason if refusal_reason(reason) else "Inspection failed"))
        return 3
    except (OSError, ValueError, sqlite3.Error, KeyError):
        print("REFUSED\tPrivate filesystem or metadata unavailable")
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
