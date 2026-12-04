"""Synthetic session metadata from publicly documented observed AGY schemas.

Schema provenance: https://github.com/xhluca/antigravity-session-interoperability/blob/main/docs/format.md
and https://github.com/xhluca/session-migrate/blob/main/docs/antigravity-format.md
(1.1.16/1.4.12 observations; no native data or vendor code copied).
Use the native current-version observation to establish actual compatibility.
"""
import json
from pathlib import Path
import sqlite3

A = "11111111-1111-4111-8111-111111111111"
B = "22222222-2222-4222-8222-222222222222"
C = "33333333-3333-4333-8333-333333333333"
D = "44444444-4444-4444-8444-444444444444"
ROWS = ((A, "First fixture", "/srv/projects/alpha", ""),
        (B, "Second fixture", "/srv/projects/alpha", ""),
        (C, "Child fixture", "/srv/projects/alpha", A),
        (D, "Other fixture", "/srv/projects/beta", ""))


def varint(value):
    out = bytearray()
    while value >= 128:
        out.append((value & 127) | 128)
        value >>= 7
    out.append(value)
    return bytes(out)


def blob(field, value):
    return varint(field * 8 + 2) + varint(len(value)) + value


def metadata(identifier, workspace):
    uri = Path(workspace).as_uri().encode()
    return blob(1, blob(1, uri)) + blob(6, identifier.encode()) + blob(7, uri)


def create(home):
    root = Path(home) / ".gemini" / "antigravity-cli"
    (root / "conversations").mkdir(parents=True, mode=0o700)
    summary = sqlite3.connect(root / "conversation_summaries.db")
    try:
        summary.executescript("""
        CREATE TABLE conversation_summaries (
          conversation_id TEXT PRIMARY KEY, title TEXT, preview TEXT, step_count INTEGER,
          last_modified_time TEXT, workspace_uris TEXT, status TEXT, source TEXT,
          project_id TEXT, agent_name TEXT, parent_conversation_id TEXT,
          nesting_depth INTEGER, battle_id TEXT, winning_conversation_id TEXT,
          not_fully_idle INTEGER, killed INTEGER, last_user_input_time TEXT,
          last_user_input_step_index INTEGER, app_data_dir TEXT,
          raw_summary BLOB, group_id TEXT NOT NULL DEFAULT ''
        );
        """)
        for i, (identifier, title, workspace, parent) in enumerate(ROWS):
            with sqlite3.connect(root / "conversations" / (identifier + ".db")) as db:
                db.executescript("""
                CREATE TABLE trajectory_meta (trajectory_id TEXT PRIMARY KEY, cascade_id TEXT,
                    trajectory_type INTEGER, source INTEGER);
                CREATE TABLE steps (idx INTEGER PRIMARY KEY, step_type INTEGER NOT NULL DEFAULT 0,
                    status INTEGER NOT NULL DEFAULT 0, has_subtrajectory NUMERIC NOT NULL DEFAULT false,
                    metadata BLOB, error_details BLOB, permissions BLOB, task_details BLOB,
                    render_info BLOB, step_payload BLOB, step_format INTEGER NOT NULL DEFAULT 0);
                CREATE TABLE gen_metadata (idx INTEGER PRIMARY KEY, data BLOB, size INTEGER NOT NULL DEFAULT 0);
                CREATE TABLE executor_metadata (idx INTEGER PRIMARY KEY, data BLOB);
                CREATE TABLE parent_references (idx INTEGER PRIMARY KEY, data BLOB);
                CREATE TABLE trajectory_metadata_blob (id TEXT DEFAULT 'main' PRIMARY KEY, data BLOB);
                CREATE TABLE battle_mode_infos (idx INTEGER PRIMARY KEY, data BLOB);
                """)
                db.execute("INSERT INTO trajectory_meta VALUES(?,?,4,17)",
                           (f"aaaaaaaa-aaaa-4aaa-8aaa-{i+1:012d}", identifier))
                db.execute("INSERT INTO trajectory_metadata_blob VALUES('main',?)",
                           (metadata(identifier, workspace),))
            summary.execute("""INSERT INTO conversation_summaries
              (conversation_id,title,step_count,last_modified_time,workspace_uris,status,source,
               project_id,parent_conversation_id,nesting_depth,not_fully_idle,killed,app_data_dir)
              VALUES(?,?,0,?,?,?, 'antigravity-cli','default-cli-project',?,?,0,0,'antigravity-cli')""",
              (identifier, title, "2026-01-01 10:00:00+00:00",
               json.dumps([Path(workspace).as_uri()]), "", parent, bool(parent)))
        summary.commit()
    finally:
        summary.close()
    return root


if __name__ == "__main__":
    import sys
    create(sys.argv[1])
