"""Credential-free current AGY writer observation using only local model traffic.

Runs as an unprivileged user in the real disposable box execution boundary.
No native binaries, credentials, or native databases are committed/uploaded.
"""
import contextlib
import http.server
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import threading
from urllib.parse import urlsplit

from agy_box_cli import conversations as conv

MODELS = ("gemini-4-neon", "gemini-4-carbon", "gemini-4-hydrogen", "gemini-4-argon",
          "gemini-3.8-flash", "gemini-3.7-flash", "gemini-3.6-flash", "gemini-3.1-pro")
REPLY = "P11 synthetic reply"


class Provider(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def send(self, value, *, stream=False):
        data = json.dumps(value).encode()
        if stream:
            data = b"data: " + data + b"\n\n"
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream" if stream else "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urlsplit(self.path).path
        models = [{"name": "models/" + name, "displayName": name,
                   "supportedGenerationMethods": ["generateContent", "streamGenerateContent"],
                   "inputTokenLimit": 1048576, "outputTokenLimit": 65536} for name in MODELS]
        if path.endswith("/models"):
            self.send({"models": models})
        elif "/models/" in path:
            self.send(models[0])
        else:
            self.send_error(404)

    def do_POST(self):
        size = int(self.headers.get("Content-Length", "0"))
        if not 0 < size <= 4 * 1024 * 1024:
            self.send_error(400)
            return
        self.rfile.read(size)
        if ":generateContent" not in self.path and ":streamGenerateContent" not in self.path:
            self.send_error(404)
            return
        self.server.requests += 1
        self.send({"candidates": [{"content": {"role": "model", "parts": [{"text": REPLY}]},
                                    "finishReason": "STOP", "index": 0}],
                   "usageMetadata": {"promptTokenCount": 10, "candidatesTokenCount": 3,
                                     "totalTokenCount": 13},
                   "modelVersion": "p11-fixture", "responseId": "p11-fixture"},
                  stream=":streamGenerateContent" in self.path)


def main():
    assert os.geteuid() != 0
    temp = Path(sys.argv[1])
    binary = Path(sys.argv[2])
    assert binary == Path("/usr/local/bin/agy")
    home = temp / "generated-home"
    home.mkdir(mode=0o700)
    app = home / ".gemini" / "antigravity-cli"
    app.mkdir(parents=True, mode=0o700)
    (app / "settings.json").write_text(json.dumps({"modelProvider": "gemini"}))
    alpha, beta = temp / "workspace-alpha", temp / "workspace-beta"
    alpha.mkdir()
    beta.mkdir()
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Provider) as provider:
        provider.requests = 0
        worker = threading.Thread(target=provider.serve_forever, daemon=True)
        worker.start()
        env = {"HOME": str(home), "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8",
               "LC_ALL": "C.UTF-8", "TERM": "dumb", "AGY_CLI_DISABLE_AUTO_UPDATE": "true",
               "XDG_CONFIG_HOME": str(home / ".config"), "XDG_CACHE_HOME": str(home / ".cache"),
               "XDG_DATA_HOME": str(home / ".local/share"),
               "GEMINI_API_KEY": "p11-synthetic-model-key",
               "GOOGLE_GEMINI_BASE_URL": f"http://127.0.0.1:{provider.server_port}",
               "NO_PROXY": "127.0.0.1,localhost"}
        try:
            (app / "conversations").mkdir(mode=0o700)
            empty = subprocess.run([str(binary), "conversations", "list", "--limit", "0"],
                                   cwd=alpha, env=env, stdin=subprocess.DEVNULL,
                                   capture_output=True, check=True, timeout=15)
            print("Observed empty native output:", repr(empty.stdout), flush=True)
            for n, workspace in enumerate((alpha, alpha, beta), 1):
                result = subprocess.run([str(binary), "--print-timeout=15s",
                                         "--print", f"P11 synthetic prompt {n}"],
                                        cwd=workspace, env=env, stdin=subprocess.DEVNULL,
                                        capture_output=True, timeout=30)
                if result.returncode or REPLY.encode() not in result.stdout:
                    print("Synthetic local-model invocation:", result.returncode,
                          repr(result.stdout[:1000]), repr(result.stderr[:1000]), flush=True)
                    raise AssertionError("Native credential-free writer did not complete")
            assert provider.requests >= 3, "Local model requests missing"
        finally:
            provider.shutdown()
            worker.join(timeout=3)
    result = subprocess.run([str(binary), "conversations", "list", "--limit", "0"],
                            cwd=alpha, env=env, stdin=subprocess.DEVNULL,
                            capture_output=True, check=True, timeout=15)
    rows = conv.parse_list(result.stdout)
    print("Generated native histories:", len(rows), flush=True)
    index = conv.summary(app)
    if (app / "conversation_summaries.db").is_file():
        with contextlib.closing(sqlite3.connect((app / "conversation_summaries.db").as_uri() + "?mode=ro", uri=True)) as db:
            print("Observed native picker columns:",
                  [row[1:3] for row in db.execute("PRAGMA table_info(conversation_summaries)")], flush=True)
    paths = []
    for row in rows:
        meta = index.get(row.id) if index is not None else None
        workspace = meta[1] if meta else None
        fallback = conv.conversation_workspace(app / "conversations" / (row.id + ".db"), row.id)
        print("Observed native workspace sources:",
              "summary" if workspace is not None else "none",
              "per-conversation" if fallback is not None else "none", flush=True)
        if workspace is None and fallback is None:
            path = app / "conversations" / (row.id + ".db")
            with contextlib.closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
                print("Observed main trajectory type/source:",
                      db.execute("SELECT trajectory_type, source FROM trajectory_meta").fetchall(),
                      flush=True)
                blobs = db.execute("SELECT data FROM trajectory_metadata_blob WHERE id='main'").fetchall()
                if len(blobs) == 1:
                    print("Observed main workspace/identity field sizes:",
                          [(number, len(value)) for number, value in conv._fields(blobs[0][0])],
                          flush=True)
        assert workspace is not None and fallback is not None and workspace == fallback, "Native metadata sources disagree"
        paths.append(tuple(workspace))
    assert sorted(paths) == sorted([(str(alpha),), (str(alpha),), (str(beta),)]), "Current native workspace metadata mismatch"
    assert conv.parse_list(empty.stdout) == [], "Initialized empty listing format mismatch"
    assert len(rows) == 3 and all(row.status == "idle" for row in rows)
    print("PASS: actual 1.5.24 credential-free writer generated three histories in two workspaces; adapter reads authoritative workspace metadata", flush=True)


if __name__ == "__main__":
    main()
