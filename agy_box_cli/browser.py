"""Box-only Fedora Chromium launch with native libsecret and Wayland.

The manager never creates a Chromium profile or reads authentication
material. The only Secret Service write is a random disposable readiness
item; the native provider owns its collection creation/unlock prompt.
"""

import fcntl
import hashlib
import json
import os
from pathlib import Path
import pwd
import secrets
import stat
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit

from . import credentials, display
from .config import validate_box_id
from .native import Tool
from .state import StateError

BIN = "/usr/bin/chromium-browser"
WRAPPER_DIR = "/usr/libexec/agy-box-cli/bin"
FLAGS = ("--ozone-platform=wayland", "--password-store=gnome-libsecret",
         "--disable-gpu")
# Chromium 158 FreedesktopSecretKeyProvider::FinalizeSuccess records enum 0.
# Use native, single-metric startup tracing, not DevTools or automation.
HISTOGRAM = "OSCrypt.FreedesktopSecretKeyProvider.InitStatus"
HISTOGRAM_HASH = int.from_bytes(hashlib.md5(HISTOGRAM.encode(), usedforsecurity=False).digest()[:8], "big")
TRACE_CATEGORY = "disabled-by-default-histogram_samples"
TRACE_SECONDS = 12
TRACE_LIMIT = 1024 * 1024


def arguments(urls):
    if len(urls) > 8:
        raise StateError("Chromium accepts only optional HTTP(S) URLs")
    for value in urls:
        if (len(value) > 16384 or any(ord(c) < 33 or ord(c) == 127 for c in value)):
            raise StateError("Chromium accepts only optional HTTP(S) URLs")
        try:
            url = urlsplit(value)
        except ValueError:
            raise StateError("Chromium accepts only optional HTTP(S) URLs") from None
        if (url.scheme not in ("http", "https") or url.hostname not in ("localhost", "127.0.0.1", "::1")
                or url.username or url.password):
            raise StateError("Only optional loopback preview URLs may be passed; paste other URLs into Chromium")
    return (BIN, *FLAGS, *urls)


def environment():
    uid = os.getuid()
    account = pwd.getpwuid(uid)
    if uid == 0 or os.geteuid() != uid or not account.pw_name.startswith("agy-box-"):
        raise StateError("Use Chromium from an authorized box tab")
    validate_box_id(account.pw_name.removeprefix("agy-box-"))
    home = "/home/" + account.pw_name
    if account.pw_dir != home:
        raise StateError("Invalid box home")
    return {"HOME": home, "USER": account.pw_name, "LOGNAME": account.pw_name,
            "PATH": "/usr/local/bin:/usr/bin:/usr/sbin", "LANG": "C.UTF-8",
            "XDG_RUNTIME_DIR": "/run/user/" + str(uid), "XDG_CONFIG_HOME": home + "/.config",
            "XDG_CACHE_HOME": home + "/.cache", "XDG_DATA_HOME": home + "/.local/share",
            "XDG_STATE_HOME": home + "/.local/state", "WAYLAND_DISPLAY": display.BOX_DISPLAY,
            "GDK_BACKEND": "wayland", "XDG_SESSION_TYPE": "wayland",
            **credentials.environment(uid)}


def verify_provider(env):
    bus = credentials.bus_peer()
    provider = credentials.provider_pid()
    try:
        if (not os.path.samefile(f"/proc/{bus}/exe", Tool.DBUS_DAEMON.value)
                or not os.path.samefile(f"/proc/{provider}/exe", Tool.KEYRING.value)):
            raise StateError("Unexpected private credential provider")
    except OSError:
        raise StateError("Private credential provider unavailable") from None
    credentials.configure_prompt(display.BOX_DISPLAY)
    if credentials.collection_status() == "UNAVAILABLE":
        raise StateError("Private credential provider unavailable")
    # secret-tool is libsecret's packaged native client. The random item has
    # no account data; a locked/missing default collection invokes the normal
    # GCR prompt. The password entered there never traverses this process.
    attrs = ("agy-box-cli-purpose", "browser-readiness", "probe", secrets.token_hex(16))
    stored = False
    try:
        result = subprocess.run([Tool.SECRET_TOOL.value, "store",
                                 "--label=AGY box local credential readiness", *attrs],
                                input=b"disposable-readiness-probe", stdout=subprocess.DEVNULL,
                                stderr=subprocess.PIPE, env=env, cwd="/", timeout=180, check=False)
        if result.returncode:
            raise StateError("Native credential initialization or unlock refused: "
                             + credentials.native_failure(result.stderr, result.returncode))
        stored = True
        credentials.verify_local(bus, provider)
        if credentials.settled_collection((bus, provider)) != "UNLOCKED":
            raise StateError("Persistent private collection did not become ready after native unlock")
    except subprocess.TimeoutExpired:
        raise StateError("Native credential prompt timed out") from None
    finally:
        if stored:
            result = subprocess.run([Tool.SECRET_TOOL.value, "clear", *attrs],
                                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL, env=env, cwd="/", timeout=10, check=False)
            if result.returncode:
                raise StateError("Could not remove disposable credential readiness item")
    return bus, provider


def _stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=8)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def trace_configuration(result):
    return {"startup_duration": TRACE_SECONDS, "result_file": str(result),
            "trace_config": {"record_mode": "record-until-full",
                             "included_categories": [TRACE_CATEGORY],
                             "excluded_categories": ["*"],
                             "histogram_names": [HISTOGRAM],
                             "trace_buffer_size_in_kb": 256}}


def _metric_sample(args):
    # Perfetto's legacy JSON export uses nested or dotted track-event args.
    # Require the exact native metric name/hash as well as an integer sample.
    if not isinstance(args, dict):
        return None
    data = args.get("chrome_histogram_sample", args)
    if not isinstance(data, dict):
        return None
    name = data.get("name", data.get("histogram_name", args.get("chrome_histogram_sample.name")))
    name_hash = data.get("name_hash", args.get("chrome_histogram_sample.name_hash"))
    sample = data.get("sample", args.get("chrome_histogram_sample.sample"))
    if name != HISTOGRAM:
        try:
            number = int(name_hash)
        except (ValueError, TypeError):
            return None
        if number != HISTOGRAM_HASH:
            return None
    if type(sample) is not int:
        raise StateError("Invalid Chromium secure-key trace sample")
    return sample


def histogram_success(trace):
    """Only Chromium's explicit provider-success enum certifies readiness."""
    if not isinstance(trace, dict) or not isinstance(trace.get("traceEvents"), list):
        raise StateError("Invalid Chromium secure-key trace")
    samples = []
    for event in trace["traceEvents"]:
        if (isinstance(event, dict) and event.get("name") == "HistogramSample"
                and TRACE_CATEGORY in str(event.get("cat", "")).split(",")):
            value = _metric_sample(event.get("args"))
            if value is not None:
                samples.append(value)
    if not samples:
        return False
    if any(value != 0 for value in samples):
        raise StateError("Chromium native secret-key provider reported failure; refusing fallback")
    return True


def _trace_ready(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        return False
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_size > TRACE_LIMIT or info.st_nlink != 1
                or stat.S_IMODE(info.st_mode) & 0o077):
            raise StateError("Unsafe Chromium secure-key trace")
        raw = stream.read(TRACE_LIMIT + 1)
    if len(raw) > TRACE_LIMIT:
        raise StateError("Chromium secure-key trace exceeded bounds")
    try:
        value = json.loads(raw)
    except (ValueError, UnicodeError):
        return False  # Native trace may still be completing its write.
    return histogram_success(value)


def _observe(process, provider, result):
    deadline = time.monotonic() + TRACE_SECONDS + 25
    check_at = time.monotonic() + 5
    verified = False
    while process.poll() is None:
        if time.monotonic() >= check_at:
            credentials.verify_local(*provider)
            credentials.require_unlocked()
            check_at = time.monotonic() + 5
        if not verified:
            if _trace_ready(result):
                credentials.verify_local(*provider)
                credentials.require_unlocked()
                result.unlink()
                verified = True
                print("Chromium: native libsecret backend confirmed.", flush=True)
            elif time.monotonic() >= deadline:
                raise StateError("Chromium did not confirm the native libsecret backend")
        time.sleep(0.25)
    if not verified:
        raise StateError(f"Chromium exited before confirming its secure backend (status {process.returncode})")
    return process.wait()


def _start_native(args, env, provider):
    # Exactly one non-secret metric, no debug endpoint, page access, URL
    # logging or automation flags. Native trace and config are transient in
    # the box's own mode-0700 runtime, and removed after checking.
    with tempfile.TemporaryDirectory(prefix="browser-keycheck-", dir=env["XDG_RUNTIME_DIR"]) as directory:
        config = Path(directory) / "config.json"
        result = Path(directory) / "metric.json"
        fd = os.open(config, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_CLOEXEC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(trace_configuration(result), stream)
        native = (args[0], "--trace-config-file=" + str(config),
                  "--trace-startup-format=json", *args[1:])
        # Native error output goes directly to the calling terminal, never
        # through a manager log or credential-aware parser.
        print("Chromium: checking native key provider; wait for confirmation before entering credentials.", flush=True)
        with subprocess.Popen(native, env=env, cwd=env["HOME"], stdin=subprocess.DEVNULL,
                              stdout=subprocess.DEVNULL, stderr=None,
                              close_fds=True, umask=0o077) as process:
            try:
                return _observe(process, provider, result)
            finally:
                _stop(process)


def launch(urls):
    env = environment()
    args = arguments(urls)
    # Private runtime is shared by this box's tabs. A second wrapper must
    # not let Chromium's singleton route into an unverified existing process.
    lock_path = Path(env["XDG_RUNTIME_DIR"]) / "chromium-launch.lock"
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600):
            raise StateError("Unsafe private Chromium launch lock")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise StateError("Chromium is already running in this box; use its existing window") from None
        display.verify_local()
        provider = verify_provider(env)
        return _start_native(args, env, provider)
    finally:
        os.close(fd)


def main():
    try:
        return launch(sys.argv[1:])
    except (StateError, ValueError, OSError, subprocess.TimeoutExpired, KeyboardInterrupt) as error:
        print("chromium: " + (str(error) if isinstance(error, StateError) else
                              "private browser launch failed or interrupted"), file=sys.stderr)
        return 3


if __name__ == "__main__":
    raise SystemExit(main())
