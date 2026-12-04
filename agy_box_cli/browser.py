"""Box-only Fedora Chromium launch with native libsecret and Wayland.

The manager never creates a Chromium profile or reads authentication
material. The only Secret Service write is a random disposable readiness
item; the native provider owns its collection creation/unlock prompt.
"""

import fcntl
import json
import os
from pathlib import Path
import pwd
import secrets
import selectors
import stat
import subprocess
import sys
import time
from urllib.parse import urlsplit

from . import credentials, display
from .config import validate_box_id
from .native import Tool
from .state import StateError

BIN = "/usr/bin/chromium-browser"
WRAPPER_DIR = "/usr/libexec/agy-box-cli/bin"
FLAGS = ("--ozone-platform=wayland", "--password-store=gnome-libsecret",
         "--disable-gpu", "--remote-debugging-pipe")
# Chromium 158 FreedesktopSecretKeyProvider::FinalizeSuccess records enum 0.
# The private anonymous pipe is owned only by the box launcher and Chromium.
# Never use a debug TCP listener, inspect pages, or request credential data.
HISTOGRAM = "OSCrypt.FreedesktopSecretKeyProvider.InitStatus"
EXEC_NATIVE = ("import os,sys; "
               "a,b=int(sys.argv[1]),int(sys.argv[2]); "
               "os.dup2(a,3,inheritable=True); os.dup2(b,4,inheritable=True); "
               "os.execv(sys.argv[3],sys.argv[3:])")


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
        if url.scheme not in ("http", "https") or not url.hostname or url.username or url.password:
            raise StateError("Chromium accepts only optional HTTP(S) URLs; use the browser for login")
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
                                stderr=subprocess.DEVNULL, env=env, cwd="/", timeout=180, check=False)
        if result.returncode:
            raise StateError("Native credential initialization or unlock refused")
        stored = True
        credentials.verify_local(bus, provider)
        credentials.require_unlocked()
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


def histogram_success(value):
    """Only Chromium's explicit provider-success enum certifies readiness."""
    if not isinstance(value, dict) or value.get("name") != HISTOGRAM:
        raise StateError("Chromium secure-key metric unavailable")
    count = value.get("count")
    buckets = value.get("buckets")
    if type(count) is not int or count < 0 or not isinstance(buckets, list):
        raise StateError("Invalid Chromium secure-key metric")
    if count == 0:
        return False
    if (len(buckets) != 1 or buckets[0].get("low") != 0
            or buckets[0].get("high") != 1 or buckets[0].get("count") != count
            or value.get("sum") != 0):
        raise StateError("Chromium native secret-key provider reported failure; refusing fallback")
    return True


def _observe(process, provider, request, response):
    """Query only one native UMA histogram over Chromium's private pipe."""
    deadline = time.monotonic() + 40
    check_at = time.monotonic() + 5
    pending = b""
    ident = 0
    verified = False
    os.set_blocking(response, False)
    with selectors.DefaultSelector() as selector:
        selector.register(response, selectors.EVENT_READ)
        while process.poll() is None:
            if time.monotonic() >= check_at:
                credentials.verify_local(*provider)
                credentials.require_unlocked()
                check_at = time.monotonic() + 5
            if verified:
                # The native pipe's EOF closes Chromium. Retain the private
                # endpoints until exit but issue no other debugging requests.
                time.sleep(0.25)
                continue
            if time.monotonic() >= deadline:
                raise StateError("Chromium did not confirm the native libsecret backend")
            ident += 1
            query = {"id": ident, "method": "Browser.getHistogram",
                     "params": {"name": HISTOGRAM, "delta": False}}
            os.write(request, json.dumps(query, separators=(",", ":")).encode() + b"\0")
            next_query = min(deadline, time.monotonic() + 2)
            answered = False
            while time.monotonic() < next_query and process.poll() is None:
                events = selector.select(max(0, next_query - time.monotonic()))
                if not events:
                    break
                data = os.read(response, 4096)
                if not data:
                    raise StateError("Chromium secure-key metric pipe closed")
                pending += data
                if len(pending) > 65536:
                    raise StateError("Chromium secure-key metric exceeded bounds")
                while b"\0" in pending:
                    raw, pending = pending.split(b"\0", 1)
                    try:
                        reply = json.loads(raw)
                    except (ValueError, UnicodeError):
                        raise StateError("Invalid Chromium secure-key metric response") from None
                    if not isinstance(reply, dict) or reply.get("id") != ident:
                        continue
                    answered = True
                    # An unknown histogram is normal until key initialization.
                    if "error" in reply:
                        break
                    if histogram_success(reply.get("result", {}).get("histogram")):
                        credentials.verify_local(*provider)
                        credentials.require_unlocked()
                        verified = True
                        print("Chromium: native libsecret backend confirmed.", flush=True)
                    break
                if answered:
                    break
            if not verified:
                time.sleep(0.3)
    if not verified:
        raise StateError("Chromium exited before confirming its secure backend")
    return process.wait()


def _start_native(args, env, provider):
    # Chromium's native DevTools pipe uses fds 3 and 4. A same-UID fixed
    # exec shim receives exactly the two child endpoints; no port, socket
    # path, external service, or root-controlled browser session is created.
    child_read, parent_write = os.pipe()
    parent_read, child_write = os.pipe()
    process = None
    try:
        try:
            process = subprocess.Popen(
                [sys.executable, "-I", "-c", EXEC_NATIVE,
                 str(child_read), str(child_write), *args],
                env=env, cwd=env["HOME"], stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                pass_fds=(child_read, child_write), close_fds=True, umask=0o077)
        finally:
            os.close(child_read)
            os.close(child_write)
        return _observe(process, provider, parent_write, parent_read)
    finally:
        try:
            if process is not None:
                _stop(process)
        finally:
            os.close(parent_write)
            os.close(parent_read)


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
