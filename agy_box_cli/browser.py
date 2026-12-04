"""Box-only Fedora Chromium launch with native libsecret and Wayland.

The manager never creates a Chromium profile or reads authentication
material. The only Secret Service write is a random disposable readiness
item; the native provider owns its collection creation/unlock prompt.
"""

import fcntl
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
         "--disable-gpu", "--enable-logging=stderr",
         "--vmodule=key_storage_linux=1,key_storage_libsecret=1,os_crypt_linux=1")
READY = b"OSCrypt using Libsecret as backend."
FAILURES = (b"OSCrypt did not initialize a backend",
            b"OSCrypt could not initialize a backend",
            b"OSCrypt tried Libsecret but couldn't initialise",
            b"Selected backend for OSCrypt: BASIC_TEXT",
            b"Selected backend for OSCrypt: KWALLET")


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


def _observe(process, provider):
    # Only known backend messages are classified; no raw Chromium stderr,
    # URLs, credentials or interactive content are echoed or retained.
    deadline = time.monotonic() + 40
    check_at = time.monotonic() + 5
    verified = False
    tail = b""
    with selectors.DefaultSelector() as selector:
        selector.register(process.stderr, selectors.EVENT_READ)
        while True:
            if not verified and time.monotonic() > deadline:
                raise StateError("Chromium did not confirm the native libsecret backend")
            if time.monotonic() >= check_at:
                credentials.verify_local(*provider)
                credentials.require_unlocked()
                check_at = time.monotonic() + 5
            events = selector.select(0.5)
            if events:
                chunk = os.read(process.stderr.fileno(), 8192)
                if not chunk:
                    break
                data = tail + chunk
                if any(marker in data for marker in FAILURES):
                    raise StateError("Chromium refused the native libsecret backend; stopped without accepting fallback")
                if not verified and READY in data:
                    verified = True
                    print("Chromium: native libsecret backend confirmed.", flush=True)
                tail = data[-128:]
            if not events and process.poll() is not None:
                break
    code = process.wait(timeout=10)
    if not verified:
        raise StateError("Chromium exited before confirming its secure backend")
    return code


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
        with subprocess.Popen(args, env=env, cwd=env["HOME"], stdin=subprocess.DEVNULL,
                              stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, close_fds=True,
                              umask=0o077) as process:
            try:
                return _observe(process, provider)
            finally:
                _stop(process)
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
