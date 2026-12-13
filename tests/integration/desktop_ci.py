"""P09: native virtual KWin session, nested Weston, Konsole and Chromium.

The virtual display is a disposable operator desktop in an enforcing Fedora
guest. Only the test operator may use KWin's fake-input protocol, through a
test-only desktop permission; production permission checks remain enabled.
"""
import base64
from contextlib import closing
import hashlib
import inspect
import os
from pathlib import Path
import pwd
import re
import runpy
import shutil
import signal
import socket
import stat
import sqlite3
import subprocess
import sys
import tempfile
import time
import threading
from unittest.mock import patch

from agy_box_cli import activation, clipboard, credentials, desktop, display, execution, management, runtime
from agy_box_cli.config import SUBID_COUNT

PORT = 16661
COOKIE = "agy_ci"
CLI = "/usr/bin/agy-box-cli"
INPUT = "/usr/local/bin/agy-ci-fake-input"
BIND_PROBE = "/usr/local/bin/agy-ci-wayland-bind-probe"
CAPTURE_PROBE = "/usr/local/bin/agy-ci-wayland-capture-probe"
GUEST_OUTPUT = "agy-ci-headless-output"


def check(ok, message):
    if not ok:
        raise AssertionError(message)


def wait_for(predicate, message, timeout=30):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(0.2)
    raise AssertionError(message)


def terminate(proc):
    if proc is not None and proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


def stop_observed(box):
    # Disposable fixture only: classify the exact native process without
    # dumping arguments, paths, credentials, environment or memory.
    original = execution.verify_processes
    seen = set()
    def observe(*args, **kwargs):
        try:
            return original(*args, **kwargs)
        except execution.UnmanagedProcessError as error:
            key = (error.pid, error.exit_state)
            if key not in seen and len(seen) < 12:
                seen.add(key)
                proc = Path("/proc") / str(error.pid)
                try:
                    name = (proc / "comm").read_text().strip()
                    known = {"chromium-browser", "chromium", "chrome_crashpad", "systemd-coredum",
                             "gnome-keyring-d", "dbus-daemon", "gcr-prompter", "python3", "bash",
                             "wl-copy", "wl-paste"}
                    category = name if name in known else "OTHER"
                    group = execution._proc_group(error.pid)
                    place = ("BOX" if group.startswith(execution.cgroup(box.id) + "/")
                             else "COREDUMP" if group.startswith("/system.slice/systemd-coredump@")
                             else "USER" if group.startswith("/user.slice/") else "OTHER")
                    if group.endswith(" (deleted)"):
                        place += "_DELETED"
                except (OSError, ValueError):
                    category, place = "GONE_OR_UNAVAILABLE", "UNKNOWN"
                try:
                    local = os.path.samefile(proc / "ns/net", "/run/netns/agy-box-cli-" + box.id)
                    network = "BOX" if local else "OTHER"
                except OSError:
                    network = "UNAVAILABLE"
                print("Native stop residual:", error.exit_state, category, place, network, flush=True)
            raise
    with patch.object(execution, "verify_processes", side_effect=observe):
        return management.stop(box.id)


def reaping_regression(box):
    # Create an actual reserved-UID zombie under this disposable root
    # test parent. Strict ownership refuses it. Stop may observe its native
    # exit/reap, but must never signal it or accept a still-existing process.
    pid = os.fork()
    if pid == 0:
        try:
            os.setgroups([])
            os.setgid(box.gid)
            os.setuid(box.uid)
            os._exit(0)
        except BaseException:
            os._exit(1)
    proc = Path("/proc") / str(pid)
    ready = threading.Event()
    thread = None
    original = execution._process_exit_state
    try:
        info = os.waitid(os.P_PID, pid, os.WEXITED | os.WNOWAIT)
        check(info.si_status == 0 and original(proc) == "EXITING", "Native zombie fixture failed")
        try:
            execution.verify_processes(box, [])
        except execution.UnmanagedProcessError as error:
            check(error.pid == pid and error.exit_state == "EXITING", "Wrong residual process")
        else:
            raise AssertionError("Strict verification accepted an unreaped reserved UID")
        def observe(entry):
            state = original(entry)
            if entry == proc and state == "EXITING":
                ready.set()
            return state
        def reap():
            ready.wait(timeout=5)
            os.waitpid(pid, 0)
        thread = threading.Thread(target=reap)
        thread.start()
        with patch.object(execution, "_process_exit_state", side_effect=observe):
            management.stop(box.id)
        check(ready.is_set() and not proc.exists(), "Stop did not observe actual process reaping")
        print("PASS: real reserved-UID zombie refused by strict check; stop waits for actual reap", flush=True)
    finally:
        if thread is not None:
            ready.set()
            thread.join(timeout=10)
        else:
            os.waitpid(pid, 0)


def process_arguments(raw):
    # Chromium's SetProcessTitleFromCommandLine replaces argv with one
    # space-delimited title (including renderer role and native switches).
    # Our fixture flags/URLs contain no spaces; support both procfs forms.
    return raw.replace(b"\0", b" ").split()


def actual_processes(box, name):
    """Observe actual processes from the initial namespace, not shell reports."""
    found = []
    prefix = execution.cgroup(box.id) + "/"
    for proc in Path("/proc").iterdir():
        if not proc.name.isdecimal():
            continue
        try:
            group = execution._proc_group(proc.name)
            if not group.startswith(prefix):
                continue
            status = (proc / "status").read_text()
            uids = [int(value) for value in next(line.split()[1:] for line in
                    status.splitlines() if line.startswith("Uid:"))]
            if not all(uid == box.uid or box.subuid <= uid < box.subuid + SUBID_COUNT
                       for uid in uids[:2]):
                continue
            args = process_arguments((proc / "cmdline").read_bytes())
            if not args or name.encode() not in args[0]:
                continue
            found.append((proc, args))
        except (FileNotFoundError, ProcessLookupError, PermissionError, StopIteration):
            pass
    return found


def runtime_file(box, name):
    return Path(runtime.path(box)) / "run/user" / str(box.uid) / name


def native_sandbox(box):
    namespace = os.stat("/run/netns/" + activation._runtime(box.id).link.namespace).st_ino
    rows = actual_processes(box, "chromium")
    main = [p for p, args in rows if b"--password-store=gnome-libsecret" in args
            and not any(arg.startswith(b"--type=") for arg in args)]
    renderers = [(p, args) for p, args in rows if b"--type=renderer" in args]
    if not main or not renderers:
        return False
    for p, args in rows:
        check(b"--no-sandbox" not in args, "Native Chromium sandbox disabled")
    try:
        # Match the actual installed executable across browser and zygote
        # children, not just a string in a process title.
        binaries = {(p / "exe").stat().st_ino for p in main}
        for p in main:
            fields = dict(line.split(":", 1) for line in (p / "status").read_text().splitlines() if ":" in line)
            check(fields["Uid"].split()[:2] == [str(box.uid), str(box.uid)],
                  "Native browser main process has wrong UID")
            check((p / "ns/net").stat().st_ino == namespace,
                  "Browser process outside box namespace")
        for p, _ in renderers:
            check((p / "exe").stat().st_ino in binaries,
                  "Renderer executable differs from native browser")
            fields = dict(line.split(":", 1) for line in (p / "status").read_text().splitlines() if ":" in line)
            check(fields["Seccomp"].strip() == "2" and fields["NoNewPrivs"].strip() == "1",
                  "Chromium renderer lacks native seccomp sandbox")
        observe = runpy.run_path(str(Path(__file__).with_name("audit_ci.py")))["observe_domain"]
        observe("chromium-browser", main[0].name)
        observe("chromium-renderer", renderers[0][0].name)
    except (FileNotFoundError, ProcessLookupError):
        return False  # Transient native renderer exit; repeat observation.
    return True


def operator_session(cfg):
    user = pwd.getpwnam(cfg.operator)
    root = Path("/run/user") / str(user.pw_uid)
    root.mkdir(mode=0o700, exist_ok=True)
    os.chown(root, user.pw_uid, user.pw_gid)
    root.chmod(0o700)
    env = {"HOME": user.pw_dir, "USER": user.pw_name, "LOGNAME": user.pw_name,
           "PATH": "/usr/local/bin:/usr/bin:/usr/sbin", "LANG": "C.UTF-8",
           "XDG_RUNTIME_DIR": str(root), "WAYLAND_DISPLAY": "wayland-0",
           "XDG_SESSION_TYPE": "wayland", "QT_QPA_PLATFORM": "wayland",
           "DBUS_SESSION_BUS_ADDRESS": "unix:path=" + str(root / "bus"),
           "LIBGL_ALWAYS_SOFTWARE": "1"}
    who = dict(user=user.pw_uid, group=user.pw_gid, extra_groups=[cfg.project_gid],
               env=env, cwd=user.pw_dir)
    return user, root, who


def start_guest_output(user, root, who):
    """Provide a native Wayland output for KWin in the disposable VM."""
    endpoint = root / GUEST_OUTPUT
    check(not os.path.lexists(endpoint), "Unexpected existing guest output socket")
    log_path = root / "guest-output-ci.log"
    with log_path.open("wb") as log:
        proc = subprocess.Popen([display.WESTON, "--backend=headless", "--renderer=pixman",
                                 "--shell=kiosk-shell.so", "--no-config", "--socket=" + GUEST_OUTPUT,
                                 "--width=1440", "--height=1000", "--idle-time=0"],
                                stdin=subprocess.DEVNULL, stdout=log, stderr=log, **who)
    try:
        wait_for(lambda: endpoint.is_socket() or proc.poll() is not None, "Guest output socket unavailable")
        check(proc.poll() is None and endpoint.is_socket(), "Headless Weston output exited")
        peer, uid, _ = display._peer(str(endpoint))
        check(peer == proc.pid and uid == user.pw_uid, "Unexpected native guest output peer")
        return proc
    except BaseException:
        print(log_path.read_text(errors="replace")[-3000:], flush=True)
        terminate(proc)
        raise


def start_kwin(user, root, who, *, wrapped=True, windowed=False):
    # Normal Plasma launches the socket-owning wrapper. Keep a direct
    # native session check as well; neither test substitutes a fake server.
    backend = "--wayland-display=" + GUEST_OUTPUT if windowed else "--virtual"
    argv = [display.KWIN_WRAPPER if wrapped else display.KWIN, backend,
            "--width", "1440", "--height", "1000", "--no-lockscreen", "--no-global-shortcuts"]
    if not wrapped:
        argv += ["--socket", "wayland-0"]
    log = open(root / "kwin-ci.log", "wb")
    try:
        proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=log, stderr=log, **who)
    finally:
        log.close()
    try:
        parent = wait_for(lambda: display.parent_session(user), "KWin did not create its actual Wayland socket", 45)
        peer, uid, _ = display._peer(str(root / parent.name))
        check(peer == proc.pid and uid == user.pw_uid, "Unexpected native listening peer")
        if wrapped:
            check(os.path.samefile(f"/proc/{peer}/exe", display.KWIN_WRAPPER)
                  and parent.pid != peer and os.path.samefile(f"/proc/{parent.pid}/exe", display.KWIN),
                  "Wrapper did not hand off the listener to the real KWin child")
            print("PASS: native Plasma wrapper socket peer resolved to actual KWin compositor", flush=True)
        else:
            check(parent.pid == proc.pid and parent.name == "wayland-0",
                  "Unexpected direct compositor peer or requested socket")
            print("PASS: direct native KWin listener remains supported", flush=True)
        # KWin's native wrapper chooses the socket ordinal. Give clients
        # the name only after the actual listener and compositor are verified.
        who["env"]["WAYLAND_DISPLAY"] = parent.name
        runpy.run_path(str(Path(__file__).with_name("audit_ci.py")))["observe_domain"]("kwin", parent.pid)
        return proc, parent
    except BaseException:
        print((root / "kwin-ci.log").read_text(errors="replace")[-4000:], flush=True)
        terminate(proc)
        raise


def setup_input(root):
    # System desktop metadata authorizes precisely this disposable operator
    # executable, not the box UID, not Waypipe and not ordinary clients.
    sources = Path(__file__).parent
    cflags = subprocess.check_output(["pkg-config", "--cflags", "--libs", "wayland-client"], text=True).split()
    for executable, source in ((INPUT, "desktop_input.c"), (BIND_PROBE, "desktop_bind.c"),
                               (CAPTURE_PROBE, "desktop_capture.c")):
        subprocess.run(["gcc", "-O2", "-Wall", "-Wextra", "-Werror", "-o", executable,
                        str(sources / source), *cflags], check=True, timeout=30)
        os.chmod(executable, 0o755)
    entry = Path("/usr/share/applications/agy-ci-fake-input.desktop")
    entry.write_text("[Desktop Entry]\nType=Application\nName=AGY CI input\nExec=" + INPUT +
                     "\nNoDisplay=true\nX-KDE-Wayland-Interfaces=org_kde_kwin_fake_input\n")
    return entry


def send_input(who, commands):
    result = subprocess.run([INPUT], input=commands.encode(), capture_output=True,
                            timeout=25, **who)
    check(result.returncode == 0, "KWin refused authorized test input: " + str(result.returncode))


def verify_direct(root, who):
    # Test the maintained direct helper against the installed KWin. Do not
    # relax the host protocol permissions if that combination is unsuitable.
    out = subprocess.run([display.INFO], capture_output=True, timeout=10, **who)
    check(out.returncode == 0, "Native KWin info probe failed")
    raw = out.stdout.decode(errors="replace")
    check("wp_security_context_manager_v1" in raw, "Installed KWin security-context capability missing")
    print("PASS: native KWin advertises security-context protocol", flush=True)
    endpoint = str(root / "waypipe-ci.sock")
    client = subprocess.Popen(["/usr/bin/waypipe", "--no-gpu", "--secctx",
                               "org.agybox.CI", "-s", endpoint, "client"],
                              stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                              stderr=subprocess.PIPE, **who)
    try:
        wait_for(lambda: Path(endpoint).exists() or client.poll() is not None,
                 "Waypipe restricted client never became ready", 15)
        result = subprocess.run(["/usr/bin/waypipe", "--no-gpu", "-s", endpoint,
                                 "server", "--", display.INFO], capture_output=True,
                                timeout=25, **who)
        if result.returncode:
            print("Direct Waypipe security-context attempt unavailable; use native nested Weston:",
                  result.stderr.decode(errors="replace")[-500:], flush=True)
            return
        names = set(re.findall(r"(?m)^\s*interface: '([A-Za-z0-9_]+)',",
                               result.stdout.decode(errors="replace")))
        check("wl_compositor" in names, "Waypipe did not establish a real compositor connection")
        sensitive = display.sensitive_globals(names)
        check(sensitive, "Direct helper passed restriction probe; reassess nested fallback")
        print("Direct KWin/Waypipe not suitable: exposed", ", ".join(sensitive), flush=True)
    finally:
        terminate(client)


def shell_count(box):
    return sum(info["ActiveState"] == "active" and name.startswith("agy-box-cli-shell-")
               for name, info in execution.units(box))


def native_konsole(cfg, box, user, who):
    entry = Path(user.pw_dir) / ".local/share/applications" / (desktop.PREFIX + box.id + ".desktop")
    subprocess.run(["desktop-file-validate", str(entry)], check=True, timeout=10, **who)
    # Execute exact generated Desktop Entry through GLib's native launcher.
    log = open(Path(who["env"]["XDG_RUNTIME_DIR"]) / "konsole-ci.log", "wb")
    try:
        proc = subprocess.Popen(["gio", "launch", str(entry)], stdout=log, stderr=log,
                                stdin=subprocess.DEVNULL, **who)
    finally:
        log.close()

    def bus(*args):
        return subprocess.run(["busctl", "--address=" + who["env"]["DBUS_SESSION_BUS_ADDRESS"],
                               "--no-pager", *args], capture_output=True, text=True,
                              timeout=8, **who)

    def actions():
        result = bus("list")
        for line in result.stdout.splitlines():
            cols = line.split()
            if not cols or not cols[0].startswith("org.kde.konsole"):
                continue
            service = cols[0]
            paths = bus("--list", "tree", service)
            for path in paths.stdout.splitlines():
                path = path.strip()
                if not path.startswith("/"):
                    continue
                methods = bus("introspect", service, path, "org.kde.KMainWindow")
                if "activateAction" in methods.stdout:
                    return service, path
        return None

    try:
        wait_for(lambda: shell_count(box) == 1, "Native XDG Konsole launch did not create authorized shell", 50)
        service, path = wait_for(actions, "Native Konsole QAction interface missing", 20)
        def action(name):
            result = bus("call", service, path, "org.kde.KMainWindow", "activateAction", "s", name)
            check(result.returncode == 0 and result.stdout.strip() == "b true",
                  "Native Konsole action refused: " + name)
        action("clone-tab")
        wait_for(lambda: shell_count(box) == 2, "Native Clone Tab did not start second box shell", 40)
        action("new-tab")
        time.sleep(3)
        check(shell_count(box) == 2, "Ordinary New Tab inherited the box profile")
        # Independent actual process check for a Konsole-created operator shell.
        host_shell = False
        for p in Path("/proc").iterdir():
            if not p.name.isdecimal():
                continue
            try:
                if p.stat().st_uid != user.pw_uid:
                    continue
                exe = os.readlink(p / "exe")
                if not exe.endswith("/bash"):
                    continue
                pp = int(next(l.split()[1] for l in (p / "status").read_text().splitlines() if l.startswith("PPid:")))
                if "konsole" in os.readlink(f"/proc/{pp}/exe"):
                    host_shell = True
                    break
            except (OSError, StopIteration, ValueError):
                continue
        check(host_shell, "Ordinary New Tab did not start distinguishable operator shell")
        print("PASS: native XDG launch, Konsole Clone Tab and ordinary operator New Tab", flush=True)
    except BaseException:
        print((Path(who["env"]["XDG_RUNTIME_DIR"]) / "konsole-ci.log").read_text(errors="replace")[-2000:], flush=True)
        raise
    finally:
        terminate(proc)


def verify_nested_permissions(session, user, who):
    # Exercise actual native authorization as the box UID, not just the
    # compositor's socket ownership or an operator-side registry listing.
    x, y, width, height, _, _ = focus_panel(session.box, user, who)
    driver = subprocess.Popen([INPUT], stdin=subprocess.PIPE, stderr=subprocess.PIPE, **who)
    try:
        driver.stdin.write(f"move {int(x + width / 2)} {int(y + height / 2)}\n".encode())
        driver.stdin.flush()
        verify_nested_protocols(session)
    finally:
        driver.stdin.close()
        try:
            driver.wait(timeout=5)
        except subprocess.TimeoutExpired:
            terminate(driver)
        driver.stderr.close()


FRAME_ANIMATION = """
from PyQt6.QtCore import QTimer
from PyQt6.QtWidgets import QApplication, QLabel

application = QApplication([])
label = QLabel()
label.resize(360, 180)
label.show()
frames = 0

def repaint():
    global frames
    if not label.windowHandle().isExposed():
        return
    if frames == 0:
        print('EXPOSED', flush=True)
    frames += 1
    label.setText(str(frames))

timer = QTimer()
timer.timeout.connect(repaint)
timer.start(40)
application.exec()
"""


def rendered_frames(trace):
    pending = set()
    done = 0
    requests = 0
    for line in os.pread(trace.fileno(), 2 * 1024 * 1024, 0).splitlines():
        frame = re.search(rb"wl_surface[@#][0-9]+[.]frame[(]new id wl_callback[@#]([0-9]+)[)]", line)
        reply = re.search(rb"wl_callback[@#]([0-9]+)[.]done[(]", line)
        if frame:
            pending.add(frame[1])
            requests += 1
        if reply and reply[1] in pending:
            pending.remove(reply[1])
            done += 1
    return requests, done


def observe_parent_frames(who, label):
    """Distinguish parent frame delivery from a nested-output stall."""
    client = dict(who, env=dict(who["env"], WAYLAND_DEBUG="client"))
    with tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as trace:
        proc = subprocess.Popen([sys.executable, "-I", "-c", FRAME_ANIMATION], stdin=subprocess.DEVNULL,
                                stdout=output, stderr=trace, **client)
        try:
            deadline = time.monotonic() + 6
            while proc.poll() is None and rendered_frames(trace)[1] < 2 and time.monotonic() < deadline:
                time.sleep(0.1)
            requested, done = rendered_frames(trace)
            exposed = b"EXPOSED" in os.pread(output.fileno(), 128, 0).splitlines()
            print(f"KWin {label} frame observation exposed={exposed} requested={requested} completed={done}",
                  flush=True)
            check(exposed and done >= 2, "Native KWin did not complete frames on the guest output")
        finally:
            terminate(proc)


def verify_nested_protocols(session):
    # Weston applies capture authorization while servicing the renderer.
    # Observe actual frame callbacks from an animated nested surface.
    session.run(f"""
import os, re, select, subprocess, sys, tempfile, time
from pathlib import Path
from agy_box_cli import display

{inspect.getsource(rendered_frames)}

names = display.verify_local()
for name in ('weston_desktop_shell', 'zwp_input_method_v1'):
    result = subprocess.run(['/usr/local/bin/agy-ci-wayland-bind-probe', name],
                            capture_output=True, timeout=8)
    expected = b'DENIED' if name in names else b'ABSENT'
    assert result.returncode == 0 and result.stdout.strip() == expected, (
        'Privileged nested protocol was not denied: ' + name)
if 'weston_capture_v1' in names:
    with tempfile.TemporaryDirectory() as directory, tempfile.TemporaryFile() as trace:
        client = subprocess.Popen([sys.executable, '-I', '-c', {FRAME_ANIMATION!r}],
                                  stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                  stderr=trace, env=dict(os.environ, QT_QPA_PLATFORM='wayland', WAYLAND_DEBUG='client'))
        try:
            assert select.select([client.stdout], [], [], 8)[0] and client.stdout.readline().strip() == b'EXPOSED', (
                'Native nested capture-control surface was not exposed')
            deadline = time.monotonic() + 5
            while rendered_frames(trace)[1] < 2 and time.monotonic() < deadline:
                time.sleep(0.1)
            requested, initial = rendered_frames(trace)
            assert initial >= 2, ('Weston did not complete native frame callbacks for the exposed surface. '
                                  'Requested ' + str(requested) + ', completed ' + str(initial))
            try:
                result = subprocess.run([{CAPTURE_PROBE!r}], cwd=directory, capture_output=True, timeout=10)
            except subprocess.TimeoutExpired:
                raise AssertionError('Native capture did not respond during ' +
                                     str(rendered_frames(trace)[1] - initial) + ' completed native frames') from None
        finally:
            client.terminate()
            client.communicate(timeout=5)
        assert result.returncode == 0 and result.stdout.strip() == b'DENIED BUFFER_UNCHANGED', (
            'Native capture denial and unchanged buffer not verified: ' + result.stderr.decode(errors='replace'))
        assert not list(Path(directory).iterdir()), 'Unauthorized screenshot was written'
""")
    print("PASS: actual nested Wayland registry and native privileged bind/capture refusal", flush=True)


def native_clipboard(session, box, who):
    # Use ordinary Wayland data-device clients, not a privileged global or
    # parent clipboard bridge. Both clients connect to this exact Weston.
    local = dict(who)
    local["env"] = dict(who["env"], WAYLAND_DISPLAY=display.path(box.id)+"/"+display.SOCKET)
    sample = "AGY-P09-clipboard-" + box.id
    source = subprocess.Popen(["wl-copy", "--foreground", sample],
                              stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, **local)
    try:
        time.sleep(0.7)
        session.run(f"""
import subprocess
value=subprocess.check_output(['wl-paste','--no-newline'],timeout=8).decode()
assert value == {sample!r}, 'Native clipboard transfer failed'
""")
    finally:
        terminate(source)
    print("PASS: native clipboard from operator-side nested display to box client", flush=True)


def display_children(box, user):
    info = display._info(box, user)
    pid = int(info["MainPID"])
    check(pid > 0 and display._configured(pid), "Unmanaged default Weston configuration")
    group = "/system.slice/" + display.unit(box.id)
    children = set()
    for proc in Path("/proc").iterdir():
        if not proc.name.isdecimal():
            continue
        try:
            if (proc / "cgroup").read_text().strip() == "0::" + group:
                executable = Path(os.readlink(proc / "exe")).name
                children.add(executable)
                if executable == "weston-desktop-shell":
                    env = dict(item.split(b"=", 1) for item in
                               (proc / "environ").read_bytes().split(b"\0") if b"=" in item)
                    check(env.get(b"AGY_BOX_ID") == box.id.encode()
                          and env.get(b"WESTON_CONFIG_FILE") == display.WESTON_CONFIG.encode(),
                          "Native panel did not inherit exact managed service/config identity")
        except OSError:
            continue
    check("weston-desktop-shell" in children, "Native managed Weston panel absent")
    check(not {"weston-keyboard", "weston-terminal"} & children,
          "Default on-screen keyboard or unmanaged terminal started")
    terminal = Path(f"/proc/{pid}/root/usr/bin/weston-terminal")
    if Path("/usr/bin/weston-terminal").is_file():
        check(not os.path.samefile(terminal, "/usr/bin/weston-terminal"),
              "Default host terminal executable was not masked")
    mounts = Path(f"/proc/{pid}/mountinfo").read_text().splitlines()
    check(any(row.split()[4] == "/tmp" and row.split(" - ", 1)[1].startswith("tmpfs ")
              for row in mounts)
          and not os.path.samefile(f"/proc/{pid}/root/tmp", "/tmp"),
          "Native wl-copy hardcoded /tmp is not a private memory-backed mount")
    scratch = Path("/run") / display.clipboard_directory(box.id)
    info = scratch.lstat()
    check(info.st_uid == user.pw_uid and stat.S_IMODE(info.st_mode) == 0o700,
          "Clipboard scratch storage not private")
    return pid


def focus_window(pid, user, who):
    # Test-only KWin script sends a uniquely tagged, non-mutating
    # NameHasOwner query on the disposable private session bus.
    # Observe the actual native message instead of relying on Qt log
    # routing, category filters or a console output format.
    root = Path(who["env"]["XDG_RUNTIME_DIR"])
    nonce = str(time.monotonic_ns())
    marker = "org.agy.CI.m" + nonce + "."
    script = root / ("agy-ci-clipboard-" + nonce + ".js")
    script.write_text(
        "const windows = workspace.windowList();\n"
        "let matches = [];\n"
        "for (let i=0; i<windows.length; ++i) if (Number(windows[i].pid) == " + str(pid) + ") matches.push(windows[i]);\n"
        "function report(s) { callDBus('org.freedesktop.DBus', '/org/freedesktop/DBus', "
        "'org.freedesktop.DBus', 'NameHasOwner', '" + marker + "' + s); }\n"
        "if (matches.length != 1) report(matches.length ? 'ambiguous' : 'missing');\n"
        "else {\n"
        "  const w = matches[0]; workspace.activeWindow = w;\n"
        "  const g = [w.x,w.y,w.width,w.height,w.active?1:0,w.fullScreen?1:0];\n"
        "  report('g' + g.map(v => String(v).replace(/-/g,'m').replace(/\\./g,'d')).join('_'));\n"
        "}\n")
    os.chown(script, user.pw_uid, user.pw_gid)
    script.chmod(0o600)
    address = "--address=" + who["env"]["DBUS_SESSION_BUS_ADDRESS"]
    def bus(*args):
        return subprocess.run(["busctl", address, "--no-pager", "call", "org.kde.KWin", *args],
                              capture_output=True, timeout=15, **who)
    name = "agy-ci-clipboard-" + str(pid) + "-" + nonce
    output = tempfile.TemporaryFile()
    monitor = subprocess.Popen(
        ["/usr/bin/stdbuf", "-oL", "-eL", "/usr/bin/busctl", address, "--no-pager",
         "--match=type='method_call',interface='org.freedesktop.DBus',member='NameHasOwner'",
         "monitor"], stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT, **who)
    loaded = False
    def observed():
        check(monitor.poll() is None, "Disposable native session bus monitor stopped")
        return os.pread(output.fileno(), 1024 * 1024, 0).decode(errors="replace")
    def geometry():
        data = observed()
        check(marker + "missing" not in data, "Requested native window PID not present")
        check(marker + "ambiguous" not in data, "Requested native window PID is ambiguous")
        match = re.search(re.escape(marker) + r"g(m?\d+(?:d\d+)?(?:_m?\d+(?:d\d+)?){5})", data)
        return tuple(float(value.replace("m", "-").replace("d", "."))
                     for value in match[1].split("_")) if match else None
    try:
        wait_for(lambda: "Monitoring bus message stream" in observed(),
                 "Native session bus monitor did not become ready", 8)
        load = bus("/Scripting", "org.kde.kwin.Scripting", "loadScript", "ss", str(script), name)
        check(load.returncode == 0 and re.fullmatch(rb"i [0-9]+\n", load.stdout),
              "Native KWin test window control unavailable")
        loaded = True
        ident = load.stdout.split()[1].decode()
        result = bus("/Scripting/Script" + ident, "org.kde.kwin.Script", "run")
        check(result.returncode == 0, "Native KWin test script failed")
        g = wait_for(geometry, "KWin did not report actual native window geometry over D-Bus", 8)
        check(g[2] > 0 and g[3] > 0 and g[4] == 1, "Requested native window not focused")
        return g
    finally:
        if loaded:
            bus("/Scripting", "org.kde.kwin.Scripting", "unloadScript", "s", name)
        terminate(monitor)
        output.close()
        script.unlink(missing_ok=True)


def focus_panel(box, user, who):
    return focus_window(display_children(box, user), user, who)


def native_fullscreen(box, user, who, *, enabled):
    g = focus_panel(box, user, who)
    if bool(g[5]) != enabled:
        # Weston backend requires an entered pointer/output. Move the
        # actual parent seat into the intended outer window and give its
        # surface native click focus before sending Ctrl+Alt+F.
        x = max(1, min(1438, int(g[0] + g[2] / 2)))
        y = max(1, min(998, int(g[1] + g[3] / 2)))
        send_input(who, f"click {x} {y}\nkey 29 1\nkey 56 1\ntap 33\nkey 56 0\nkey 29 0\n")
        time.sleep(1)
        g = focus_panel(box, user, who)
    check(bool(g[5]) == enabled, "Native Weston fullscreen binding did not change actual window state")
    if enabled:
        check(g[:4] == (0, 0, 1440, 1000), "Native Weston fullscreen geometry differs")
        print("PASS: native fullscreen state and actual window geometry verified", flush=True)


def click_transfer(box, who, direction, x):
    status = Path("/run") / display.clipboard_directory(box.id) / clipboard.RESULT
    status.unlink(missing_ok=True)
    send_input(who, f"click {x} 15\n")
    def finished():
        try:
            result = status.read_text().strip()
        except FileNotFoundError:
            return None
        return result if result in {direction + " " + value for value in clipboard.RESULTS
                                    if value != "START"} else None
    result = wait_for(finished, "Actual panel click did not complete managed clipboard action " + direction, 25)
    check(result == direction + " OK", "Native clipboard action result: " + result)
    check(stat.S_IMODE(status.stat().st_mode) == 0o600, "Clipboard result not private")
    print("PASS: real panel activation and native action", result, flush=True)


def cross_clipboard(a, b, sa, sb, user, who):
    # Both displays are live. The actual operator clicks the packaged
    # Weston's two clipboard controls, via authorized disposable test input.
    # No clipboard bytes traverse Python production code or a host socket
    # made visible to the box.
    host_sample = "system → box\nsynthetic clipboard text\n"
    box_sample = "box → system\nsynthetic return text\n"
    other_sample = "other box remains private"
    def set_selection(session, sample):
        session.run(f"""
import subprocess
subprocess.run(['/usr/bin/wl-copy','--type','text/plain;charset=utf-8'],
               input={sample.encode()!r},check=True,timeout=10)
""")
    def check_selection(session, sample):
        session.run(f"""
import subprocess
data = subprocess.check_output(['/usr/bin/wl-paste','--type','text','--no-newline'],timeout=10)
assert data == {sample.encode()!r}, 'Native clipboard text differs'
""")
    parent = display.parent_session(user)
    check(parent is not None, "Actual parent desktop unavailable")
    probe = subprocess.run([sys.executable, "-I", "-c", (
        "import os; from agy_box_cli import display\n"
        "try: match = os.path.samefile('/proc/" + str(parent.pid) + "/exe', display.KWIN)\n"
        "except PermissionError: print('PROTECTED')\n"
        "else: print('VERIFIED' if match else 'MISMATCH')\n")],
        capture_output=True, timeout=5, **who)
    check(probe.returncode == 0 and probe.stdout.strip() in (b"PROTECTED", b"VERIFIED"),
          "Unexpected unprivileged parent executable probe")
    print("Native KWin executable visibility as ordinary operator:", probe.stdout.decode().strip(), flush=True)
    focus_panel(b, user, who)
    set_selection(sb, other_sample)
    # Use an independent ordinary native Qt editor for both host directions.
    # Fedora 43's wl-clipboard 2.2.1 cannot use KWin ext-data-control and
    # a popup-focus fallback may fail on an otherwise working desktop.
    editor = f"""
from PyQt6.QtWidgets import QApplication, QPlainTextEdit
from PyQt6.QtGui import QKeySequence
from PyQt6.QtCore import QTimer
app = QApplication([])
class Editor(QPlainTextEdit):
    def keyPressEvent(self, event):
        super().keyPressEvent(event)
        if event.matches(QKeySequence.StandardKey.Copy):
            print("COPIED" if app.clipboard().text() == {host_sample!r} else "COPY_REFUSED", flush=True)
        if event.matches(QKeySequence.StandardKey.Paste):
            print("PASTED" if self.toPlainText() == {box_sample!r} else "PASTE_REFUSED", flush=True)
window = Editor()
window.setWindowTitle("AGY CI native clipboard")
window.setPlainText({host_sample!r})
window.resize(600, 400)
window.show()
QTimer.singleShot(800, lambda: print("READY", flush=True))
app.exec()
"""
    output = tempfile.TemporaryFile()
    source = subprocess.Popen([sys.executable, "-I", "-c", editor],
                              stdin=subprocess.DEVNULL, stdout=output,
                              stderr=subprocess.DEVNULL, **who)
    def host_event(expected):
        lines = os.pread(output.fileno(), 4096, 0).splitlines()
        check(source.poll() is None and b"COPY_REFUSED" not in lines
              and b"PASTE_REFUSED" not in lines, "Independent native Qt clipboard refused exact text")
        return expected in lines
    fullscreen = False
    try:
        wait_for(lambda: host_event(b"READY"), "Native Qt editor failed to start", 15)
        focus_window(source.pid, user, who)
        send_input(who, "key 29 1\ntap 30\ntap 46\nkey 29 0\n")
        wait_for(lambda: host_event(b"COPIED"), "Native host editor did not copy exact text", 10)
        print("PASS: native Qt editor copied exact synthetic host text", flush=True)
        native_fullscreen(a, user, who, enabled=True)
        fullscreen = True
        # Native desktop-shell panel is 32px tall, first button width
        # 37px, second 32px. Coordinates refer to the real full-screen
        # outer surface, not the inner box application's geometry.
        click_transfer(a, who, "from-system", 18)
        check_selection(sa, host_sample)
        focus_panel(b, user, who)
        check_selection(sb, other_sample)
        focus_panel(a, user, who)
        set_selection(sa, box_sample)
        focus_panel(a, user, who)
        click_transfer(a, who, "to-system", 53)
        focus_window(source.pid, user, who)
        send_input(who, "key 29 1\ntap 30\ntap 47\nkey 29 0\n")
        wait_for(lambda: host_event(b"PASTED"), "Native host editor did not paste exact box text", 10)
        focus_panel(b, user, who)
        check_selection(sb, other_sample)
        # An application running under the box UID cannot invoke the bridge
        # or read the operator's private scratch directory, even with its ID.
        sa.run(f"""
import os, subprocess
from pathlib import Path
assert not Path('/run/{display.clipboard_directory(a.id)}').exists()
result = subprocess.run(['/usr/bin/python3','-I','-m','agy_box_cli.clipboard','to-system'],
                        env=dict(os.environ,AGY_BOX_ID={a.id!r}),capture_output=True,timeout=8)
assert result.returncode == 3 and not result.stdout
assert not os.access("/usr/libexec/agy-box-cli/host-clipboard", os.X_OK)
""")
        print("PASS: actual panel clicks transfer multiline UTF-8 both ways; second box unchanged; box helper invocation refused", flush=True)
    finally:
        terminate(source)
        output.close()
        if fullscreen:
            native_fullscreen(a, user, who, enabled=False)


SERVER = r"""
import http.server, os
from http.cookies import SimpleCookie
from pathlib import Path
root = Path(os.environ["XDG_RUNTIME_DIR"])
value = os.environ["USER"]
class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args): pass
    def do_GET(self):
        if self.path == "/set":
            self.send_response(200)
            self.send_header("Set-Cookie", "agy_ci="+value+"; Max-Age=86400; Path=/; SameSite=Lax")
        elif self.path == "/read":
            (root/"received-cookie").write_text(self.headers.get("Cookie",""))
            self.send_response(200)
        elif self.path == "/confirm-cookie":
            cookie = SimpleCookie(self.headers.get("Cookie", "")).get("agy_ci")
            (root/("cookie-accepted" if cookie and cookie.value == value else "cookie-refused")).touch()
            self.send_response(200)
            self.end_headers()
            return
        elif self.path in ("/exit-observed", "/exit-failed"):
            (root/self.path[1:]).touch()
            self.send_response(200)
            self.end_headers()
            return
        elif self.path.startswith("/webdriver-"):
            (root/"webdriver-status").write_text(self.path.removeprefix("/webdriver-"))
            self.send_response(200)
            self.end_headers()
            return
        else:
            self.send_response(200)
        self.send_header("Content-Type","text/html")
        self.end_headers()
        confirm = "fetch('/confirm-cookie',{cache:'no-store'});" if self.path == "/set" else ""
        self.wfile.write(("<title>AGY native preview</title>"+value+
                          "<script>"+confirm+"fetch('/webdriver-'+navigator.webdriver);"
                          "fetch('https://ipv4.am.i.mullvad.net/json',{mode:'no-cors'})"
                          ".then(()=>fetch('/exit-observed')).catch(()=>fetch('/exit-failed'))</script>").encode())
        if self.path == "/set": (root/"preview-set").touch()
http.server.ThreadingHTTPServer(("127.0.0.1",16661), Handler).serve_forever()
"""


def launch_browser(session, box, page, operator_uid, parent_socket):
    start = """
import os
import subprocess
import sys
subprocess.run(['agy', '--ci-credential-ready', 'one argument'], check=True, timeout=195)
os.execvp('chromium', ('chromium', sys.argv[1]))
"""
    session.run(f"""
import os, subprocess, sys
from pathlib import Path
from agy_box_cli import display
assert display.verify_local()
root = Path(os.environ['XDG_RUNTIME_DIR'])
assert not Path('/run/user/{operator_uid}/bus').exists()
assert not Path('/run/user/{operator_uid}/wayland-0').exists()
assert not (Path('/run/user/{operator_uid}') / {parent_socket!r}).exists()
assert not (Path('/run/user/{operator_uid}') / {GUEST_OUTPUT!r}).exists()
assert not Path('/tmp/.X11-unix').exists()
assert not Path('/run/agy-box-cli-displays').exists()
assert not Path.home().joinpath('.gemini').exists()
server = subprocess.Popen([sys.executable,'-I','-c',{SERVER!r}],stdin=subprocess.DEVNULL,
    stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True)
with (root/'browser-ci.log').open('wb') as log:
    p=subprocess.Popen([sys.executable,'-I','-c',{start!r},'http://127.0.0.1:{PORT}/{page}'],stdin=subprocess.DEVNULL,
        stdout=log,stderr=log,start_new_session=True)
(root/'browser-ci.pid').write_text(str(p.pid))
""")
    # Distinct keyring passwords were established by the previous P07 fixture.
    prompt = wait_for(lambda: actual_processes(box, "gcr-prompter"),
                      "Managed AGY did not start the native GCR unlock prompt", 35)
    check(prompt, "Native GCR prompt missing")
    observe = runpy.run_path(str(Path(__file__).with_name("audit_ci.py")))["observe_domain"]
    observe("gcr-prompter", prompt[0][0].name)
    info = display._info(box, pwd.getpwuid(operator_uid))
    check(info is not None and info["ActiveState"] == "active"
          and os.path.samefile(f"/proc/{info['MainPID']}/exe", display.WESTON),
          "Actual nested display process not observable")
    observe("weston", info["MainPID"])
    return hashlib.sha256(b"P07-disposable-unlock:" + box.account.encode()).hexdigest()


def browser_diagnostics(box, log):
    """Report only fixed native failure categories, source locations and state."""
    if log.exists():
        for line in log.read_text(errors="replace").splitlines()[-100:]:
            if line.startswith(("Chromium: checking native key provider;", "Chromium: native libsecret backend confirmed.",
                                "chromium: Chromium exited before confirming its secure backend (status ")):
                if re.fullmatch(r"chromium: Chromium exited before confirming its secure backend \(status -?\d+\)", line):
                    print(line, flush=True)
                elif line.startswith("Chromium:"):
                    print(line, flush=True)
            match = re.search(r"(?:ERROR|FATAL|WARNING):(?:[\w./-]+/)?([\w.-]+\.(?:cc|c|h)):(\d+)\]", line)
            if match:
                print("Native Chromium source:", match.group(1), match.group(2), flush=True)
            for needle, label in (
                ("profile appears to be in use", "profile-in-use"),
                ("processsingleton", "singleton"),
                ("singletonlock", "singleton-lock"),
                ("permission denied", "permission-denied"),
                ("operation not permitted", "operation-not-permitted"),
                ("sandbox", "sandbox"),
                ("failed to connect to wayland", "wayland-connection"),
                ("ozone_platform", "ozone-platform"),
                ("no space left", "filesystem-full"),
                ("read-only file system", "filesystem-read-only"),
                ("failed to move to new namespace", "namespace"),
                ("fatal", "fatal"),
            ):
                if needle in line.lower():
                    print("Native Chromium diagnostic:", label, flush=True)
    profile = Path(box.home) / ".config/chromium"
    lock = profile / "SingletonLock"
    if lock.is_symlink():
        target = os.readlink(lock)
        hostname, _, pid = target.rpartition("-")
        print("Native singleton state:",
              "same-host" if hostname == socket.gethostname() else "other-host",
              "pid-exists" if pid.isdecimal() and Path("/proc", pid).exists() else "pid-absent",
              flush=True)
    else:
        print("Native singleton state: absent" if not lock.exists() else "unexpected-type", flush=True)
    # AVC diagnostics are metadata only; never print paths or audit arguments.
    audit = subprocess.run(["journalctl", "-k", "-b", "--no-pager", "-g", "avc:.*denied", "-n", "30"],
                           capture_output=True, text=True, timeout=10)
    for line in audit.stdout.splitlines():
        fields = re.findall(r'\b(?:scontext|tcontext|tclass)=[\w:.,-]+', line)
        permission = re.search(r'avc:\s+denied\s+\{([\w ]+)\}', line)
        if permission and fields:
            print("SELinux denial:", permission.group(1).strip(), *fields, flush=True)


def finish_browser(box, password, who, page):
    time.sleep(1)
    send_input(who, "hex " + password + "\ntap 28\n")
    log = runtime_file(box, "browser-ci.log")
    try:
        wait_for(lambda: log.exists() and "native libsecret backend confirmed" in log.read_text(errors="replace"),
                 "Chromium secure backend did not confirm", 55)
        marker = "preview-set" if page == "set" else "received-cookie"
        wait_for(lambda: runtime_file(box, marker).exists(), "Actual Chromium loopback preview failed", 25)
        wait_for(lambda: native_sandbox(box), "Native Chromium renderer sandbox not observable", 25)
        wait_for(lambda: runtime_file(box, "webdriver-status").exists(), "Normal browser page script not observed", 15)
        check(runtime_file(box, "webdriver-status").read_text() == "false",
              "Normal browser reported automation-controlled mode")
        if page == "read":
            check(COOKIE + "=" + box.account in runtime_file(box, marker).read_text(),
                  "Chromium did not decrypt and return its persisted cookie")
        else:
            accepted = runtime_file(box, "cookie-accepted")
            refused = runtime_file(box, "cookie-refused")
            wait_for(lambda: accepted.exists() or refused.exists(),
                     "Chromium did not acknowledge the preview cookie", 15)
            check(accepted.exists() and not refused.exists(), "Chromium did not return the issued preview cookie")
    except BaseException:
        browser_diagnostics(box, log)
        raise
    print("PASS: actual GCR prompt, private libsecret backend, Chromium sandbox and loopback", page, flush=True)


def verify_browser_exit(box, directory, source, before):
    wait_for(lambda: runtime_file(box, "exit-observed").exists()
             or runtime_file(box, "exit-failed").exists(),
             "Native Chromium did not complete its authenticated exit request", 30)
    check(not runtime_file(box, "exit-failed").exists(), "Browser TLS/exit request failed")
    rows = (directory / "https-observed").read_text().splitlines()[before:]
    check(any(row.split()[0] == source for row in rows),
          "Independent peer did not observe Chromium on its assigned exit")
    check(all(row.split()[0] == source for row in rows),
          "Unexpected source in independent Chromium exit observations")
    print("PASS: native Chromium authenticated HTTPS through its assigned synthetic exit", flush=True)


def cookie_files(database):
    states = {}
    for suffix in ("", "-wal", "-journal"):
        try:
            info = Path(str(database) + suffix).stat()
        except FileNotFoundError:
            continue
        states[suffix] = (info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
    return states


def read_cookie_snapshot(database):
    """Keep the live fixture out of the browser's SQLite locking protocol."""
    initial = cookie_files(database)
    if "" not in initial or initial.get("-journal", (0, 0))[1]:
        return "missing-or-writing", []
    with tempfile.TemporaryDirectory(prefix="agy-cookie-check-") as directory:
        snapshot = Path(directory) / "Cookies"
        try:
            for suffix in ("", "-wal"):
                if suffix in initial:
                    shutil.copyfile(str(database) + suffix, str(snapshot) + suffix)
        except FileNotFoundError:
            return "changed", []
        if initial != cookie_files(database):
            return "changed", []
        try:
            with closing(sqlite3.connect(snapshot)) as db:
                data = db.execute("SELECT value,encrypted_value FROM cookies WHERE name=?",
                                  (COOKIE,)).fetchall()
        except sqlite3.DatabaseError as error:
            if str(error) not in ("no such table: cookies", "database disk image is malformed",
                                  "file is not a database"):
                raise
            return "unreadable", []
        return ("found" if data else "absent"), data


def check_cookie_storage(box, diagnostics=None):
    profile = Path(box.home) / ".config/chromium"
    found = False
    for relative in ("Default/Network/Cookies", "Default/Cookies"):
        state, rows = read_cookie_snapshot(profile / relative)
        if diagnostics is not None:
            diagnostics[relative] = state
        for value, encrypted in rows:
            check(not value and encrypted and box.account.encode() not in encrypted,
                  "Synthetic cookie not encrypted at rest")
            found = True
    return found


def exercise(cfg, a, b, Session, check_shell, sessions, fixture, directory):
    check(os.environ.get("AGY_BOX_DESKTOP_CI") == "1", "Desktop fixture guard")
    user, root, who = operator_session(cfg)
    bus = kwin = output = None
    permission = setup_input(root)
    try:
        bus = subprocess.Popen(["/usr/bin/dbus-daemon", "--session", "--nofork", "--nopidfile",
                                "--address=" + who["env"]["DBUS_SESSION_BUS_ADDRESS"]],
                               stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, **who)
        wait_for(lambda: (root / "bus").exists(), "Operator bus failed")
        output = start_guest_output(user, root, who)
        kwin, _ = start_kwin(user, root, who, wrapped=False, windowed=True)
        observe_parent_frames(who, "direct")
        terminate(kwin)
        kwin = None
        wait_for(lambda: display.parent_session(user) is None, "Direct KWin session survived")
        kwin, parent = start_kwin(user, root, who, windowed=True)
        observe_parent_frames(who, "wrapped")
        subprocess.run(["kbuildsycoca6", "--noincremental"], check=True, capture_output=True, timeout=30, **who)
        verify_direct(root, who)
        native_konsole(cfg, a, user, who)
        sa = Session(a,cfg)
        sessions.append(sa)
        check_shell(sa,cfg,fixture.EXIT_C,fixture.TARGET,fixture.PORT)
        verify_nested_permissions(sa, user, who)
        native_clipboard(sa,a,who)
        before = len((directory / "https-observed").read_text().splitlines())
        password = launch_browser(sa, a, "set", user.pw_uid, parent.name)
        finish_browser(a,password,who,"set")
        verify_browser_exit(a, directory, fixture.EXIT_C, before)
        # The second box gets its own compositor, normal profile and exact
        # same loopback port. A's browser/server remain running.
        sb = Session(b,cfg)
        sessions.append(sb)
        check_shell(sb,cfg,fixture.EXIT_B,fixture.TARGET,fixture.PORT)
        verify_nested_permissions(sb, user, who)
        native_clipboard(sb,b,who)
        cross_clipboard(a,b,sa,sb,user,who)
        # Cross-display cleanup restores A's windowed mode and focuses A.
        # The next real keyboard input must target B's native unlock prompt.
        focus_panel(b, user, who)
        before = len((directory / "https-observed").read_text().splitlines())
        password = launch_browser(sb, b, "set", user.pw_uid, parent.name)
        finish_browser(b,password,who,"set")
        verify_browser_exit(b, directory, fixture.EXIT_B, before)
        check(native_sandbox(a) and native_sandbox(b), "Concurrent native browsers not isolated")
        display_children(a, user)
        display_children(b, user)
        print("PASS: real browser text input and native GCR prompts without default on-screen keyboard or unmanaged terminal", flush=True)
        with socket.socket() as host:
            host.settimeout(1)
            check(host.connect_ex(("127.0.0.1",PORT)) != 0, "Box preview exposed host port")
        for box, other in ((a,b),(b,a)):
            with open(Path(runtime.path(box)) / "run/user" / str(box.uid) / "browser-ci.pid") as f:
                pid = int(f.read())
            check(execution.cgroup(box.id) in Path(f"/proc/{pid}/cgroup").read_text(),
                  "Browser launcher outside owned workload")
            check(display.path(box.id) != display.path(other.id), "Shared display directory")
        print("PASS: concurrent native browsers on identical private loopback port; no host forwarding", flush=True)
        # Allow Chromium's own asynchronous cookie store to commit naturally;
        # do not change its database or force persistence with a debug API.
        for index, box in enumerate((a, b), 1):
            observed = {}
            try:
                wait_for(lambda: check_cookie_storage(box, observed), "Native encrypted cookie never committed", 45)
            except BaseException:
                print("Synthetic browser cookie observation", index, observed, flush=True)
                browser_diagnostics(box, runtime_file(box, "browser-ci.log"))
                raise
        print("PASS: both native browsers returned the issued cookie and committed encrypted data before Stop",
              flush=True)
        credential_fixture = runpy.run_path(str(Path(__file__).with_name("credential_ci.py")))
        stop_fixture = runpy.run_path(str(Path(__file__).with_name("execution_ci.py")))
        peer_pids = credential_fixture["actual_pids"](b)
        peer_display = display._info(b, user)["MainPID"]
        peer_socket = Path(display.path(b.id)) / display.SOCKET
        peer_socket_identity = (peer_socket.stat().st_dev, peer_socket.stat().st_ino)
        peer_clipboard = b"second isolated desktop clipboard remains in place"
        focus_panel(b, user, who)
        sb.run(credential_fixture["code"](f"""
store()
lookup()
subprocess.run(['/usr/bin/wl-copy','--type','text/plain;charset=utf-8'],
               input={peer_clipboard!r},check=True,timeout=10)
"""))
        first_units = stop_fixture["shell_units"](a)
        check(stop_observed(a) == "GRACEFUL", "Native browser workload on A did not stop gracefully")
        stop_fixture["check_graceful_stop"](first_units)
        check(credential_fixture["actual_pids"](b) == peer_pids and display._info(b, user)["MainPID"] == peer_display
              and (peer_socket.stat().st_dev, peer_socket.stat().st_ino) == peer_socket_identity,
              "Stopping A changed B's credential or display resources")
        check_shell(sb, cfg, fixture.EXIT_B, fixture.TARGET, fixture.PORT)
        sb.run(credential_fixture["code"](f"""
lookup()
assert subprocess.check_output(['/usr/bin/wl-paste','--type','text','--no-newline'],
                               timeout=10) == {peer_clipboard!r}
"""))
        second_units = stop_fixture["shell_units"](b)
        check(stop_observed(b) == "GRACEFUL", "Native browser workload on B did not stop gracefully")
        stop_fixture["check_graceful_stop"](second_units)
        print("PASS: native desktop Stop preserved peer clipboard, credentials, display and assigned exit", flush=True)
        reaping_regression(a)
        check(check_cookie_storage(a) and check_cookie_storage(b),
              "Native encrypted cookies missing after stop")
        check(not Path(display.path(a.id)).exists() and not Path(display.path(b.id)).exists(),
              "Owned display resource leaked after stop")
        check(all(not (Path("/run") / display.clipboard_directory(box.id)).exists() for box in (a, b)),
              "Clipboard private runtime leaked after stop")
        # Real compositor restart through the native Plasma wrapper. The
        # wrapper keeps its listener and pathname inode; the actual KWin
        # child must change so stale display identity is not reused.
        os.kill(kwin.pid, signal.SIGHUP)
        def replacement_parent():
            current = display.parent_session(user)
            return current if current is not None and current.pid != parent.pid else None
        replacement = wait_for(replacement_parent, "Wrapped KWin did not restart", 60)
        check((replacement.name, replacement.device, replacement.inode) ==
              (parent.name, parent.device, parent.inode)
              and display._peer(str(root / replacement.name))[0] == kwin.pid,
              "Wrapper listener did not survive native compositor restart")
        print("PASS: actual KWin child restart detected despite unchanged wrapper and socket inode", flush=True)
        sa2 = Session(a,cfg)
        sessions.append(sa2)
        password = launch_browser(sa2, a, "read", user.pw_uid, replacement.name)
        finish_browser(a,password,who,"read")
        management.stop(a.id)
        print("PASS: fresh native compositor and persistent Chromium cookie decryption after stop/reopen", flush=True)
        marker = Path("/var/lib/agy-box-cli-ci-desktop-reboot")
        with marker.open("x", encoding="ascii") as out:
            os.fchmod(out.fileno(), 0o600)
            out.write(Path("/proc/sys/kernel/random/boot_id").read_text().strip() + "\n" + a.id + "\n" + socket.gethostname() + "\n")
            out.flush()
            os.fsync(out.fileno())
    finally:
        for box in (a,b):
            management.stop(box.id)
        terminate(kwin)
        terminate(output)
        terminate(bus)
        permission.unlink(missing_ok=True)
        Path(INPUT).unlink(missing_ok=True)
        Path(BIND_PROBE).unlink(missing_ok=True)

def reboot():
    """Continue the same installed candidate and persisted cookie after a real reboot."""
    check(os.environ.get("AGY_BOX_DESKTOP_CI") == "1" and os.geteuid() == 0,
          "Disposable desktop guest only")
    marker = Path("/var/lib/agy-box-cli-ci-desktop-reboot")
    prior_boot, box_id, prior_hostname = marker.read_text().splitlines()
    check(socket.gethostname() == prior_hostname,
          "Disposable guest changed its static host identity across reboot")
    print("PASS: persistent guest hostname unchanged across actual reboot", flush=True)
    check(Path("/proc/sys/kernel/random/boot_id").read_text().strip() != prior_boot,
          "Guest kernel boot ID did not change")
    cfg = management.load_config()
    box = management.load_box(box_id)
    check(not Path(display.path(box.id)).exists(), "Display unexpectedly persisted across reboot")
    check(check_cookie_storage(box), "Native encrypted cookie missing after reboot")
    import runpy
    import tempfile
    from types import SimpleNamespace
    fixture = SimpleNamespace(**runpy.run_path(str(Path(__file__).with_name("network_ci.py"))))
    Session = runpy.run_path(str(Path(__file__).with_name("execution_ci.py")))["Session"]
    user, root, who = operator_session(cfg)
    bus = kwin = session = server = output = None
    permission = setup_input(root)
    with tempfile.TemporaryDirectory(prefix="agy-desktop-reboot-") as tmp:
        directory = Path(tmp)
        anchor = command = None
        try:
            anchor, command = fixture.fixture_tls(directory)
            fixture.configure_peer(directory)
            server = subprocess.Popen([fixture.IP, "netns", "exec", fixture.PEER, sys.executable, "-I",
                                       str(Path(__file__).with_name("network_fixture.py")), tmp],
                                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            wait_for(lambda: (directory / "ready").exists(), "Reboot synthetic peer failed")
            bus = subprocess.Popen(["/usr/bin/dbus-daemon", "--session", "--nofork", "--nopidfile",
                                    "--address=" + who["env"]["DBUS_SESSION_BUS_ADDRESS"]],
                                   stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL, **who)
            wait_for(lambda: (root / "bus").exists(), "Reboot operator bus failed")
            output = start_guest_output(user, root, who)
            kwin, parent = start_kwin(user, root, who, windowed=True)
            observe_parent_frames(who, "wrapped after reboot")
            subprocess.run(["kbuildsycoca6", "--noincremental"], check=True, capture_output=True,
                           timeout=30, **who)
            session = Session(box, cfg)
            before = len((directory / "https-observed").read_text().splitlines())
            browser_diagnostics(box, runtime_file(box, "browser-ci.log"))
            password = launch_browser(session, box, "read", user.pw_uid, parent.name)
            finish_browser(box, password, who, "read")
            verify_browser_exit(box, directory, fixture.EXIT_C, before)
            print("PASS: actual guest reboot, native keyring unlock and Chromium cookie decryption", flush=True)
            marker.unlink()
        finally:
            management.stop(box.id)
            if session is not None:
                session.close()
            terminate(kwin)
            terminate(output)
            terminate(bus)
            terminate(server)
            permission.unlink(missing_ok=True)
            Path(INPUT).unlink(missing_ok=True)
            Path(BIND_PROBE).unlink(missing_ok=True)
            if anchor is not None:
                anchor.unlink()
                fixture.cmd(command)
            if fixture.OUTER in fixture.gateway._links():
                fixture.ipcmd("link", "delete", fixture.OUTER)
            if os.path.lexists("/run/netns/" + fixture.PEER):
                fixture.ipcmd("netns", "delete", fixture.PEER)


if __name__ == "__main__":
    check(sys.argv[1:] == ["--reboot"], "Only the desktop reboot continuation is executable")
    reboot()
