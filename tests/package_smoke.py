"""Installed RPM checks on a disposable Fedora userspace or booted guest only."""

import json
import os
import pty
import select
import time
from pathlib import Path
import stat
import subprocess
import sys
import tempfile

from agy_box_cli.config import Config, load_config
from agy_box_cli.state import atomic_write, mutation_lock, open_trusted_directory

CLI = "/usr/bin/agy-box-cli"
CONFIG = Path("/etc/agy-box-cli/config.toml")


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def private_directory(path):
    info = Path(path).lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == info.st_gid == 0
            and stat.S_IMODE(info.st_mode) == 0o700, f"Unsafe package directory: {path}")


def main():
    require(os.environ.get("AGY_BOX_CI") == "1" and os.geteuid() == 0,
            "Only run in a disposable CI environment as root")
    require(sys.flags.isolated, "Use isolated Python for installed-package checks")
    commit = sys.argv[1]
    require(len(sys.argv) == 4, "Expected commit, RPM release and Fedora version")
    release_number, fedora = sys.argv[2:]
    require((fedora == "43" and release_number in ("1", "2", "3", "4", "5", "6"))
            or (fedora == "44" and release_number == "7")
            or (fedora in ("43", "44") and release_number == "8"), "Invalid expected RPM release")
    require(len(commit) == 40 and all(c in "0123456789abcdef" for c in commit),
            "Invalid candidate commit")
    release = subprocess.check_output(
        ["/usr/bin/rpm", "-q", "--qf", "%{RELEASE}", "agy-box-cli"], text=True
    )
    require(release == f"{release_number}.{commit}.fc{fedora}", "Installed RPM does not match candidate commit")
    subprocess.run(["/usr/bin/rpm", "-V", "agy-box-cli"], check=True)
    if int(release_number) >= 4:
        requires = subprocess.check_output(
            ["/usr/bin/rpm", "-q", "--requires", "agy-box-cli"], text=True).splitlines()
        require("libsecret(x86-64) >= 0.21.8.2" in requires, "Missing corrected native credential library dependency")
        version = subprocess.check_output(
            ["/usr/bin/rpm", "-q", "--qf", "%{VERSION}", "libsecret.x86_64"], text=True)
        require(tuple(int(part) for part in version.split(".")) >= (0, 21, 8, 2),
                "Installed native libsecret predates the GnuTLS fix")
        print("Installed native libsecret:", version, flush=True)
        print("PASS: installed RPM requires and resolves the corrected Fedora libsecret", flush=True)
    if int(release_number) >= 5:
        requires = subprocess.check_output(
            ["/usr/bin/rpm", "-q", "--requires", "agy-box-cli"], text=True).splitlines()
        require("python3-dbus" in requires, "Missing native D-Bus metadata binding")
        subprocess.run(["/usr/bin/python3", "-I", "-c", "from dbus.bus import BusConnection"], check=True)
        print("PASS: installed native D-Bus metadata binding", flush=True)
        arch = subprocess.check_output(
            ["/usr/bin/rpm", "-q", "--qf", "%{ARCH}", "agy-box-cli"], text=True)
        require(arch == "x86_64", "Candidate does not contain its native host client")
        helper = Path("/usr/libexec/agy-box-cli/host-clipboard")
        info = helper.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_uid == info.st_gid == 0
                and stat.S_IMODE(info.st_mode) == 0o755, "Unsafe native host client")
        with helper.open("rb") as stream:
            header = stream.read(20)
        require(header[:6] == b"\x7fELF\x02\x01" and header[18:20] == b"\x3e\x00",
                "Host client is not native x86_64 ELF")
        denied = subprocess.run([str(helper), "read", "3"], user=65534, group=65534,
                                extra_groups=[], capture_output=True, timeout=5)
        require(denied.returncode == 3 and not denied.stdout,
                "Host client accepted a process outside the display service")
        for path in ("/usr/libexec/agy-box-cli/weston.ini",
                     "/usr/libexec/agy-box-cli/clipboard-from-system.png",
                     "/usr/libexec/agy-box-cli/clipboard-to-system.png"):
            info = Path(path).lstat()
            require(stat.S_ISREG(info.st_mode) and info.st_uid == info.st_gid == 0
                    and stat.S_IMODE(info.st_mode) == 0o644, "Unsafe installed display resource")
        for path in ("/usr/bin/wl-copy", "/usr/bin/wl-paste", "/usr/bin/kdialog"):
            require(os.access(path, os.X_OK), "Missing packaged clipboard prerequisite")
        for path in (Path("/usr/libexec/agy-box-cli/shell.bashrc"),
                     *(Path("/usr/lib/systemd/system") / f"agy-box-cli-{kind}-.service.d/90-agy-workload-stop.conf"
                       for kind in ("shell", "auth", "inspect", "transfer", "diagnostic", "keyring", "bus"))):
            info = path.lstat()
            require(stat.S_ISREG(info.st_mode) and info.st_uid == info.st_gid == 0
                    and stat.S_IMODE(info.st_mode) == 0o644, "Unsafe installed Stop configuration")
    for path in ("/etc/agy-box-cli", "/etc/agy-box-cli/boxes",
                 "/var/lib/agy-box-cli", "/run/agy-box-cli"):
        private_directory(path)

    root_info = Path("/").stat()
    print(f"System root: uid={root_info.st_uid} gid={root_info.st_gid} "
          f"mode={stat.S_IMODE(root_info.st_mode):04o}")
    # Exercise the actual DAC boundary with no privileged supplementary groups.
    root_access = subprocess.run(
        ["/usr/bin/python3", "-I", "-c",
         "import os; assert not os.access('/', os.W_OK)"],
        user=65534, group=65534, extra_groups=[], capture_output=True, timeout=10,
    )
    require(root_access.returncode == 0, "Unprivileged identity could write to system root")

    entry = Path(CLI)
    info = entry.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid == info.st_gid == 0
            and stat.S_IMODE(info.st_mode) == 0o755, "Unsafe installed entry point")
    require(entry.read_bytes().splitlines()[0] == b"#!/usr/bin/python3 -I",
            "Installed entry point lost interpreter isolation")
    require(not CONFIG.exists() and not CONFIG.is_symlink(),
            "Refusing to overwrite existing configuration")
    if int(release_number) >= 6:
        require(os.access("/usr/libexec/agy-box-cli/bin/agy", os.X_OK), "Managed AGY launcher missing")
    if int(release_number) >= 3:
        # The installed CLI must handle pristine state without a config, and
        # refuse ordinary users before reading any protected setup data.
        result = subprocess.run([CLI, "setup-status"], capture_output=True, timeout=15)
        require(result.returncode == 0,
                "Pristine installed setup-status failed (exit=" + str(result.returncode) + ")")
        status = json.loads(result.stdout)
        require(status["initialized"] is False and status["boxes"] == []
                and status["wireguard"] == "missing" and status["operator"] is None,
                "Pristine setup state incorrect")
        result = subprocess.run([CLI, "setup-status", "--check"], capture_output=True, timeout=30)
        require(result.returncode == 3 and json.loads(result.stdout)["ready"] is False,
                "Uninitialized setup was reported ready")
        result = subprocess.run([CLI, "setup-status"], user=65534, group=65534,
                                extra_groups=[], capture_output=True, timeout=15)
        require(result.returncode == 3 and not result.stdout,
                "Unprivileged setup-status disclosed protected state")
        print("PASS: installed setup-status pristine state, readiness refusal and unprivileged denial")
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        root.chmod(0o755)
        fake = root / "agy_box_cli"
        fake.mkdir(mode=0o755)
        (fake / "__init__.py").write_text("raise RuntimeError('untrusted import')\n")
        env = {"PATH": temporary, "PYTHONPATH": temporary, "PYTHONHOME": temporary,
               "HOME": temporary, "LANG": "C.UTF-8"}
        for identity in ({}, {"user": 65534, "group": 65534, "extra_groups": []}):
            for args, code, marker in (
                ([], 3, "menu requires an interactive terminal"),
                (["--version"], 0, "agy-box-cli 0.1.0"),
                (["--help"], 0, "Manage persistent"),
                (["open", "synthetic"], 3, "no changes made"),
                (["delete", "synthetic"], 3, "no changes made"),
                (["open"], 2, "required"),
            ):
                proc = subprocess.run([CLI, *args], env=env, cwd=temporary,
                                      text=True, capture_output=True, timeout=10, **identity)
                require(proc.returncode == code and marker in proc.stdout + proc.stderr,
                        f"Unexpected installed CLI result for {args!r}")
            master, slave = pty.openpty()
            process = subprocess.Popen([CLI], stdin=slave, stdout=slave, stderr=slave,
                                       env=env, cwd=temporary, **identity)
            os.close(slave)
            try:
                output = b""
                os.write(master, b"?\n0\n")
                deadline = time.monotonic() + 10
                while time.monotonic() < deadline:
                    if select.select([master], [], [], 0.2)[0]:
                        try:
                            chunk = os.read(master, 8192)
                        except OSError:
                            break
                        if not chunk:
                            break
                        output += chunk
                    elif process.poll() is not None:
                        break
                require(process.wait(timeout=2) == 0 and b"AGY boxes" in output
                        and b"Manage persistent" in output, "Installed TTY menu/help failed")
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait()
                os.close(master)
        require(not CONFIG.exists(), "Incomplete operation created configuration")

    with mutation_lock(timeout=5):
        with open_trusted_directory("/etc/agy-box-cli") as directory:
            atomic_write(directory, "config.toml",
                         b'version = 1\noperator = "synthetic"\noperator_uid = 1000\nworkspace_root = "/srv/projects"\nproject_gid = 999\n')
        try:
            require(load_config() == Config("synthetic", 1000, "/srv/projects", 999),
                    "Installed configuration roundtrip failed")
            require(stat.S_IMODE(CONFIG.stat().st_mode) == 0o600 and CONFIG.stat().st_uid == 0,
                    "Unsafe canonical configuration permissions")
            child = subprocess.run(
                ["/usr/bin/python3", "-I", "-c",
                 "from agy_box_cli.config import load_config; load_config()"],
                user=65534, group=65534, extra_groups=[], capture_output=True, timeout=10,
            )
            require(child.returncode != 0 and b"PermissionError" in child.stderr,
                    "Unprivileged process accessed protected configuration")
        finally:
            CONFIG.unlink()
    lock = Path("/run/agy-box-cli/mutation.lock").stat()
    require(stat.S_ISREG(lock.st_mode) and lock.st_uid == 0
            and stat.S_IMODE(lock.st_mode) == 0o600, "Unsafe runtime lock")
    subprocess.run(["/usr/bin/rpm", "-V", "agy-box-cli"], check=True)
    print("PASS: installed RPM, protected configuration, lock, isolated CLI, fail-closed commands")


if __name__ == "__main__":
    main()
