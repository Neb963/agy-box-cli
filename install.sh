#!/bin/bash
""":"
set +x
exec /usr/bin/python3 -I "$0" "$@"
":"""
"""Run as the ordinary operator, using a qualification-gated local bundle.

The build embeds the RPM digest and source revision; the qualification job
alone supplies qualification.txt. The operator obtains this trusted script
and its companion files from the same official release/acceptance bundle.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import pwd
import re
import stat
import subprocess
import sys
import tempfile
import termios
import urllib.request

SOURCE = "@SOURCE_COMMIT@"
DIGEST = "@RPM_SHA256@"
RELEASE = "@RPM_RELEASE@"
FEDORA = "@FEDORA_TARGET@"
RUN = "@QUALIFICATION_RUN@"
ATTEMPT = "@QUALIFICATION_ATTEMPT@"
CI_EVIDENCE = "@CI_EVIDENCE@"
ROOT = Path(__file__).resolve().parent
LIMIT = 64 * 1024 * 1024
WG_LIMIT = 65536
RPM = "/usr/bin/rpm"
SUDO = "/usr/bin/sudo"
CLI = "/usr/bin/agy-box-cli"
DNF = "/usr/bin/dnf"
GOOGLE = "https://antigravity.google/cli/install.sh"
REPOSITORY = "Neb963/agy-box-cli"
ACCEPTANCE = "operator-acceptance-only"
SUPPORTED_FEDORA = ("43", "44")
RPM_GENERATION = "8"
ARCHIVE_REPOS = """[agy-fedora-archive]
name=Fedora 43 Everything archive
baseurl=https://archives.fedoraproject.org/pub/archive/fedora/linux/releases/43/Everything/x86_64/os/
enabled=1
gpgcheck=1
gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-fedora-43-x86_64
sslverify=1
skip_if_unavailable=0

[agy-fedora-updates-archive]
name=Fedora 43 final updates archive
baseurl=https://archives.fedoraproject.org/pub/archive/fedora/linux/updates/43/Everything/x86_64/
enabled=1
gpgcheck=1
gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-fedora-43-x86_64
sslverify=1
skip_if_unavailable=0
"""


def build_jobs(fedora):
    return {"Fast checks (F)", f"Fedora {fedora} RPM build and installed checks (U)"}


def ci_jobs(fedora):
    return build_jobs(fedora) | {"Real Linux identities, ACLs and sudo (L)",
                                 "Real Linux network, DNS and PTY execution (L)"}


def guest_suites(fedora):
    suites = ("coexistence", "desktop", "lifecycle", "upgrade", "network-updated", "setup",
              "setup-upgrade", "setup-upgrade-current")
    return suites + ("setup-upgrade-fedora44", "migration") if fedora == "44" else suites


def guest_jobs(fedora):
    return {f"Fedora {fedora} boot, installed RPM and selected enforcing suite (V) ({suite})"
            for suite in guest_suites(fedora)}


def suite_record(fedora):
    return "F,L,U,V(" + ",".join(guest_suites(fedora)) + ")"


# Shared by the unprivileged action planner and the privileged recheck.
UPGRADE_RULE = """
def upgrade_allowed(current_release, current_arch, target_release):
    current_generation, current_source, current_dist = current_release.split(".")
    target_generation, target_source, target_dist = target_release.split(".")
    if current_dist == "fc44" and target_dist == "fc43":
        return False
    return (int(current_generation) < int(target_generation)
            or (current_generation == target_generation and current_source == target_source
                and current_dist == "fc43" and target_dist == "fc44" and current_arch == "x86_64"))
"""
exec(UPGRADE_RULE)


class Refused(RuntimeError):
    pass


def command(args, *, capture=False, data=None, stdin=None, timeout=600, allowed=(0,),
            operation="native command", pass_fds=()):
    try:
        result = subprocess.run(args, input=data, stdin=stdin,
                                stdout=subprocess.PIPE if capture else None,
                                stderr=subprocess.DEVNULL if capture else None,
                                timeout=timeout, check=False, pass_fds=pass_fds)
    except subprocess.TimeoutExpired:
        raise Refused("Native operation timed out (" + operation + "); repeat Installation doctor") from None
    except OSError:
        raise Refused("Native operation unavailable (" + operation + "); repeat Installation doctor") from None
    if result.returncode not in allowed:
        raise Refused(f"Native operation refused ({operation}, exit {result.returncode}); inspect the reported layer and retry")
    return result


def confirm(label):
    return input(label + " [y/N]: ").strip().lower() in ("y", "yes")


def package():
    result = command([RPM, "-q", "--qf", "%{VERSION}|%{RELEASE}|%{ARCH}\n", "agy-box-cli"],
                     capture=True, allowed=(0, 1))
    if result.returncode == 1:
        return None
    value = result.stdout.decode("ascii").strip()
    if not re.fullmatch(r"0\.1\.0\|[0-9]+\.[a-f0-9]{40}\.fc(?:43|44)\|(?:noarch|x86_64)", value):
        raise Refused("Unexpected installed package identity; do not overwrite or downgrade it")
    return value


def preflight():
    os_release = platform.freedesktop_os_release()
    if (os_release.get("ID") != "fedora" or os_release.get("VERSION_ID") not in SUPPORTED_FEDORA
            or platform.machine() != "x86_64"):
        raise Refused("This installer supports Fedora 43 and Fedora 44 x86_64")
    if FEDORA in SUPPORTED_FEDORA and os_release["VERSION_ID"] != FEDORA:
        raise Refused(f"This bundle targets Fedora {FEDORA} x86_64. Obtain the Fedora {os_release['VERSION_ID']} x86_64 bundle.")
    if os.getuid() == 0 or os.getuid() != os.geteuid():
        raise Refused("Run bash ./install.sh as your ordinary KDE administrator, not with sudo")
    if (not Path("/run/systemd/system").is_dir()
            or not Path("/sys/fs/selinux/enforce").is_file()
            or Path("/sys/fs/selinux/enforce").read_text().strip() != "1"):
        raise Refused("A booted systemd host with SELinux enforcing is required")
    for path in (RPM, SUDO, DNF, "/usr/bin/python3"):
        if not os.access(path, os.X_OK):
            raise Refused("Missing native installation prerequisite: " + path)
    return os_release["VERSION_ID"]


def _qualification_json(url):
    request = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json",
                                                   "User-Agent": "agy-box-cli-installer"})
    with urllib.request.urlopen(request, timeout=15) as response:
        if response.geturl() != url:
            raise Refused("Unexpected qualification authority redirect")
        data = response.read(262145)
    if len(data) > 262144:
        raise Refused("Qualification evidence exceeded the allowed size")
    return json.loads(data)


def ci_references(value):
    refs = value.split(",")
    if not 1 <= len(refs) <= 3 or len(set(refs)) != len(refs) or any(
            not re.fullmatch(r"[1-9][0-9]{0,17}/[1-9][0-9]{0,5}", ref) for ref in refs):
        raise Refused("Invalid installed-check evidence references")
    return [ref.split("/") for ref in refs]


def qualified_jobs(run_id, attempt, workflow, events):
    origin = f"https://api.github.com/repos/{REPOSITORY}/actions/runs/{run_id}/attempts/{attempt}"
    try:
        run = _qualification_json(origin)
        if (run["id"] != int(run_id) or run["run_attempt"] != int(attempt)
                or run["head_sha"] != SOURCE or run["head_branch"] != "main"
                or run["head_repository"]["full_name"].casefold() != REPOSITORY.casefold()
                or run["path"] != workflow or run["event"] not in events
                or run["status"] != "completed" or run["conclusion"] != "success"):
            raise Refused("GitHub did not confirm the pinned full qualification attempt")
        jobs = _qualification_json(origin + "/jobs?per_page=50")
        if jobs["total_count"] != len(jobs["jobs"]):
            raise Refused("Incomplete GitHub qualification job evidence")
        return {job["name"] for job in jobs["jobs"] if job["head_sha"] == SOURCE
                and job["status"] == "completed" and job["conclusion"] == "success"}
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        raise Refused("Cannot authenticate qualification through GitHub. Verify connectivity and retry.") from None


def acceptance_digest(record):
    fields = ("status", "fedora", "architecture", "rpm_release", "suites", "source_commit",
              "qualification_run", "qualification_attempt", "rpm_sha256", "installer_sha256", "ci_evidence")
    return hashlib.sha256(("\n".join(record[key] for key in fields) + "\n").encode()).hexdigest()


def verify_qualification(record):
    """Verify native qualification, exact bundle bytes and separate CI evidence."""
    guests = qualified_jobs(RUN, ATTEMPT, ".github/workflows/fedora.yml", {"workflow_dispatch"})
    if not guest_jobs(FEDORA) | {f"Fedora {FEDORA} acceptance evidence " + acceptance_digest(record)} <= guests:
        raise Refused("GitHub qualification does not authenticate these exact distribution bytes")
    checked = set()
    for index, (run, attempt) in enumerate(ci_references(record["ci_evidence"])):
        jobs = qualified_jobs(run, attempt, ".github/workflows/ci.yml", {"push", "workflow_dispatch"})
        if index == 0 and not build_jobs(FEDORA) <= jobs:
            raise Refused("GitHub did not confirm the tested RPM build")
        checked.update(jobs)
    if not ci_jobs(FEDORA) <= checked:
        raise Refused("Required installed checks did not pass on this source revision")


def inspect_bundle(host_fedora):
    # A raw source checkout cannot install arbitrary RPMs. The exact
    # distributed script comes from the same trusted qualification artifact.
    if (FEDORA not in SUPPORTED_FEDORA or not re.fullmatch(r"[a-f0-9]{40}", SOURCE)
            or not re.fullmatch(r"[a-f0-9]{64}", DIGEST)
            or RELEASE != f"{RPM_GENERATION}.{SOURCE}.fc{FEDORA}"
            or not re.fullmatch(r"[1-9][0-9]{0,17}", RUN) or not re.fullmatch(r"[1-9][0-9]{0,5}", ATTEMPT)):
        raise Refused("Use the official qualified distribution bundle, not a source checkout")
    if host_fedora != FEDORA:
        raise Refused(f"This bundle targets Fedora {FEDORA} x86_64. Obtain the Fedora {host_fedora} x86_64 bundle.")
    ci_references(CI_EVIDENCE)
    path = ROOT / "qualification.txt"
    if not path.is_file() or path.stat().st_size > 8192:
        raise Refused("Qualification record missing; obtain the complete approved bundle")
    pairs = [line.split("=", 1) for line in path.read_text(encoding="ascii").splitlines()]
    if any(len(pair) != 2 for pair in pairs) or len(dict(pairs)) != len(pairs):
        raise Refused("Invalid qualification record")
    record = dict(pairs)
    expected = {"source_commit": SOURCE, "rpm_sha256": DIGEST,
                "qualification_run": RUN, "qualification_attempt": ATTEMPT,
                "ci_evidence": CI_EVIDENCE, "fedora": FEDORA, "architecture": "x86_64", "rpm_release": RELEASE,
                "installer_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}
    if (set(record) != {*expected, "suites", "status"}
            or any(record.get(key) != value for key, value in expected.items())
            or record["status"] != ACCEPTANCE or record["suites"] != suite_record(FEDORA)):
        raise Refused("Bundle does not match the pinned qualification")
    fd = os.open(ROOT / "agy-box-cli.rpm", os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    stream = os.fdopen(fd, "rb")
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= LIMIT:
            raise Refused("Invalid qualified RPM file")
        if hashlib.file_digest(stream, "sha256").hexdigest() != DIGEST:
            raise Refused("RPM checksum does not match the pinned qualification")
        meta = command([RPM, "-qp", "--qf", "%{NAME}|%{VERSION}|%{RELEASE}|%{ARCH}",
                        f"/proc/self/fd/{fd}"], capture=True, operation="qualified RPM identity", pass_fds=(fd,))
        if meta.stdout != f"agy-box-cli|0.1.0|{RELEASE}|x86_64".encode("ascii"):
            raise Refused("Qualified RPM package identity mismatch")
        verify_qualification(record)
        stream.seek(0)
        return stream, record["status"]
    except BaseException:
        stream.close()
        raise


def candidate_action(installed, action):
    target = "0.1.0|" + RELEASE + "|x86_64"
    if installed is None:
        if action == "update":
            raise Refused("Not installed; choose Install")
        return "install"
    if installed == target:
        return "same"
    _, current, arch = installed.split("|")
    if not upgrade_allowed(current, arch, RELEASE):
        raise Refused("Refusing downgrade or different build with the same RPM release")
    return "upgrade"


# The privileged helper reopens the nonsecret RPM, copies and rehashes its
# bytes into root-private staging, and invokes native DNF on that exact copy.
# Never relay binary RPM contents through sudo's terminal I/O.
TRANSACTION = "ARCHIVE_REPOS = " + repr(ARCHIVE_REPOS) + "\n" + UPGRADE_RULE + '''
import hashlib, os, platform, re, stat, subprocess, sys, tempfile
digest, release, mode, source_path = sys.argv[1:]
host = platform.freedesktop_os_release()
fedora = host.get("VERSION_ID")
if (os.geteuid() != 0 or not re.fullmatch(r"[a-f0-9]{64}", digest)
        or host.get("ID") != "fedora" or fedora not in ("43", "44") or platform.machine() != "x86_64"
        or not re.fullmatch(r"[0-9]+\\.[a-f0-9]{40}\\.fc" + fedora, release)
        or mode not in ("install", "upgrade", "reinstall")):
    raise SystemExit(3)
os.umask(0o077)
with tempfile.TemporaryDirectory(prefix="agy-box-install-", dir="/var/tmp") as tmp:
    path = os.path.join(tmp, "agy-box-cli.rpm")
    source_fd = os.open(source_path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(source_fd, "rb") as source, open(path, "xb") as target:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= 64 * 1024 * 1024:
            print("Invalid qualified RPM source", file=sys.stderr)
            raise SystemExit(3)
        data = source.read(64 * 1024 * 1024 + 1)
        if not 0 < len(data) <= 64 * 1024 * 1024 or hashlib.sha256(data).hexdigest() != digest:
            print("Qualified RPM bytes changed; refusing package execution", file=sys.stderr)
            raise SystemExit(3)
        target.write(data)
        target.flush()
        os.fsync(target.fileno())
    target = b"0.1.0|" + release.encode() + b"|x86_64"
    meta = subprocess.check_output(["/usr/bin/rpm", "-qp", "--qf", "%{NAME}|%{VERSION}|%{RELEASE}|%{ARCH}", path])
    if meta != b"agy-box-cli|" + target:
        print("Qualified RPM package identity mismatch", file=sys.stderr)
        raise SystemExit(3)
    current = subprocess.run(["/usr/bin/rpm", "-q", "--qf", "%{VERSION}|%{RELEASE}|%{ARCH}", "agy-box-cli"],
                             capture_output=True, check=False)
    if mode == "install":
        if current.returncode != 1:
            print("Package appeared before install; repeat Install", file=sys.stderr)
            raise SystemExit(3)
    else:
        if current.returncode != 0 or not re.fullmatch(rb"0\\.1\\.0\\|[0-9]+\\.[a-f0-9]{40}\\.fc(?:43|44)\\|(?:noarch|x86_64)", current.stdout):
            raise SystemExit(3)
        if mode == "upgrade":
            _, current_release, current_arch = current.stdout.decode("ascii").split("|")
            if not upgrade_allowed(current_release, current_arch, release):
                raise SystemExit(3)
        if mode == "reinstall" and current.stdout != target:
            raise SystemExit(3)
    def install_exact():
        repos = []
        if fedora == "43":
            repo_dir = os.path.join(tmp, "repos")
            os.mkdir(repo_dir, mode=0o700)
            with open(os.path.join(repo_dir, "fedora-archive.repo"), "x", encoding="ascii") as repo:
                repo.write(ARCHIVE_REPOS)
            repos.append("--setopt=reposdir=" + repo_dir)
        subprocess.run(["/usr/bin/dnf", "-y", "--setopt=install_weak_deps=False", *repos, mode, path],
                       stdin=subprocess.DEVNULL, check=True, timeout=900)
        installed = subprocess.check_output(
            ["/usr/bin/rpm", "-q", "--qf", "%{VERSION}|%{RELEASE}|%{ARCH}", "agy-box-cli"])
        if installed != target:
            raise SystemExit(3)

    if mode == "install":
        install_exact()
    else:
        # Old packages already honor the same lock. Keep it throughout
        # checked workload shutdown and replacement by the native RPM.
        from agy_box_cli import agy_binary, credentials, execution, host_guard, lifecycle, management, transfer
        from agy_box_cli.config import CONFIG_DIR, CONFIG_NAME, STATE_DIR, Config
        from agy_box_cli.native import NativeError, Tool, run_tool
        from agy_box_cli.state import (StateError, atomic_write, mutation_lock, open_trusted_directory,
                                       read_private_file, remove_private_file)
        legacy = current.stdout in (
            b"0.1.0|4.588d13413d43c22e6283cf1509636dbd733a0494.fc43|noarch",
            b"0.1.0|5.824693e6deddc1ff58cc3ba8d0ea64f1947c193f.fc43|x86_64",
        )

        def stop_legacy(box):
            root = "/run/systemd/system"
            filename = "95-agy-box-cli-legacy-stop.conf"
            policy = (b"[Service]\\nKillMode=control-group\\nKillSignal=SIGTERM\\nSendSIGHUP=no\\n"
                      b"TimeoutStopFailureMode=terminate\\nSendSIGKILL=yes\\nFinalKillSignal=SIGKILL\\n")
            owned = [unit for unit, info in execution.units(box)
                     if info.get("ActiveState") not in ("inactive", "failed")]
            if any(unit.startswith("agy-box-cli-shell-") for unit in owned):
                print("Legacy interactive shells can require forced termination during Update.", flush=True)
            for unit in owned:
                directory = unit + ".d"
                with open_trusted_directory(root, private=False) as parent:
                    try:
                        os.mkdir(directory, mode=0o755, dir_fd=parent)
                    except FileExistsError:
                        pass
                with open_trusted_directory(root + "/" + directory, private=False) as dropin:
                    try:
                        current_policy = read_private_file(dropin, filename, len(policy))
                    except FileNotFoundError:
                        atomic_write(dropin, filename, policy)
                    else:
                        if current_policy != policy:
                            raise StateError("Unexpected legacy workload Stop policy")
            if owned:
                run_tool(Tool.SYSTEMCTL, ("daemon-reload",), timeout=15)
            expected_policy = {b"TimeoutStopFailureMode=terminate", b"KillMode=control-group", b"KillSignal=15",
                               b"SendSIGHUP=no", b"SendSIGKILL=yes", b"FinalKillSignal=9"}
            for unit in owned:
                info = execution._info(unit)
                if execution._owned(box, unit, info):
                    observed = set(run_tool(Tool.SYSTEMCTL, ("show", unit,
                        "--property=LoadState,TimeoutStopFailureMode,KillMode,KillSignal,FinalKillSignal,"
                        "SendSIGHUP,SendSIGKILL"), allow_missing_unit=True).splitlines())
                    if b"LoadState=not-found" not in observed and not expected_policy <= observed:
                        raise StateError("Cannot verify legacy workload Stop policy")
            execution.stop_locked(box)
            lifecycle._stopped(box)
            # Recover exact compatibility files left by an interrupted Update.
            credential_dirs = {credentials.unit_name(box.id, kind) + ".d" for kind in credentials.KINDS}
            shell_dir = r"agy-box-cli-(shell|auth|inspect|transfer|diagnostic)-" + box.id + r"-[a-f0-9]{16}\\.service\\.d"
            changed = False
            with open_trusted_directory(root, private=False) as parent:
                for directory in os.listdir(parent):
                    if directory not in credential_dirs and not re.fullmatch(shell_dir, directory):
                        continue
                    with open_trusted_directory(root + "/" + directory, private=False) as dropin:
                        try:
                            if read_private_file(dropin, filename, len(policy)) != policy:
                                raise StateError("Unexpected legacy workload Stop policy")
                        except FileNotFoundError:
                            continue
                        remove_private_file(dropin, filename)
                        empty = not os.listdir(dropin)
                    if empty:
                        os.rmdir(directory, dir_fd=parent)
                    changed = True
            if changed:
                run_tool(Tool.SYSTEMCTL, ("daemon-reload",), timeout=15)

        try:
            with mutation_lock(), open_trusted_directory(STATE_DIR) as state:
                marker = "package-maintenance"
                expected = (release + " " + digest + "\\n").encode("ascii")
                try:
                    old = read_private_file(state, marker, 160)
                except FileNotFoundError:
                    old = None
                if old is not None and old != expected:
                    raise StateError("Use the original qualified bundle to resume package maintenance")
                agy_binary.require_clear()
                lifecycle.require_no_pending()
                if transfer.pending() is not None:
                    raise StateError("Run copy --recover before package maintenance")
                config = management._read(CONFIG_DIR, CONFIG_NAME, Config, optional=True)
                active, creating = management._all_records()
                retired = lifecycle.records()
                if config is None and (active or creating or retired):
                    raise StateError("Cannot verify saved identities during package maintenance")
                uninstalled = lifecycle.uninstall_state()
                if uninstalled is not None and uninstalled.phase != "complete":
                    raise StateError("Finish package removal before updating")
                if config is not None:
                    for box in active.values():
                        lifecycle._verify_active(box, config)
                    for entry in retired.values():
                        lifecycle._stopped(lifecycle.verify_reservation(entry, config))
                atomic_write(state, marker, expected)
                for box in active.values():
                    print("Stopping owned box " + box.name + " [" + box.id + "]", flush=True)
                    if legacy and host_guard.running_systemd():
                        stop_legacy(box)
                    else:
                        execution.stop_locked(box)
                        lifecycle._stopped(box)
                install_exact()
                for box in active.values():
                    lifecycle._stopped(box)
                remove_private_file(state, marker)
        except (StateError, NativeError) as error:
            print(str(error), file=sys.stderr)
            raise SystemExit(3) from None
'''


def root_cli(*args, capture=False, data=None, allowed=(0,)):
    return command([SUDO, "--", CLI, *args], capture=capture, data=data, allowed=allowed,
                   operation="manager " + args[0])


def setup_state(check=False):
    result = root_cli("setup-status", *(["--check"] if check else []),
                      capture=True, allowed=(0, 3) if check else (0,))
    try:
        state = json.loads(result.stdout)
        if not isinstance(state, dict) or type(state.get("initialized")) is not bool:
            raise ValueError
        return state
    except (ValueError, TypeError):
        raise Refused("Installation state unavailable; inspect the native package and recovery state") from None


def maintenance_pending(state):
    if "package_maintenance" in state:
        return state["package_maintenance"] is not None
    # Historical RPMs share the lock but cannot report the marker after a
    # failed native replacement leaves their installed implementation intact.
    probe = '''
from agy_box_cli.config import STATE_DIR
from agy_box_cli.state import open_trusted_directory, read_private_file
with open_trusted_directory(STATE_DIR) as directory:
    try:
        read_private_file(directory, "package-maintenance", 160)
    except FileNotFoundError:
        raise SystemExit(0) from None
raise SystemExit(3)
'''
    result = command([SUDO, "--", "/usr/bin/python3", "-I", "-c", probe], capture=True,
                     allowed=(0, 3), timeout=15, operation="saved package maintenance verification")
    return result.returncode == 3


def credential_library():
    # Check the native x86-64 package, not an installed i686 alternative.
    # RPM enforces the versioned capability in the actual package
    # transaction and -V; this query supplies an actionable diagnostic
    # even with the previous unversioned manager RPM still installed.
    result = command([RPM, "-q", "--qf", "%{VERSION}\n", "libsecret.x86_64"],
                     capture=True, allowed=(0, 1), operation="credential library verification")
    if result.returncode or not re.fullmatch(rb"[0-9]{1,6}(?:\.[0-9]{1,6}){1,5}\n", result.stdout):
        return False
    return tuple(int(part) for part in result.stdout.strip().split(b".")) >= (0, 21, 8, 2)


def verify_package():
    if not credential_library():
        print("Credential library: ERROR. Use Install/Update with the approved bundle to obtain Fedora libsecret >= 0.21.8.2.")
        return False
    result = command([SUDO, "--", RPM, "-V", "agy-box-cli"], capture=True, allowed=(0, 1))
    if result.returncode:
        print("Package/dependency verification: ERROR. Use Install with the same approved bundle to repair.")
        return False
    # RPM payload verification alone cannot prove its post-install policy
    # transaction completed. Check the actual installed targeted module.
    policy = command([SUDO, "--", "/usr/sbin/semodule", "-lfull"], capture=True, allowed=(0, 1))
    if policy.returncode or not any(
            line.split() == [b"200", b"agy_box_cli", b"cil"]
            for line in policy.stdout.splitlines()):
        print("Resolver SELinux policy: ERROR. Repair with the approved bundle.")
        return False
    print("Package/dependency and resolver SELinux policy verification: OK")
    return True


def doctor():
    preflight()
    current = package()
    if current is None:
        print("Package: NOT INSTALLED. Choose Install with the approved bundle.")
        return 3
    print("Package: INSTALLED " + current.replace("|", " "))
    ok = verify_package()
    try:
        state = setup_state(check=True)
        maintenance = maintenance_pending(state)
    except Refused:
        # A previous build can refuse to parse the new release in a
        # saved transaction marker before producing its normal JSON.
        if current.split("|")[1].endswith(".fc43") and maintenance_pending({}):
            print("Package maintenance: PENDING. Repeat Install or Update with the same qualified bundle.")
        print("Installation: INCOMPLETE or older package. Use Update with the approved bundle.")
        return 3
    if maintenance:
        print("Package maintenance: PENDING. Repeat Install or Update with the same qualified bundle.")
    print("Initialization: " + ("READY" if state["initialized"] else "INCOMPLETE"))
    if state["workspace"]:
        print("Workspace: " + state["workspace"])
    for component, result, action in state["checks"]:
        print(component + ": " + result + ("" if result == "OK" else " - " + action))
    for row in state["boxes"]:
        if row.get("problem"):
            print("Box " + row["name"] + ": " + row["runtime"] + "/" + row["network"]
                  + " (" + row["detail"] + "); inspect doctor or resume the affected box")
    pending = [row for row in state["boxes"] if row["pending"]]
    if pending:
        for row in pending:
            print("Incomplete box: " + row["name"] + " (use Resume create or Refresh GitHub)")
    ready = bool(ok and state["ready"] and not pending and not maintenance)
    print("Installation: " + ("READY for box creation" if ready else "NOT READY"))
    return 0 if ready else 3


def read_wireguard():
    """Private multiline paste with explicit termination, cancellation and limit."""
    print("\nPaste ONE complete dedicated Mullvad WireGuard .conf, not just its key.")
    print("This sets the shared entry tunnel; choose each box's exit relay later.")
    fd = sys.stdin.fileno()
    if not os.isatty(fd):
        raise Refused("Private paste requires an interactive terminal")
    before = termios.tcgetattr(fd)
    after = before.copy()
    after[3] &= ~(termios.ECHO | termios.ECHONL)
    buf = bytearray()
    overflow = None
    try:
        termios.tcsetattr(fd, termios.TCSAFLUSH, after)
        print("Paste now (input is hidden). End with a line containing END; CANCEL or Ctrl-C cancels.", flush=True)
        while True:
            line = sys.stdin.buffer.readline(WG_LIMIT + 1)
            if not line or line.strip() == b"CANCEL":
                raise Refused("WireGuard import canceled; no configuration changed")
            if line.strip() == b"END":
                if overflow:
                    raise Refused(overflow)
                if not buf:
                    raise Refused("Empty WireGuard configuration")
                return bytes(buf)
            # Linux canonical input can discard bytes after 4,095
            # characters. A line at the ceiling cannot be trusted as exact.
            if not overflow and (len(line) >= 4096 or len(buf) + len(line) > WG_LIMIT):
                overflow = ("WireGuard paste contains a line at or beyond the terminal limit"
                            if len(line) >= 4096 else "WireGuard configuration exceeds the 64 KiB limit")
                buf[:] = b"\0" * len(buf)
                buf.clear()
                # Do not restore echo while a large paste can still be in flight.
                print("Input too long; discarding remaining hidden input until END or CANCEL.", flush=True)
            if not overflow:
                buf.extend(line)
    finally:
        buf[:] = b"\0" * len(buf)
        # Discard pending terminal input rather than echoing leftover secret
        # text if paste was interrupted or exceeded the size bound.
        termios.tcsetattr(fd, termios.TCSAFLUSH, before)
        print("\nPrivate paste ended.", flush=True)


def install_google():
    print("Antigravity CLI is not installed at ~/.local/bin/agy.")
    print("Official Google installer: " + GOOGLE)
    if not confirm("Run Google's supported installer as your ordinary user?"):
        raise Refused("Install Antigravity using Google's official instructions, then repeat Install")
    class GoogleRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            from urllib.parse import urlsplit
            url = urlsplit(newurl)
            if (url.scheme != "https" or not url.hostname or url.username or url.password
                    or not (url.hostname == "antigravity.google" or url.hostname.endswith(".google.com")
                            or url.hostname == "storage.googleapis.com")):
                raise Refused("Google installer redirected outside approved HTTPS origins")
            return super().redirect_request(req, fp, code, msg, headers, newurl)
    with tempfile.TemporaryDirectory(prefix="agy-vendor-") as directory:
        path = Path(directory) / "google-install.sh"
        opener = urllib.request.build_opener(GoogleRedirect())
        with opener.open(GOOGLE, timeout=30) as response:
            data = response.read(2 * 1024 * 1024 + 1)
        if not 0 < len(data) <= 2 * 1024 * 1024 or not data.startswith(b"#!"):
            raise Refused("Unexpected Google installer response")
        path.write_bytes(data)
        path.chmod(0o600)
        command(["/usr/bin/bash", "-n", str(path)])
        print("Downloaded vendor installer SHA-256: " + hashlib.sha256(data).hexdigest())
        if not confirm("Execute the downloaded Google installer (not as root)?"):
            raise Refused("Google installation canceled")
        command(["/usr/bin/bash", str(path)], timeout=900)


def promote_agy(state, user):
    if state["agy_pending"]:
        if not confirm("Resume the previously approved interrupted AGY promotion?"):
            raise Refused("AGY update remains pending")
        root_cli("agy-binary", "resume")
        state = setup_state()
    if state["agy"] == "valid":
        print("Approved shared AGY version " + state["agy_version"])
        return
    source = Path(user.pw_dir) / ".local/bin/agy"
    if not source.exists():
        install_google()
    if not os.access(source, os.X_OK):
        raise Refused("The administrator-local AGY executable is unavailable or not executable")
    result = command([str(source), "--version"], capture=True, timeout=20)
    version = result.stdout.decode("utf-8", errors="replace").strip()
    if not re.fullmatch(r"(?:[Aa][Gg][Yy] )?[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}(?:[-+][A-Za-z0-9.-]{1,40})?", version):
        raise Refused("Cannot verify administrator-local AGY version")
    with source.open("rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != user.pw_uid or not 0 < info.st_size <= 1024**3:
            raise Refused("Unexpected administrator-local AGY executable")
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    print("Administrator-local AGY: " + version + "\nSHA-256: " + digest)
    if not confirm("Approve this exact executable for shared box use?"):
        raise Refused("AGY promotion not approved")
    root_cli("agy-binary", "promote", "--sha256", digest)


def finish_setup():
    user = pwd.getpwuid(os.getuid())
    state = setup_state()
    if state["operator"] not in (None, user.pw_name):
        raise Refused("Use the originally designated administrator account")
    if state["uninstall"] == "pending":
        raise Refused("Complete the interrupted uninstall before resuming installation")
    if not state["initialized"] or state["wireguard"] != "valid":
        args = ["init", "--operator", user.pw_name]
        if state["workspace"]:
            print("Preserving workspace: " + state["workspace"])
        else:
            workspace = input("Shared workspace [/srv/projects]: ").strip() or "/srv/projects"
            if not os.path.isabs(workspace) or os.path.normpath(workspace) != workspace or workspace == "/":
                raise Refused("Choose a normalized absolute workspace other than /")
            args += ["--workspace", workspace]
            if os.path.lexists(workspace):
                if not confirm("Approve collaboration permissions on this workspace root only?"):
                    raise Refused("Workspace permission changes not approved")
                args.append("--approve-workspace")
        if not state["operator"]:
            if not confirm("Authorize reuse of your native GitHub account in your isolated boxes?"):
                raise Refused("GitHub account reuse not approved")
        if state["wireguard"] == "invalid":
            if not confirm("Replace the invalid stored WireGuard configuration?"):
                raise Refused("Existing configuration was not changed")
        if state["wireguard"] != "valid":
            private = read_wireguard()
            try:
                root_cli(*args, "--wireguard-stdin", data=private)
            finally:
                del private
        else:
            root_cli(*args)
        state = setup_state()
    promote_agy(state, user)
    state = setup_state(check=True)
    guard = next((row for row in state["checks"] if row[0] == "HOST_GUARD"), None)
    if guard and guard[1] != "OK" and state["initialized"]:
        root_cli("init", "--operator", user.pw_name)
        state = setup_state(check=True)
    if state.get("github_source") == "SIGN_IN_REQUIRED":
        print("GitHub needs native authorization in your administrator session.")
        if confirm("Open gh's native browser login now?"):
            # Never collect the native prompt, token or OAuth/device code.
            env = dict(os.environ)
            for key in ("GH_TOKEN", "GITHUB_TOKEN", "GH_ENTERPRISE_TOKEN", "GITHUB_ENTERPRISE_TOKEN",
                        "GH_DEBUG", "GH_CONFIG_DIR"):
                env.pop(key, None)
            subprocess.run(["/usr/bin/gh", "auth", "login", "--hostname", "github.com",
                            "--git-protocol", "https", "--web"], env=env, check=False, timeout=300)
    code = doctor()
    if code == 0:
        print("\nReady. Run agy-box-cli and choose Create, or use an existing desktop shortcut.")
    else:
        print("\nSetup incomplete. Correct the reported layer and repeat bash ./install.sh (Install).")
    return code


def main():
    parser = argparse.ArgumentParser(description="AGY box installation and maintenance")
    parser.add_argument("action", choices=("install", "update", "uninstall", "doctor"), nargs="?")
    action = parser.parse_args().action
    os.umask(0o077)
    host_fedora = preflight()
    installed = package()
    if action is None:
        if installed is None:
            print("AGY box: not installed")
        else:
            print("AGY box: " + installed.replace("|", " "))
        print("1 Install / resume setup\n2 Update\n3 Uninstall (retain all data)\n4 Installation doctor\n0 Cancel")
        choices = {"1": "install", "2": "update", "3": "uninstall", "4": "doctor", "0": None}
        default = "1" if installed is None else "0"
        while True:
            selected = input(f"Choose [{default}]: ").strip() or default
            if selected in choices:
                action = choices[selected]
                break
            print("Unknown action. Choose 0, 1, 2, 3 or 4.")
        if action is None:
            return 0
    if action == "doctor":
        return doctor()
    if action == "uninstall":
        if installed is None:
            print("Package: NOT INSTALLED. No retained identities or data changed.")
            return 0
        if not confirm("Remove the manager and stop its workloads? Homes, keys and workspace remain"):
            return 0
        command([SUDO, "--", DNF, "-y", "--setopt=clean_requirements_on_remove=False",
                 "remove", "agy-box-cli"], operation="retaining native package removal")
        if package() is not None:
            raise Refused("Native uninstall incomplete; run Installation doctor")
        print("Manager removed. Private homes, configuration and workspace retained.")
        return 0
    stream, provenance = inspect_bundle(host_fedora)  # verify before any elevation
    with stream:
        mode = candidate_action(installed, action)
        print("Verified qualified package: " + RELEASE + " (" + provenance + ")")
        if mode != "same":
            if not confirm("Install this exact package and required Fedora dependencies"
                           if mode == "install" else
                           "Upgrade to this package? Save your work; existing box runtimes will stop"):
                return 0
            # Elevate the actual authorized command, not sudo -v: validate-only
            # may require a password even when the requested command is NOPASSWD.
            command([SUDO, "--", "/usr/bin/python3", "-I", "-c", TRANSACTION, DIGEST, RELEASE, mode,
                     str(ROOT / "agy-box-cli.rpm")], timeout=960, operation="qualified RPM transaction")
        else:
            intact = verify_package()
            state = setup_state() if intact else {}
            repair = not intact or maintenance_pending(state)
            reinstall = action == "install" and state.get("initialized") and state.get("agy") == "valid"
            label = ("Resume or repair the installed package using these exact qualified bytes?"
                     if repair else "Reinstall this exact package and retain all box data?")
            if (repair or reinstall) and confirm(label):
                command([SUDO, "--", "/usr/bin/python3", "-I", "-c", TRANSACTION, DIGEST, RELEASE, "reinstall",
                         str(ROOT / "agy-box-cli.rpm")], timeout=960, operation="qualified RPM transaction")
            elif repair:
                raise Refused("Package repair not approved")
    return finish_setup()


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (EOFError, KeyboardInterrupt):
        print("\nCanceled. No secret input retained; repeat Install or Installation doctor.", file=sys.stderr)
        raise SystemExit(3)
    except (Refused, OSError, ValueError, UnicodeError, subprocess.SubprocessError) as error:
        # Only our fixed messages, not native output/paths/secret input.
        print("Installation incomplete: " + (str(error) if isinstance(error, Refused)
              else "native prerequisite, input or operation failed; run Installation doctor"), file=sys.stderr)
        raise SystemExit(3)
