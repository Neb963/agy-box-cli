"""P08: actual shared executable, durable update and native package fixtures.

Only synthetic scripts and locally built dependency-free packages are used.
No proprietary AGY distribution, credentials, or internet registry required.
"""

import hashlib
import os
from pathlib import Path
import pwd
import shutil
import stat
import subprocess
import sys
import time

from agy_box_cli import agy_binary as binary, execution, management
from agy_box_cli.config import STATE_DIR
from agy_box_cli.state import mutation_lock

CLI = "/usr/bin/agy-box-cli"
SHARED = Path(binary.BIN_DIR) / binary.BINARY
BACKUP = Path(STATE_DIR) / binary.BACKUP
INTENT = Path(STATE_DIR) / binary.INTENT
STAGE = Path(binary.BIN_DIR) / binary.STAGE


def check(condition, message):
    if not condition:
        raise AssertionError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def candidate(version):
    return (f"#!/bin/sh\n"
            f"if [ \"$1\" = --version ]; then printf '%s\\n' 'synthetic-agy-{version}'; "
            f"elif [ \"$1\" = --check-state ]; then test \"$(cat \"$HOME/.gemini/format\")\" = {version}; "
            "elif [ \"$1\" = --ci-credential-ready ] && [ \"$2\" = 'one argument' ]; then "
            "test \"$(/usr/bin/python3 -I -m agy_box_cli.credentials status)\" = UNLOCKED; "
            "else exit 2; fi\n").encode()


def command(*args, code=0, contains=None, **who):
    result = subprocess.run([CLI, *args], cwd="/", capture_output=True,
                            timeout=45, **who)
    check(result.returncode == code,
          f"CLI {args[0]} returned {result.returncode}: {result.stderr[-600:]!r}")
    if contains is not None:
        check(contains.encode() in result.stdout + result.stderr,
              f"Expected {contains!r} in synthetic CLI response: {(result.stdout + result.stderr)[-600:]!r}")
    return result


def operator_who(cfg):
    account = pwd.getpwnam(cfg.operator)
    return dict(user=account.pw_uid, group=account.pw_gid, extra_groups=[],
                env={"HOME": account.pw_dir, "PATH": "/usr/bin:/usr/sbin",
                     "LANG": "C.UTF-8"}, umask=0o077)


def box_who(cfg, box):
    return dict(user=box.uid, group=box.gid, extra_groups=[cfg.project_gid],
                env=execution.clean_environment(box), umask=0o002)


def local_candidate(cfg, data):
    who = operator_who(cfg)
    result = subprocess.run([sys.executable, "-I", "-c",
                             "import os,sys; from pathlib import Path; "
                             "p=Path.home()/'.local/bin/agy'; p.parent.mkdir(parents=True,exist_ok=True); "
                             "p.write_bytes(sys.stdin.buffer.read()); p.chmod(0o700)"],
                            input=data, capture_output=True, timeout=10, **who)
    check(result.returncode == 0, "Operator could not write local candidate")
    return Path(who["env"]["HOME"]) / ".local/bin/agy"


def installed(version):
    binary.verify_installed()
    info = SHARED.lstat()
    check((info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode), info.st_nlink)
          == (0, 0, 0o755, 1) and SHARED.read_bytes() == candidate(version),
          "Incorrect shared binary bytes or owner/mode")
    if Path("/sys/fs/selinux/enforce").exists():
        subprocess.run(["/usr/sbin/matchpathcon", "-V", str(SHARED)], check=True, timeout=10)


def adopt(cfg):
    check(os.environ.get("AGY_BOX_CI") == "1" and os.geteuid() == 0,
          "Disposable CI only")
    for path in (SHARED, BACKUP, INTENT, STAGE):
        check(not os.path.lexists(path), "Refusing to overwrite pre-existing AGY resource")
    local = local_candidate(cfg, candidate(1))
    original = local.stat()
    env_file = Path("/etc/environment")
    before = env_file.read_bytes() if env_file.exists() else None
    operator = operator_who(cfg)
    result = subprocess.run([str(local), "--version"], capture_output=True,
                            timeout=10, **operator)
    check(result.stdout.strip() == b"synthetic-agy-1" and result.returncode == 0,
          "Unprivileged candidate verification failed")
    command("agy-binary", "promote", "--sha256", "0" * 64, code=3, contains="SHA-256")
    check(not SHARED.exists() and not INTENT.exists(), "Digest mismatch published AGY")
    command("agy-binary", "promote", "--sha256", digest(candidate(1)),
            code=3, contains="sudo", **operator)
    command("agy-binary", "promote", "--sha256", digest(candidate(1)))
    installed(1)
    check(local.stat().st_ino == original.st_ino and local.read_bytes() == candidate(1)
          and not BACKUP.exists() and not INTENT.exists(),
          "Adoption altered administrator installation or retained invalid state")
    check((env_file.read_bytes() if env_file.exists() else None) == before,
          "Manager altered host environment")
    print("PASS: actual unprivileged source, approved digest, trusted installed executable, administrator unchanged", flush=True)


def rejected_update(cfg):
    local_candidate(cfg, candidate(2))
    command("agy-binary", "promote", "--sha256", digest(candidate(2)),
            code=3, contains="Stop all box runtimes")
    installed(1)
    check(not INTENT.exists() and not BACKUP.exists(), "Running update changed state")


def crash(action, expected, where):
    # Exit the actual process at a transaction boundary after real filesystem
    # operations. No filesystem, lock, UID, or atomic rename is mocked.
    if where == "before":
        injection = "binary._finish=lambda *args: os._exit(79)"
    elif where == "after":
        injection = "management._remove=lambda *args: os._exit(79)"
    else:
        raise AssertionError("Invalid fixture checkpoint")
    code = ("import os; from agy_box_cli import agy_binary as binary, management; "
            + injection + "; binary.update(" + repr(action) + "," + repr(expected) + ")")
    result = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, timeout=40)
    check(result.returncode == 79, "Actual update process did not interrupt at requested boundary")
    check(INTENT.is_file(), "Interrupted update lost durable intent")


def recovery(cfg, a, b, *, reject_launch=None):
    old, new = digest(candidate(1)), digest(candidate(2))
    who = box_who(cfg, a)
    local = local_candidate(cfg, candidate(2))
    # Even outside a runtime, an unmanaged same-UID process must block updates.
    child = subprocess.Popen(["/usr/bin/sleep", "60"], **who)
    try:
        command("agy-binary", "promote", "--sha256", new, code=3, contains="Unmanaged process")
    finally:
        child.terminate()
        child.wait(timeout=10)
    intent = execution.Intent(b.id, "0123456789abcdef")
    with mutation_lock():
        execution._save(intent, "start")
    try:
        command("agy-binary", "promote", "--sha256", new, code=3, contains="Recover interrupted")
    finally:
        management.stop(b.id)

    # Real process exclusion by the same root-owned lock used for launch.
    with mutation_lock():
        child = subprocess.Popen([CLI, "agy-binary", "promote", "--sha256", old],
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            time.sleep(0.5)
            check(child.poll() is None, "Update bypassed mutation lock")
            installed(1)
        except BaseException:
            child.kill()
            child.wait(timeout=5)
            raise
    _, stderr = child.communicate(timeout=40)
    check(child.returncode == 0, f"Locked update did not finish: {stderr[-300:]!r}")

    crash("promote", new, "before")
    installed(1)
    check(STAGE.read_bytes() == candidate(2), "Interrupted candidate not retained")
    command("agy-binary", "promote", "--sha256", new, code=3, contains="Interrupted AGY update")
    command("config", a.id, "--name", "unexpected", code=3, contains="Interrupted AGY update")
    if reject_launch is not None:
        reject_launch(a)
    # Changing the source after the crash cannot change the approved stage.
    local_candidate(cfg, candidate(3))
    command("agy-binary", "resume")
    installed(2)
    check(BACKUP.read_bytes() == candidate(1)
          and stat.S_IMODE(BACKUP.stat().st_mode) == 0o600 and BACKUP.stat().st_uid == 0
          and not INTENT.exists() and local.read_bytes() == candidate(3),
          "Recovered promotion changed source or lost protected rollback")
    command("agy-binary", "rollback", "--sha256", old, code=3, contains="compatible-state")
    command("agy-binary", "rollback", "--sha256", new, "--compatible-state",
            code=3, contains="rollback binary does not match")

    # Disposable state migration and operator-directed compatible restore.
    # This file represents application-owned state, not a manager schema.
    for box in (a, b):
        check(not (Path(box.home) / ".gemini").exists(), "Manager initialized AGY state")
    data = Path(a.home) / ".gemini/format"
    def user_code(code):
        subprocess.run([sys.executable, "-I", "-c", code], check=True, timeout=10, **who)
    user_code("from pathlib import Path; p=Path.home()/'.gemini'; p.mkdir(mode=0o700); (p/'format').write_text('1')")
    snapshot = Path(STATE_DIR) / "ci-compatible-data"
    check(not snapshot.exists(), "Unexpected synthetic backup")
    with snapshot.open("xb") as file:
        os.fchmod(file.fileno(), 0o600)
        file.write(data.read_bytes())
    user_code("from pathlib import Path; (Path.home()/'.gemini/format').write_text('2')")
    subprocess.run([str(SHARED), "--check-state"], check=True, timeout=10, **who)
    check(data.read_text() == "2", "Synthetic state migration did not execute")
    user_code("from pathlib import Path; (Path.home()/'.gemini/format').write_text(" +
              repr(snapshot.read_text()) + ")")
    command("agy-binary", "rollback", "--sha256", old, "--compatible-state")
    installed(1)
    check(BACKUP.read_bytes() == candidate(2), "Rollback did not retain replaced version")
    # Crash after real publication but before removing intent. Resume must
    # not overwrite the retained prior version with the already published one.
    crash("promote", digest(candidate(3)), "after")
    installed(3)
    command("agy-binary", "resume")
    installed(3)
    check(BACKUP.read_bytes() == candidate(1), "Post-rename recovery lost previous binary")
    command("agy-binary", "rollback", "--sha256", old, "--compatible-state")
    installed(1)
    subprocess.run([str(SHARED), "--check-state"], check=True, timeout=10, **who)
    check(data.read_text() == "1" and not INTENT.exists(), "Update changed restored state")
    user_code("from pathlib import Path; p=Path.home()/'.gemini'; (p/'format').unlink(); p.rmdir()")
    snapshot.unlink()
    print("PASS: real lock and UID exclusion, pre/post-rename process death and recovery, rollback acknowledgement, compatible synthetic data restore", flush=True)


# Executed as a box user, either through the real PTY or the installed
# userspace constructor. Local tarball and wheel contain no dependencies.
PACKAGE_SCRIPT = r"""
import json, os, shutil, subprocess, sys, tarfile, zipfile
from pathlib import Path

home = Path.home()
assert os.getuid() != 0
assert os.environ['AGY_CLI_DISABLE_AUTO_UPDATE'] == 'true'
expected = '/usr/libexec/agy-box-cli/bin/agy' if os.path.exists(
    os.environ['XDG_RUNTIME_DIR'] + '/bus') else '/usr/local/bin/agy'
assert shutil.which('agy') == expected
assert subprocess.check_output(['agy','--version']).strip() == b'synthetic-agy-1'
assert not os.access('/usr/local/bin/agy', os.W_OK)
assert not os.access('/usr/local/bin', os.W_OK)
assert not os.access('/var/lib/agy-box-cli/agy.previous', os.R_OK)
assert not (home/'.gemini').exists()
assert os.environ['NPM_CONFIG_PREFIX'] == str(home/'.local')
assert os.environ['NPM_CONFIG_CACHE'] == str(home/'.cache/npm')
assert os.environ['PIP_CACHE_DIR'] == str(home/'.cache/pip')
assert os.environ['PIP_REQUIRE_VIRTUALENV'] == 'true'
private = home/'p08-fixture'
private.mkdir(mode=0o700)
package = private/'package'
package.mkdir()
(package/'package.json').write_text(json.dumps({
    'name':'agy-ci-baseline','version':'1.0.0','bin':{'agy-ci-tool':'tool.js'}}))
tool = package/'tool.js'
tool.write_text('#!/usr/bin/env node\nconsole.log("native-npm-fixture");\n')
tool.chmod(0o755)
archive = private/'fixture.tgz'
with tarfile.open(archive, 'w:gz') as tar:
    tar.add(package, arcname='package')
options = ['--offline','--no-audit','--no-fund','--ignore-scripts']
def run(args, cwd=private):
    subprocess.run(args,cwd=cwd,check=True,timeout=60)
run(['npm','install','--global',*options,str(archive)])
assert shutil.which('agy-ci-tool') == str(home/'.local/bin/agy-ci-tool')
assert subprocess.check_output(['agy-ci-tool']).strip() == b'native-npm-fixture'
assert (home/'.cache/npm').is_dir()
project = Path(sys.argv[1])
project.mkdir()
(project/'package.json').write_text('{"name":"p08-project","version":"1.0.0","private":true}')
shutil.copyfile(archive, project/'fixture.tgz')
run(['npm','install',*options,'./fixture.tgz'], project)
assert (project/'node_modules/agy-ci-baseline/tool.js').is_file()
wheel = private/'agy_ci_baseline-1.0-py3-none-any.whl'
dist = 'agy_ci_baseline-1.0.dist-info/'
with zipfile.ZipFile(wheel,'w') as z:
    z.writestr('agy_ci_baseline.py','VALUE = 42\n')
    z.writestr(dist+'METADATA','Metadata-Version: 2.1\nName: agy-ci-baseline\nVersion: 1.0\n')
    z.writestr(dist+'WHEEL','Wheel-Version: 1.0\nGenerator: ci\nRoot-Is-Purelib: true\nTag: py3-none-any\n')
    z.writestr(dist+'RECORD','')
denied = subprocess.run([sys.executable,'-m','pip','install','--no-index',str(wheel)],
                        cwd=private,capture_output=True,timeout=30)
assert denied.returncode != 0, 'pip accepted install outside a virtual environment'
venv = home/'.local/venvs/p08'
run([sys.executable,'-m','venv',str(venv)])
python = str(venv/'bin/python')
run([python,'-m','pip','install','--no-index','--no-deps',str(wheel)])
run([python,'-c','import agy_ci_baseline as m; assert m.VALUE==42'])
assert not (home/'.gemini').exists()
"""


def package_fixture(cfg):
    path = Path(cfg.workspace_root) / "p08-package-fixture.py"
    check(not os.path.lexists(path), "Unexpected package fixture path")
    path.write_text(PACKAGE_SCRIPT)
    path.chmod(0o644)
    return path


def project_edit(cfg, b, project, *, session=None):
    code = ("from pathlib import Path; p=Path(" + repr(str(project / "package.json")) +
            "); p.write_text(p.read_text()+'\\n'); "
            "assert p.stat().st_gid==" + str(cfg.project_gid))
    if session is None:
        subprocess.run([sys.executable, "-I", "-c", code], check=True,
                       timeout=10, **box_who(cfg, b))
    else:
        session.run(code)


def packages(cfg, a, b, *, first=None, other=None):
    fixture = package_fixture(cfg)
    project = Path(cfg.workspace_root) / "p08-project"
    if first is None:
        subprocess.run([sys.executable, "-I", str(fixture), str(project)],
                       check=True, timeout=180, **box_who(cfg, a))
        project_edit(cfg, b, project)
    else:
        first.run("import subprocess,sys; subprocess.run([sys.executable,'-I'," +
                  repr(str(fixture)) + "," + repr(str(project)) +
                  "],check=True,timeout=180)", timeout=200)
        project_edit(cfg, b, project, session=other)
    # The second identity cannot see the first identity's private install.
    probe = ("import os; assert not os.access(" + repr(a.home + "/.local/bin/agy-ci-tool") +
             ",os.R_OK); assert not os.path.exists(" + repr(b.home + "/.local/bin/agy-ci-tool") + ")")
    if other is None:
        subprocess.run([sys.executable, "-I", "-c", probe], check=True,
                       timeout=10, **box_who(cfg, b))
    else:
        other.run(probe)
    print("PASS: real unprivileged npm global/project install, wheel/venv pip install, shared edit, private package paths, clean AGY state", flush=True)


def identity_suite(cfg, a, b):
    adopt(cfg)
    packages(cfg, a, b)
    recovery(cfg, a, b)
