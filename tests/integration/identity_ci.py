"""P02 production-path integration on a disposable hosted runner/container."""

import grp
import json
import os
from pathlib import Path
import pty
import pwd
import stat
import subprocess
import sys
import unittest
from unittest.mock import patch

from agy_box_cli import authorization, config, identity, management
from agy_box_cli.native import NativeError, Tool, run_tool
from agy_box_cli.state import StateError, mutation_lock

CLI = "/usr/bin/agy-box-cli"
LAUNCHER = authorization.LAUNCHER
WORKSPACE = Path("/srv/agy-box-cli-ci")
OUTSIDE = Path("/srv/agy-box-cli-ci-outside")
OPERATOR = "agycioperator"
OTHER = "agyciother"


def check(condition, message):
    if not condition:
        raise AssertionError(message)


def execute(args, *, account=None, groups=(), code=0, contains=None, env=None):
    identity_args = {} if account is None else {
        "user": account.pw_uid, "group": account.pw_gid, "extra_groups": list(groups)
    }
    child_env = {"PATH": "/usr/sbin:/usr/bin", "LANG": "C.UTF-8",
                 "HOME": "/" if account is None else account.pw_dir}
    if env:
        child_env.update(env)
    result = subprocess.run(args, cwd="/", env=child_env, capture_output=True, text=True,
                            timeout=90, **identity_args)
    if code is not None:
        check(result.returncode == code,
              f"{args[0]} returned {result.returncode}, expected {code}: {result.stderr[:400]}")
    if contains is not None:
        check(contains in result.stdout + result.stderr,
              f"{args[0]} omitted expected result: {result.stdout[:400]} {result.stderr[:400]}")
    return result


def command(*args, **kwargs):
    return execute([CLI, *args], **kwargs)


def as_python(account, group, code, *args, status=0):
    return execute([sys.executable, "-I", "-c", code, *map(str, args)],
                   account=account, groups=() if group is None else (group,), code=status)


def make_fixture_user(name):
    execute(["/usr/sbin/useradd", "--no-create-home", "--no-log-init", "--user-group", "--shell", "/bin/sh", "--", name])
    account = pwd.getpwnam(name)
    Path(account.pw_dir).mkdir(mode=0o700)
    os.chown(account.pw_dir, account.pw_uid, account.pw_gid)
    return account


def read_box(result):
    box_id = result.stdout.split(":", 1)[0].strip()
    config.validate_box_id(box_id)
    return management.load_box(box_id)


def identity_stage(name=None, color=None, relay=None, resume=None):
    # This suite exercises the native identity stage before the GitHub
    # boundary. A fixture explicitly retires the create intent only for
    # subsequent identity-only assertions; production CLI has no bypass.
    with mutation_lock():
        cfg = management.ensure_initialized()
        box = management._create_identity_locked(cfg, name, color, relay, resume=resume)
        management._remove(config.STATE_DIR, management._pending_name(box.id))
        return box


def new_box(name, relay):
    return identity_stage(name, "#123abc", relay)


def verify_identity(box, project_gid):
    account = pwd.getpwnam(box.account)
    primary = grp.getgrnam(box.account)
    check(account.pw_uid == box.uid and primary.gr_gid == account.pw_gid == box.gid,
          "Canonical UID/GID differs from OS")
    check(set(os.getgrouplist(box.account, box.gid)) == {box.gid, project_gid},
          "Box has unintended supplementary groups")
    check(account.pw_shell == "/usr/sbin/nologin" and identity.locked_shadow(box.account),
          "Box account is not locked, expired and non-login")
    home = Path(box.home)
    info = home.stat()
    check(info.st_uid == box.uid and info.st_gid == box.gid
          and stat.S_IMODE(info.st_mode) == 0o700, "Unsafe home")
    check(not list(home.iterdir()), "Box home was not created clean")
    for path, start in (("/etc/subuid", box.subuid), ("/etc/subgid", box.subgid)):
        rows = [line.split(":") for line in Path(path).read_text().splitlines() if line.strip()]
        own = [row for row in rows if row[0] in (box.account, str(box.uid))]
        check(own == [[own[0][0], str(start), "65536"]] if own else False,
              "Native subordinate-ID allocation differs from canonical state")
        for owner, first, count in rows:
            if owner not in (box.account, str(box.uid)):
                check(start + 65536 <= int(first) or int(first) + int(count) <= start,
                      "Native subordinate allocation overlaps another account")
    return account


def main():
    check(os.environ.get("AGY_BOX_CI") == "1" and os.geteuid() == 0,
          "Disposable CI only")
    for path in (WORKSPACE, OUTSIDE, Path(config.CONFIG_DIR) / config.CONFIG_NAME,
                 Path(authorization.SUDO_DIR) / authorization.SUDO_NAME):
        check(not os.path.lexists(path), "Refusing to overwrite an existing resource")
    check(identity.lookup(grp.getgrnam, config.PROJECT_GROUP) is None,
          "Collaboration group unexpectedly exists")
    for name in (OPERATOR, OTHER):
        check(identity.lookup(pwd.getpwnam, name) is None, "Fixture user exists")
    operator = make_fixture_user(OPERATOR)
    outsider = make_fixture_user(OTHER)
    # Diagnose platform syntax support separately from installed-policy validation.
    with open("/etc/agy-box-cli/.ci-rule", "xb") as stream:
        stream.write(authorization.sudoers_rule(operator.pw_uid))
    os.chmod("/etc/agy-box-cli/.ci-rule", 0o440)
    try:
        execute(["/usr/sbin/visudo", "-c", "-f", "/etc/agy-box-cli/.ci-rule"])
    finally:
        os.unlink("/etc/agy-box-cli/.ci-rule")
    init = ("init", "--operator", OPERATOR, "--workspace", str(WORKSPACE))
    OUTSIDE.mkdir(mode=0o700)
    sentinel = OUTSIDE / "untouched"
    sentinel.write_text("outside")
    sentinel.chmod(0o600)
    if os.environ.get("AGY_BOX_NEW_WORKSPACE") != "1":
        WORKSPACE.mkdir(mode=0o755)
        existing = WORKSPACE / "existing"
        existing.mkdir(mode=0o700)
        existing_file = existing / "original"
        existing_file.write_text("original")
        existing_file.chmod(0o600)
        # A previously masked, unrelated named user must not acquire access.
        execute(["/usr/bin/setfacl", "-n", "-m",
                 f"u:{outsider.pw_uid}:rwx,m::---", str(existing_file)])
        (existing / "outside-link").symlink_to(sentinel)
        command(*init, code=3, contains="--approve-workspace")
        check(identity.lookup(grp.getgrnam, config.PROJECT_GROUP) is None,
              "Unapproved init allocated a group")
        check(not (Path(config.CONFIG_DIR) / config.CONFIG_NAME).exists(),
              "Unapproved init wrote canonical configuration")
        init += ("--approve-workspace",)
        # Failure after real group and ACL changes leaves a durable intent.
        with patch("agy_box_cli.management.install_authorization",
                   side_effect=NativeError("synthetic authorization publication failure")):
            try:
                management.initialize(OPERATOR, str(WORKSPACE), True, False)
            except NativeError:
                pass
            else:
                raise AssertionError("Expected init publication failure")
        check((Path(config.STATE_DIR) / management.INIT_PENDING).is_file(),
              "Initialization failure lost durable intent")
        command("list", code=3, contains="Initialization incomplete")
        command(*init, contains="Identity foundation initialized")
        check(stat.S_IMODE(existing.stat().st_mode) == 0o700,
              "Root-only approval recursively modified existing entries")
        command(*init, "--repair-existing", contains="Identity foundation initialized")
        check(sentinel.read_text() == "outside" and stat.S_IMODE(sentinel.stat().st_mode) == 0o600,
              "Scoped repair traversed an external symlink")
        check((existing / "outside-link").is_symlink(), "Scoped repair modified symlink")
        check(stat.S_IMODE(existing.stat().st_mode) & stat.S_ISGID,
              "Existing directory did not acquire setgid")
    else:
        command(*init, contains="Identity foundation initialized")
        check(WORKSPACE.is_dir(), "New workspace not created")
        existing = WORKSPACE / "existing"
        existing.mkdir()
        existing_file = existing / "original"
        existing_file.write_text("original")
        command(*init, "--approve-workspace", "--repair-existing",
                contains="Identity foundation initialized")
    cfg = config.load_config()
    check(cfg.operator_uid == operator.pw_uid and cfg.workspace_root == str(WORKSPACE),
          "Canonical init identity/path mismatch")
    gid = cfg.project_gid
    check(WORKSPACE.stat().st_gid == gid and WORKSPACE.stat().st_mode & stat.S_ISGID,
          "Workspace root group or setgid missing")
    check(not (Path(config.STATE_DIR) / management.INIT_PENDING).exists(),
          "Successful init retained an incomplete marker")
    command(*init, contains="Identity foundation initialized")
    command("init", "--operator", OTHER, "--workspace", str(WORKSPACE),
            "--approve-workspace", code=3, contains="different operator")
    execute(["/usr/sbin/visudo", "-c"])
    policy = Path(authorization.SUDO_DIR) / authorization.SUDO_NAME
    check(policy.read_bytes() == authorization.sudoers_rule(operator.pw_uid)
          and policy.stat().st_uid == policy.stat().st_gid == 0
          and stat.S_IMODE(policy.stat().st_mode) == 0o440, "Unsafe installed sudoers policy")
    print("PASS: approved workspace, durable init recovery, canonical group and actual visudo", flush=True)

    command("create", "--name", "Unassigned", "--color", "#123456", "--relay", "se-got-wg-003",
            code=3, contains="Import WireGuard")
    check(not management._all_records()[0] and not management._all_records()[1],
          "Public creation without a tunnel allocated an incomplete identity")
    first = new_box("Alpha", "se-got-wg-001")
    a = verify_identity(first, gid)
    # Force native user creation to fail after the real group allocation.
    original_native = identity.run_tool
    def fail_useradd(tool, args=(), **kwargs):
        if tool is Tool.USERADD:
            raise NativeError("synthetic native allocation interruption")
        return original_native(tool, args, **kwargs)
    with patch("agy_box_cli.identity.run_tool", side_effect=fail_useradd):
        try:
            identity_stage("Beta", "#345678", "se-got-wg-002")
        except StateError:
            pass
        else:
            raise AssertionError("Expected interrupted create")
    markers = sorted(Path(config.STATE_DIR).glob("create-*.toml"))
    check(len(markers) == 1, "Missing or duplicate creation intent")
    pending_id = markers[0].stem.removeprefix("create-")
    pending = management.pending_create(pending_id)
    check(grp.getgrnam(pending.account).gr_gid > 0
          and identity.lookup(pwd.getpwnam, pending.account) is None,
          "Native partial group allocation not retained")
    command("list", contains="CREATING")
    command("create", "--name", "beta", "--color", "#ffffff", "--relay", "se-got-wg-003",
            code=3, contains="already assigned")
    command("config", pending_id, "--name", "Not yet", code=3, contains="Resume incomplete")
    execute(["/usr/bin/sudo", "-n", "--", LAUNCHER, "open", pending_id],
            account=operator, groups=(gid,), code=3, contains="creation is incomplete")
    # Second failure is after real user, home and subid allocation, before publication.
    original_write = management._write
    def fail_publish(directory, name, record):
        if directory == config.BOX_DIR:
            raise OSError("synthetic publication failure")
        return original_write(directory, name, record)
    with patch("agy_box_cli.management._write", side_effect=fail_publish):
        try:
            identity_stage(resume=pending_id)
        except StateError:
            pass
        else:
            raise AssertionError("Expected interrupted record publication")
    before = pwd.getpwnam(pending.account)
    check(markers[0].exists() and Path(pending.home).is_dir()
          and identity.locked_shadow(pending.account), "Partial identity not safely retained")
    second = identity_stage(resume=pending_id)
    b = verify_identity(second, gid)
    check(second.uid == before.pw_uid and second.gid == before.pw_gid,
          "Resume recreated an already allocated identity")
    check(not markers[0].exists() and first.uid != second.uid and first.gid != second.gid,
          "Recovery did not clear marker or allocate distinct identity")
    check(first.subuid + 65536 <= second.subuid or second.subuid + 65536 <= first.subuid,
          "Box subordinate UID overlap")
    check(first.subgid + 65536 <= second.subgid or second.subgid + 65536 <= first.subgid,
          "Box subordinate GID overlap")
    print("PASS: real locked UID/GID, native subids, private clean homes and two interruption recoveries", flush=True)

    # Real DAC, with the box identity's exact primary and supplemental groups.
    as_python(a, gid,
              "from pathlib import Path; import os,sys; os.umask(0o002); "
              "p=Path(sys.argv[1]); (p/'collab').mkdir(); (p/'collab'/'a').write_text('A')",
              WORKSPACE)
    shared = WORKSPACE / "collab" / "a"
    as_python(b, gid,
              "from pathlib import Path; import sys; p=Path(sys.argv[1]); "
              "p.write_text(p.read_text()+'B'); p.rename(p.with_name('b'))", shared)
    moved = shared.with_name("b")
    # Simulate the operator's pre-init desktop session, without the new supplementary group.
    as_python(operator, None,
              "from pathlib import Path; import sys; p=Path(sys.argv[1]); p.write_text(p.read_text()+'O')",
              moved)
    check(moved.read_text() == "ABO", "Shared file did not support two boxes and the operator")
    check(moved.stat().st_gid == gid, "Setgid/default ACL inheritance failed")
    as_python(a, gid, "from pathlib import Path; import sys; p=Path(sys.argv[1]); "
              "p.write_text(p.read_text()+'A')", existing_file)
    as_python(outsider, None, "from pathlib import Path; import sys; Path(sys.argv[1]).read_text()",
              existing_file, status=1)
    for account, other_home in ((a, second.home), (b, first.home), (operator, first.home)):
        as_python(account, gid if account != operator else None,
                  "import os,sys; os.listdir(sys.argv[1])", other_home, status=1)
    as_python(a, gid, "import os,sys; assert not os.access(sys.argv[1], os.R_OK)",
              Path(config.CONFIG_DIR) / config.CONFIG_NAME)
    check(not (Path(first.home) / ".gemini").exists(), "AGY state was initialized")
    print("PASS: actual UID isolation, inherited workspace ACLs and cross-identity edits/rename", flush=True)

    command("create", "--name", "alpha", "--color", "#ffffff", "--relay", "se-got-wg-003",
            code=3, contains="already assigned")
    command("create", "--name", "Gamma", "--color", "#ffffff", "--relay", first.relay,
            code=3, contains="already assigned")
    command("config", "Alpha", "--workdir", "/etc", code=3, contains="inside the shared workspace")
    restrictive = WORKSPACE / "restrictive"
    restrictive.mkdir(mode=0o700)
    command("config", "Alpha", "--workdir", str(restrictive), code=3,
            contains="not accessible")
    owner_denied = WORKSPACE / "owner-denied"
    owner_denied.mkdir()
    os.chown(owner_denied, first.uid, gid)
    owner_denied.chmod(0o577)
    execute(["/usr/bin/setfacl", "-m", f"u:{operator.pw_uid}:rwx", str(owner_denied)])
    as_python(a, gid, "import os,sys; assert not os.access(sys.argv[1], os.W_OK)", owner_denied)
    command("config", "Alpha", "--workdir", str(owner_denied), code=3, contains="assigned box account")
    named_denied = WORKSPACE / "named-denied"
    named_denied.mkdir()
    os.chown(named_denied, 0, gid)
    named_denied.chmod(0o770)
    execute(["/usr/bin/setfacl", "-m", f"u:{operator.pw_uid}:rwx,u:{first.uid}:r-x", str(named_denied)])
    as_python(a, gid, "import os,sys; assert not os.access(sys.argv[1], os.W_OK)", named_denied)
    command("config", "Alpha", "--workdir", str(named_denied), code=3, contains="assigned box account")
    owner_denied.rmdir()
    named_denied.rmdir()
    (WORKSPACE / "escape").symlink_to("/etc")
    command("config", "Alpha", "--workdir", str(WORKSPACE / "escape"), code=3)
    command("config", "Alpha", "--name", "Renamed", "--color", "#abcdef",
            "--relay", "se-got-wg-003", "--workdir", str(WORKSPACE / "collab"))
    updated = management.load_box(first.id)
    check((updated.uid, updated.gid, updated.subuid, updated.subgid, updated.home) ==
          (first.uid, first.gid, first.subuid, first.subgid, first.home),
          "Metadata config recreated identity")
    check(updated.name == "Renamed" and updated.color == "#abcdef", "Metadata update failed")
    # Refuse each foreign desktop resource individually, keep the canonical
    # new name, then repair all generated resources through the public ID.
    from agy_box_cli import desktop, resolver
    desktop_root = Path(operator.pw_dir) / ".local/share"
    for index, relative in enumerate(desktop.render(updated.id, updated.name, updated.color)):
        resource = desktop_root / relative
        previous = resource.read_text()
        foreign = "synthetic operator-owned non-manager resource\n"
        resource.write_text(foreign)
        name = f"Renamed {index + 1}"
        command("config", updated.id, "--name", name, code=3, contains="Configuration saved. Desktop update pending")
        updated = management.load_box(updated.id)
        check(updated.name == name and resource.read_text() == foreign,
              "Failed publication discarded the canonical name or changed a foreign file")
        resource.write_text(previous)
        command("config", updated.id)
        for path, content in desktop.render(updated.id, updated.name, updated.color).items():
            check((desktop_root / path).read_text() == content,
                  "Retry left a desktop resource with a stale name")
    print("PASS: public canonical rename recovers from each native desktop publication refusal", flush=True)

    command("init", "--operator", OPERATOR, "--dns-address", "9.9.9.9", "--dns-name", "dns.quad9.net",
            contains="Authenticated DNS dns.quad9.net via 9.9.9.9")
    command("init", "--operator", OPERATOR, contains="Authenticated DNS dns.quad9.net via 9.9.9.9")
    command("init", "--operator", OPERATOR, "--dns-reset", contains="Authenticated DNS one.one.one.one")
    check(resolver.load_upstream() == resolver.Upstream(), "Explicit DNS reset retained the saved override")
    print("PASS: public initialization preserves a saved DNS override unless explicitly reset", flush=True)
    # Unsupported entries prevent traversal before the first ACL write.
    # A later native write failure remains retryable and does not bar Stop.
    from agy_box_cli import workspace
    repair_file = WORKSPACE / "a-repair-file"
    repair_file.write_text("synthetic repair content")
    repair_file.chmod(0o600)
    special = WORKSPACE / "z-repair-fifo"
    os.mkfifo(special)
    repair_args = ("init", "--operator", OPERATOR, "--approve-workspace", "--repair-existing")
    try:
        command(*repair_args, code=3, contains="refuses special")
        check(stat.S_IMODE(repair_file.stat().st_mode) == 0o600,
              "Preflight changed a file before rejecting the approved repair scope")
    finally:
        special.unlink()
    native_apply = workspace._apply
    calls = 0
    def interrupt_repair(fd, operator_uid, project_gid):
        nonlocal calls
        calls += 1
        if calls == 2:
            raise NativeError("synthetic mid-pass workspace repair interruption")
        return native_apply(fd, operator_uid, project_gid)
    with patch.object(workspace, "_apply", side_effect=interrupt_repair):
        try:
            management.initialize(OPERATOR, str(WORKSPACE), True, True)
        except NativeError:
            pass
        else:
            raise AssertionError("Native workspace repair interruption did not take effect")
    check((Path(config.STATE_DIR) / management.INIT_PENDING).is_file(),
          "Interrupted optional repair lost its scoped intent")
    command("stop", updated.id, contains="Owned execution")
    command(*repair_args, contains="Identity foundation initialized")
    repair_file.unlink()
    command("list", contains="IDENTITY_READY")
    execute(["/usr/sbin/usermod", "-a", "-G", config.PROJECT_GROUP, OTHER])
    command("list", code=3, contains="Unexpected collaboration-group membership")
    execute(["/usr/bin/gpasswd", "-d", OTHER, config.PROJECT_GROUP])
    command("list", contains="IDENTITY_READY")
    command("create", "--resume", pending_id, code=3, contains="No recoverable creation")
    command("list", account=a, groups=(gid,), code=3, contains="sudo")
    command("init", "--operator", OPERATOR, "--workspace", str(WORKSPACE),
            account=a, groups=(gid,), code=3, contains="sudo")

    # Actual sudo invocation, not merely a string or visudo syntax test.
    sudo = ["/usr/bin/sudo", "-n", "--", LAUNCHER]
    execute([*sudo, "open", first.id], account=operator, groups=(gid,),
            code=3, contains="Select a published relay")
    for account, groups, argv in (
        (outsider, (), ["open", first.id]),
        (a, (gid,), ["open", first.id]),
        (operator, (gid,), ["open", first.id, "extra"]),
        (operator, (gid,), ["exec", first.id]),
        (operator, (gid,), ["open", "../etc"]),
    ):
        result = execute([*sudo, *argv], account=account, groups=groups, code=None)
        check(result.returncode != 0 and "agy-box-cli-launch:" not in result.stderr,
              "Sudo allowed an unauthorized caller or arguments")
    execute([LAUNCHER, "open", first.id], account=a, groups=(gid,),
            code=3, contains="authorized sudo")
    execute([LAUNCHER, "open", first.id], code=3, contains="not the designated operator")
    execute([LAUNCHER, "open", first.id, "extra"], code=3, contains="only open")
    command("open", first.id, code=3, contains="no changes made")
    for box in (updated, second):
        for relative, content in desktop.render(box.id, box.name, box.color).items():
            resource = Path(operator.pw_dir) / ".local/share" / relative
            check(resource.read_text() == content and resource.stat().st_uid == operator.pw_uid,
                  "Incorrect operator-owned desktop resource")
    check(not (Path(operator.pw_dir) / ".config/konsolerc").exists(),
          "Manager altered administrator default Konsole profile")
    command("config", updated.id, "--name", "日本語")
    updated = management.load_box(updated.id)
    entries = json.loads(command("list", "--json").stdout)
    expected_keys = {"id", "name", "color", "relay", "provisioning", "creation_pending", "runtime"}
    check(all(set(row) == expected_keys for row in entries)
          and [row["name"] for row in entries if row["id"] == updated.id] == ["日本語"],
          "Installed JSON selection schema or Unicode name differs from the documented interface")
    header = command("list").stdout.splitlines()[0].split("\t")
    check({"NETWORK", "LAST_EXIT", "CHECKED_AT_EPOCH", "OBSERVED_AT_EPOCH", "ENABLED"} <= set(header),
          "Installed text List lost its connectivity fields")
    shortcut = desktop_root / "applications" / (desktop.PREFIX + updated.id + ".desktop")
    def open_from_pty(reference, expected):
        master, slave = pty.openpty()
        try:
            result = subprocess.run([CLI, "open", reference], stdin=slave, stdout=slave,
                                    stderr=subprocess.PIPE, text=True, timeout=15, cwd="/",
                                    env={"HOME": operator.pw_dir, "LANG": "C.UTF-8", "PATH": "/usr/bin"},
                                    user=operator.pw_uid, group=operator.pw_gid, extra_groups=[gid])
            check(result.returncode == 3 and expected in result.stderr,
                  "Installed ordinary launch did not reach its expected fixed refusal")
        finally:
            os.close(slave)
            os.close(master)
    open_from_pty("日本語", "Select a published relay")
    backup = shortcut.with_suffix(".desktop.disabled")
    shortcut.rename(backup)
    try:
        open_from_pty("日本語", "Unknown or ambiguous box name")
        open_from_pty(updated.id, "Select a published relay")
    finally:
        backup.rename(shortcut)
    print("PASS: installed Unicode name and missing-shortcut ID fallback, documented JSON and text schemas", flush=True)
    print("PASS: operator-owned fixed-ID launchers, profiles, colors and icons; default profile unchanged", flush=True)
    print("PASS: real sudo passwordless operator-only fixed action, malformed arguments denied, unassigned launch refused",
          flush=True)
    import runpy
    runpy.run_path(str(Path(__file__).with_name("baseline_ci.py")))["identity_suite"](cfg, updated, second)
    runpy.run_path(str(Path(__file__).with_name("conversation_ci.py")))["exercise"](cfg, updated, second)
    runpy.run_path(str(Path(__file__).with_name("transfer_ci.py")))["exercise"](cfg, updated, second)
    runpy.run_path(str(Path(__file__).with_name("lifecycle_ci.py")))["identity_suite"](cfg, updated, second)


if __name__ == "__main__":
    main()
