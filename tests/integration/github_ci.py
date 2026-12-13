"""P10: native credential and Git tests with only remote GH auth controlled.

All tokens are disposable deterministic fixture values. Real native gh token
reads, gh setup-git, Git helper, Secret Service, systemd, network and Git HTTP
backend are exercised. No real GitHub request or workflow token is used.
"""
import contextlib
from concurrent.futures import ThreadPoolExecutor
import hashlib
import io
import os
from pathlib import Path
import pwd
import runpy
import subprocess
import sys
import threading
import time
from unittest.mock import patch

from agy_box_cli import cli, credentials, execution, github, management, relay, runtime
from agy_box_cli.state import StateError, mutation_lock

LOGIN = "synthetic-ci"
ACCOUNT = github.Account(LOGIN, "Synthetic Author", "synthetic@example.invalid")


def value(revision):
    return hashlib.sha256(("P10-disposable-access:" + str(revision)).encode()).hexdigest().encode()


# Executed as the actual box UID inside the private service or the installed
# userspace credential fixture. The only substituted boundary is the remote
# GitHub login/API response; local gh and Git commands run unchanged.
CLIENT = r"""
import hashlib, json, os, stat, subprocess, sys
from pathlib import Path
from agy_box_cli import github as gh, credentials as c
from agy_box_cli.state import StateError
from agy_box_cli.native import Tool
login = 'synthetic-ci'
account = gh.Account(login, 'Synthetic Author', 'synthetic@example.invalid')
def access_value(revision):
    return hashlib.sha256(('P10-disposable-access:' + str(revision)).encode()).hexdigest().encode()

def adapter(mode, revision):
    def run(args, env, **kwargs):
        assert not any(key in env for key in ('GH_TOKEN','GITHUB_TOKEN','GH_DEBUG','GIT_TRACE'))
        token = access_value(revision)
        assert not any(token in arg.encode() for arg in args)
        assert not any(token in val.encode() for val in env.values())
        if args[:3] == [gh.GH, 'auth', 'login']:
            assert args == [gh.GH,'auth','login','--hostname','github.com','--git-protocol','https','--with-token']
            assert kwargs.get('data') == token + b'\n'
            stage = Path(env['GH_CONFIG_DIR'])
            assert stage.parent == Path(os.environ['XDG_RUNTIME_DIR'])
            assert stat.S_IMODE(stage.stat().st_mode) == 0o700
            assert Path(env['GIT_CONFIG_GLOBAL']).parent == stage
            if mode == 'fallback':
                # Model the native CLI's documented successful exit with
                # plaintext fallback. The adapter must reject even if the
                # same secure credential was already present.
                (stage/'hosts.yml').write_bytes(b'github.com:\n    oauth_token: '+token+b'\n')
                return b''
            if mode == 'login-failure':
                raise StateError('Controlled native login rejection')
            for index, user in enumerate((login,'')):
                # Real libsecret, exactly one mutation per slot. If native
                # storage fails, preserve only fixed metadata for diagnosis.
                result = subprocess.run([Tool.SECRET_TOOL.value,'store','--label=P10 disposable credential',
                          'service',gh.SERVICE,'username',user],env=env,input=token,
                          capture_output=True,timeout=30,check=False)
                if result.returncode:
                    reason = c.native_failure(result.stderr, result.returncode)
                    observation = 'UNKNOWN'
                    try:
                        unlocked, locked = gh.keyring_items(user)
                        observation = f'unlocked={len(unlocked)} locked={len(locked)}'
                    except (StateError,OSError):
                        pass
                    Path(os.environ['XDG_RUNTIME_DIR'],'p10-native-store-failure').write_text(
                        f'slot={index} revision={revision} exit={result.returncode} '
                        f'reason={reason} stderr_length={len(result.stderr)} '
                        f'collection={c.collection_status()} items={observation}')
                    raise gh.NativeCredentialError(reason)
            (stage/'hosts.yml').write_bytes(
                b'github.com:\n    git_protocol: https\n    users:\n        synthetic-ci:\n    user: synthetic-ci\n')
            return b''
        if args[:2] == [gh.GH,'api']:
            assert args == [gh.GH,'api','--hostname','github.com','user','--jq','{login,id}']
            return json.dumps({'login':'other-ci' if mode=='wrong-account' else login,'id':123}).encode()
        if args[:3] == [gh.GH,'auth','logout'] and '--help' not in args:
            assert '--no-revoke' in args, 'Remote-revoking logout attempted'
        return gh.quiet(args,env,**kwargs)
    return run

def providers():
    return (c.bus_peer(), c.provider_pid())

def stage_absent():
    runtime = Path(os.environ['XDG_RUNTIME_DIR'])
    assert not list(runtime.glob('github-auth-*'))
    assert not list(runtime.glob('github-remove-*'))

def verify(revision):
    env = gh.clean_env(os.environ)
    env['GH_CONFIG_DIR'] = str(Path.home()/'.config/gh')
    gh.verify_secure(account,access_value(revision),env,providers())
    raw=gh.quiet([gh.GIT,'credential','fill'],env,data=b'protocol=https\nhost=github.com\n\n')
    assert dict(row.split(b'=',1) for row in raw.splitlines() if b'=' in row)[b'password']==access_value(revision)
    assert gh.quiet([gh.GIT,'config','--global','--get','user.name'],env).strip()==b'Synthetic Author'
    assert gh.quiet([gh.GIT,'config','--global','--get','user.email'],env).strip()==b'synthetic@example.invalid'
    assert not gh.quiet([gh.GIT,'config','--global','--get-all','credential.helper'],env,allowed=(0,1))
    assert set(gh.quiet([gh.GIT,'config','--global','--get-all','url.https://github.com/.insteadOf'],env).splitlines())=={b'git@github.com:',b'ssh://git@github.com/'}
    assert not (Path.home()/'.gemini').exists()
    for path in (Path.home()/'.config/gh',Path.home()/'.local/share/keyrings'):
        for entry in path.glob('*'):
            if entry.is_file():
                assert access_value(1) not in entry.read_bytes() and access_value(2) not in entry.read_bytes()
    stage_absent()

def refused(mode, revision):
    target = Path.home()/'.config/gh/hosts.yml'
    previous = target.read_bytes() if target.exists() else None
    try:
        gh.provision_local(account,access_value(revision),providers(),runner=adapter(mode,revision),prompt=False)
    except StateError:
        pass
    else:
        raise AssertionError('Unverified credential provision accepted')
    assert (target.read_bytes() if target.exists() else None)==previous
    stage_absent()

def removed():
    assert not any(any(gh.keyring_items(user)) for user in (login,''))
    assert not (Path.home()/'.config/gh/hosts.yml').exists()
    stage_absent()
"""

LOCAL_INITIALIZE = CLIENT + """
refused('fallback',1)
refused('login-failure',1)
gh.provision_local(account,access_value(1),providers(),runner=adapter('ok',1),prompt=False)
verify(1)
refused('fallback',1)
refused('wrong-account',1)
verify(1)
gh.provision_local(account,access_value(2),providers(),runner=adapter('ok',2),prompt=False)
verify(2)
"""
LOCAL_REOPEN = CLIENT + """
verify(2)
gh.remove_local(login,providers(),runner=adapter('ok',2))
removed()
lookup()
"""


def check(ok, message):
    if not ok:
        raise AssertionError(message)


def source_runner(revision, cfg, before_api=None):
    """External account response double, executed under the real operator UID."""
    def run(args, env, **kwargs):
        if args[0] != github.GH:
            return github.quiet(args, env, **kwargs)
        check(kwargs.get("who", {}).get("user") == cfg.operator_uid, "Source did not use designated operator")
        check(not any(k in env for k in ("GH_TOKEN", "GITHUB_TOKEN", "GH_DEBUG")),
              "Source inherited an ambient credential")
        if args[:2] == [github.GH, "api"]:
            check(args == [github.GH, "api", "--hostname", "github.com", "--include",
                           "user", "--jq", "{login,id}"], "Unexpected source account request")
            if before_api is not None:
                before_api()
            script = ("import os; assert os.getuid()==" + str(cfg.operator_uid) +
                      "; print('HTTP/2 200 OK\\nGitHub-Authentication-Token-Expiration: 2037-01-01 00:00:00 UTC\\n\\n"
                      "{\"login\":\"synthetic-ci\",\"id\":123}')")
        else:
            check(args == [github.GH, "auth", "token", "--hostname", "github.com"],
                  "Unexpected source token request")
            script = ("import hashlib,os; assert os.getuid()==" + str(cfg.operator_uid) +
                      "; print(hashlib.sha256(('P10-disposable-access:'+str(" + str(revision) +
                      ")).encode()).hexdigest())")
        return github.quiet([sys.executable, "-I", "-c", script], env, **kwargs)
    return run


def public(*args, expected=0, contains=None):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        result = cli.main(list(args))
    text = out.getvalue() + err.getvalue()
    check(all(value(n).decode() not in text for n in (1, 2)), "Synthetic credential reached CLI output")
    check(result == expected, "Public GitHub transaction returned " + str(result) +
          ": " + text[-600:])
    if contains:
        check(contains in text, "Public transaction omitted expected diagnostic")
    return text


def fixture_worker(original, credential_fixture, mode, revision):
    """Keep actual service/mount/netns/intent; substitute only remote API."""
    def args(box, record, intent, pids, *, action="provision"):
        native = original(box, record, intent, pids, action=action)
        check(native[-7:-3] == ("/usr/bin/python3", "-I", "-m", "agy_box_cli.github"),
              "Fixed worker command changed")
        code = credential_fixture["CLIENT"] + "\n" + CLIENT + "\n"
        code += "mode=" + repr(mode) + "\nrevision=" + str(revision) + "\n"
        code += """
assert os.getuid()==""" + str(box.uid) + """
assert os.stat('/proc/self/ns/net').st_ino==""" + str(os.stat("/run/netns/" + record.link.namespace).st_ino) + """
assert """ + repr(execution.cgroup(box.id) + "/" + execution.unit_name(intent, "auth")) + """ in Path('/proc/self/cgroup').read_text()
pids=tuple(map(int,sys.argv[2:]))
c.verify_local(*pids)
# Test-only native PAM conversation for synthetic collection initialization.
# Production uses P09's native graphical prompt, never a stored password.
from unittest.mock import patch
failure=Path(os.environ['XDG_RUNTIME_DIR'])/'p10-fixture-failure'
failure.unlink(missing_ok=True)
try:
    state = gh.native_collection_state(pids)
    if state in ('LOCKED','UNINITIALIZED'):
        unlock(password)
    assert c.settled_collection(pids) == 'UNLOCKED', 'Native collection not ready'
except BaseException as error:
    failure.write_text("fixture provider readiness: " + type(error).__name__)
    raise
original=gh.provision_local
def observe(*args,**kwargs):
    try:
        return original(*args,**kwargs)
    except BaseException as error:
        # Fixed StateError messages or class names only; synthetic fixture.
        failure.write_text(str(error) if isinstance(error,StateError) else type(error).__name__)
        raise
remove = gh.remove_local
def observe_remove(*args, **kwargs):
    try:
        return remove(*args, **kwargs)
    except BaseException as error:
        failure.write_text(str(error) if isinstance(error, gh.StageError) else type(error).__name__)
        raise
with patch.object(gh,'provision_local',side_effect=observe), patch.object(gh,'remove_local',side_effect=observe_remove):
    raise SystemExit(gh.worker_main(pids,runner=adapter(mode,revision),action=sys.argv[1]))
"""
        # No real token or raw synthetic value in args; the production pipe
        # and fixed worker_main protocol are unchanged.
        return (*native[:-7], "/usr/bin/python3", "-I", "-c", code, *native[-3:])
    return args


def assert_stage_clean(box):
    base = Path(runtime.path(box)) / "run/user" / str(box.uid)
    check(not list(base.glob("github-auth-*")) and not list(base.glob("github-remove-*")),
          "Credential staging survived transaction")
    target = Path(box.home) / ".config/gh"
    if target.exists():
        for path in target.rglob("*"):
            if path.is_file():
                check(all(value(n) not in path.read_bytes() for n in (1,2)),
                      "Synthetic plaintext reached persistent GitHub configuration")


def git_work(session, *, first):
    body = r"""
from pathlib import Path
import os, subprocess
from agy_box_cli import github as gh
env = gh.clean_env(os.environ)
target=Path.home()/'p10-git-fixture'
def git(*args):
    return gh.quiet([gh.GIT,*args],env,timeout=35)
"""
    if first:
        body += r"""
git('clone','git@github.com:p10-ci.git',str(target))
assert git('-C',str(target),'config','--get','remote.origin.url').strip()==b'git@github.com:p10-ci.git'
(target/'alpha.txt').write_text('alpha\n')
git('-C',str(target),'add','alpha.txt')
git('-C',str(target),'commit','-m','synthetic alpha')
git('-C',str(target),'push','origin','HEAD:refs/heads/main')
"""
    else:
        body += r"""
git('clone','--branch','main','ssh://git@github.com/p10-ci.git',str(target))
assert (target/'alpha.txt').read_text()=='alpha\n'
assert git('-C',str(target),'config','--get','remote.origin.url').strip()==b'ssh://git@github.com/p10-ci.git'
(target/'beta.txt').write_text('beta\n')
git('-C',str(target),'add','beta.txt')
git('-C',str(target),'commit','-m','synthetic beta')
git('-C',str(target),'push','origin','HEAD:refs/heads/main')
"""
    session.run(body, timeout=100)


def contention(cfg, a, b, real_source):
    """Keep the external account preflight waiting while native commands run."""
    from agy_box_cli import lifecycle
    from agy_box_cli.config import STATE_DIR
    from agy_box_cli.state import atomic_write, open_trusted_directory, remove_private_file

    original = github.record(a.id)
    for maintenance in (False, True):
        entered, release = threading.Event(), threading.Event()

        def delayed_api():
            entered.set()
            check(release.wait(48), "Control did not complete while the provider response was delayed")

        with patch.object(github, "source", side_effect=lambda config: real_source(
                config, runner=source_runner(1, cfg, delayed_api))), ThreadPoolExecutor(max_workers=1) as pool:
            refresh = pool.submit(management.refresh_github, a.id)
            renamed = marker = False
            try:
                check(entered.wait(8), "Refresh did not reach the external account request")
                if maintenance:
                    with mutation_lock(timeout=5, operation="package maintenance"), open_trusted_directory(
                            STATE_DIR) as state:
                        check(lifecycle.package_maintenance() is None, "Unexpected maintenance fixture state")
                        evidence = ("7." + "a" * 40 + ".fc44 " + "b" * 64 + "\n").encode()
                        atomic_write(state, lifecycle.PACKAGE_MAINTENANCE, evidence)
                        marker = True
                    expected = "Package maintenance pending"
                else:
                    started = time.monotonic()
                    result = subprocess.run(["/usr/bin/agy-box-cli", "stop", b.id], capture_output=True,
                                            text=True, timeout=25)
                    elapsed = time.monotonic() - started
                    check(result.returncode == 0 and execution.lifecycle(b) == "STOPPED",
                          "Public Stop did not safely finish during another box's source preflight")
                    management.configure(a.id, name=a.name + " contention")
                    renamed = True
                    # The external response is held beyond the normal lock admission budget.
                    release.wait(max(0, 35 - (time.monotonic() - started)))
                    expected = "The box or provisioning state changed"
                check(not refresh.done(), "Refresh returned before release of the source response")
                release.set()
                try:
                    refresh.result(timeout=12)
                except StateError as error:
                    check(expected in str(error), "Refresh returned an unexpected admission result")
                else:
                    raise AssertionError("Refresh published using stale maintenance or identity state")
                check(github.record(a.id) == original, "Refused refresh changed existing credential metadata")
            finally:
                release.set()
                if renamed:
                    management.configure(a.id, name=a.name)
                if marker:
                    with mutation_lock(), open_trusted_directory(STATE_DIR) as state:
                        remove_private_file(state, lifecycle.PACKAGE_MAINTENANCE)
    print(f"PASS: public peer Stop in {elapsed:.3f}s during a 35s source delay; stale identity and maintenance refused",
          flush=True)


def exercise(directory, fixture, cfg, a, b, Session, sessions):
    credential_fixture = runpy.run_path(str(Path(__file__).with_name("credential_ci.py")))
    credential_fixture["pam_fixture"]()
    cbox = None
    original = execution.auth_arguments
    real_source = github.source
    operator = pwd.getpwnam(cfg.operator)
    operator_env = github.clean_env({"HOME": operator.pw_dir, "USER": operator.pw_name,
                                     "LOGNAME": operator.pw_name})
    who = {"user":operator.pw_uid, "group":operator.pw_gid, "extra_groups":[cfg.project_gid]}
    for key, entry in (("user.name", ACCOUNT.name), ("user.email", ACCOUNT.email)):
        github.quiet([github.GIT,"config","--global",key,entry],operator_env,who=who)
    # No actual account in the disposable operator's home. Ambient variables
    # are not a substitute for an explicitly authorized local gh credential.
    with patch.dict(os.environ, {"GH_TOKEN": "synthetic-ambient-value"}):
        try:
            real_source(cfg)
        except StateError:
            pass
        else:
            raise AssertionError("Unconfigured operator source accepted ambient token")
    def source_for(revision):
        return lambda config: real_source(config,runner=source_runner(revision,config))
    @contextlib.contextmanager
    def transaction(mode, revision):
        with patch.object(github,"source",side_effect=source_for(revision)), \
             patch.object(execution,"auth_arguments",side_effect=fixture_worker(original,credential_fixture,mode,revision)):
            yield
    try:
        # A is now assigned C; the original relay A is free. Exercise the
        # actual public create transaction with successful plaintext fallback.
        check(a.relay == "se-got-wg-003" and b.relay == "se-got-wg-002",
              "Unexpected fixture relay allocation")
        def assigned(name, tunnel):
            return relay.Assignment(name,relay.socks_hostname(name),fixture.EP_A)
        with patch.object(relay,"resolve_assignment",side_effect=assigned), transaction("fallback",1):
            public("create","--name","P10 Pending","--color","#abcdef","--relay","se-got-wg-001",
                   expected=3,contains="Creation incomplete")
        records,pending=management._all_records()
        check(len(pending)==1,"Failed GitHub creation lost its durable intent")
        box_id=next(iter(pending))
        cbox=records[box_id]
        check(github.status(box_id)=="INCOMPLETE","Failed provisioning not diagnosed")
        check(not (Path(cbox.home)/".config/gh/hosts.yml").exists(),"Plaintext fallback published")
        assert_stage_clean(cbox)
        public("list",contains="GITHUB_INCOMPLETE")
        refused=subprocess.run(["/usr/bin/sudo","-n","--","/usr/libexec/agy-box-cli-launch","open",box_id],
                               user=operator.pw_uid,group=operator.pw_gid,extra_groups=[cfg.project_gid],
                               capture_output=True,timeout=5)
        check(refused.returncode==3 and b"creation is incomplete" in refused.stderr,
              "Incomplete GitHub creation allowed ordinary box launch")
        with transaction("ok",1):
            public("auth","refresh",box_id,contains="securely provisioned")
            public("auth","refresh",a.id,contains="securely provisioned")
            public("auth","refresh",b.id,contains="securely provisioned")
        check(management.pending_create(box_id) is None and management.load_box(box_id)==cbox,
              "Refresh did not complete original immutable identity")
        for box in (a,b,cbox):
            check(github.status(box.id)=="PROVISIONED_UNVERIFIED","Missing durable secure provision result")
            assert_stage_clean(box)
        print("PASS: fixed native auth service, private pipe, plaintext fallback refusal, incomplete launch denial and explicit creation recovery",flush=True)
        sa,sb,sc=(Session(box,cfg) for box in (a,b,cbox))
        sessions.extend((sa,sb,sc))
        for session in (sa,sb,sc):
            session.run(CLIENT+"\nverify(1)",timeout=35)
        if os.environ.get("AGY_BOX_CONTENTION_CI") == "1":
            contention(cfg, a, b, real_source)
            sb = Session(b, cfg)
            sessions.append(sb)
            sb.run(credential_fixture["CLIENT"] + "\nunlock(password)\n" + CLIENT + "\nverify(1)", timeout=35)
        git_work(sa,first=True)
        git_work(sb,first=False)
        sa.run(r"""
from pathlib import Path
import os
from agy_box_cli import github as gh
target=Path.home()/'p10-git-fixture'
gh.quiet([gh.GIT,'-C',str(target),'pull','--ff-only','origin','main'],gh.clean_env(os.environ),timeout=35)
assert (target/'beta.txt').read_text()=='beta\n'
""",timeout=45)
        observed=(directory/"git-observed").read_text().splitlines()
        for source in (fixture.EXIT_C,fixture.EXIT_B):
            check(any(row==source+" POST git-receive-pack" for row in observed)
                  and any(row==source+" POST git-upload-pack" for row in observed),
                  "Independent peer did not observe native authenticated Git through assigned exit")
        print("PASS: actual TLS Git clone, push, pull and GitHub-only SSH URL rewrite through two independent exits; shared remote strings unchanged",flush=True)
        with transaction("fallback",1):
            public("auth","refresh",a.id,expected=3,contains="GitHub provisioning refused")
        assert_stage_clean(a)
        sa.run(CLIENT+"\nverify(1)",timeout=35)
        with transaction("wrong-account",1):
            public("auth","refresh",a.id,expected=3,contains="GitHub provisioning refused")
        assert_stage_clean(a)
        with transaction("ok",2):
            public("auth","refresh",a.id,contains="securely provisioned")
        sa.run(CLIENT+"\nverify(2)",timeout=35)
        sb.run(CLIENT+"\nverify(1)",timeout=35)
        sc.run(CLIENT+"\nverify(1)",timeout=35)
        check(github.status(a.id)=="PROVISIONED_UNVERIFIED","Refresh did not recover")
        with transaction("ok",2), mutation_lock():
            github.remove_locked(a,cfg)
        sa.run(CLIENT+"\nremoved()",timeout=35)
        sb.run(CLIENT+"\nverify(1)",timeout=35)
        sc.run(CLIENT+"\nverify(1)",timeout=35)
        check(github.record(a.id) is None,"Local removal retained provisioning record")
        print("PASS: actual native keyring refresh, account mismatch refusal, and local-only removal leaving other boxes intact",flush=True)
        # Reopen the remaining private provider after stop; a locked native
        # collection refuses provisioning before any remote adapter call.
        management.stop(cbox.id)
        with patch.object(github,"source",side_effect=source_for(1)):
            public("auth","refresh",cbox.id,expected=3,contains="GitHub provisioning refused")
        assert_stage_clean(cbox)
        with transaction("ok",1):
            public("auth","refresh",cbox.id,contains="securely provisioned")
        reopened=Session(cbox,cfg)
        sessions.append(reopened)
        reopened.run(CLIENT+"\nverify(1)",timeout=35)
        print("PASS: real locked-provider refusal, native unlock and persisted credential recovery",flush=True)
        from agy_box_cli import lifecycle
        management.stop(cbox.id)
        retained = cbox.id
        archived_keys = Path(cbox.home) / ".local/share/keyrings"
        check(any(archived_keys.glob("*.keyring")), "Disposable native keyring missing before retention")
        # Public deletion uses the on-disk retirement contract. Keeping
        # archival credentials never authorizes an ordinary launch.
        public("delete", retained, "--retain", contains="retain complete")
        check(lifecycle.record(retained).phase == "done" and github.record(retained) is not None
              and any(archived_keys.glob("*.keyring")), "Retain erased the archived native credentials")
        public("delete", retained, "--purge", "--confirm", retained, contains="purge complete")
        check(github.record(retained) is None and not Path(cbox.home).exists(),
              "Public purge left local credentials")
        cbox = None
        sb.run(CLIENT+"\nverify(1)",timeout=35)
        print("PASS: public retain archives the encrypted credential; purge removes it locally and preserves the peer", flush=True)
        with patch.object(relay, "resolve_assignment", side_effect=assigned), transaction("ok", 1):
            public("create", "--name", "P10 Independent Create", "--color", "#abcdef",
                   "--relay", "se-got-wg-001")
        active, pending = management._all_records()
        cbox = next(box for box in active.values() if box.name == "P10 Independent Create")
        check(cbox.id != retained and cbox.id not in pending
              and github.status(cbox.id) == "PROVISIONED_UNVERIFIED",
              "Second creation reused a retired identity or left incomplete provisioning")
        second_create = Session(cbox, cfg)
        sessions.append(second_create)
        second_create.run(CLIENT + "\nverify(1)", timeout=35)
        sb.run(CLIENT + "\nverify(1)", timeout=35)
        print("PASS: second native Create after same-ID retry uses a distinct reservation and independent private credentials", flush=True)
    except BaseException:
        for box in (a,b,cbox):
            if box:
                base=Path(runtime.path(box))/"run/user"/str(box.uid)
                for name in ("p10-fixture-failure", "p10-native-store-failure"):
                    failure=base/name
                    if failure.is_file():
                        print("P10 fixture failure:",failure.read_text()[:250],flush=True)
        raise
    finally:
        if cbox is not None:
            management.stop(cbox.id)
        credential_fixture["remove_pam_fixture"]()
