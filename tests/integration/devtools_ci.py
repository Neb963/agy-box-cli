"""DEV-01/02: native registry, rootless OCI lifecycle and independent observations.

Only disposable synthetic image content. Pull and build occur inside ordinary
box PTYs; no privileged or host container engine creates the test image.
"""
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import pwd
import shutil
import socket
import socketserver
import stat
import subprocess
import sys
import tarfile
import threading
import time

from agy_box_cli import activation, execution, gateway, management, runtime
from agy_box_cli.config import SUBID_COUNT
from agy_box_cli.network_policy import WG

PORT = 38113
HOST_PORT = 38114
REGISTRY = "registry.p13.agy-ci.net/p13/fixture"


def check(ok, message):
    if not ok:
        raise AssertionError(message)


def sha(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def json_bytes(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=True).encode()


def prepare_registry(directory):
    registry = directory / "p13-registry"
    registry.mkdir(mode=0o700)
    binary = registry / "probe"
    result = subprocess.run(["/usr/bin/gcc", "-O2", "-static", "-Wall", "-Wextra",
                             str(Path(__file__).with_name("devtools_probe.c")), "-o", str(binary)],
                            capture_output=True, timeout=90)
    check(result.returncode == 0, "Static synthetic image compiler failed: "
          + result.stderr.decode(errors="replace")[-1500:])
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for directory_name in ("etc", "run", "tmp", "var", "dev", "proc", "sys", "root", "bin", "project"):
            item = tarfile.TarInfo(directory_name)
            item.type = tarfile.DIRTYPE
            item.mode = 0o1777 if directory_name == "tmp" else 0o755
            archive.addfile(item)
        for name, data, mode in (
                ("probe", binary.read_bytes(), 0o755),
                ("etc/passwd", b"root:x:0:0:root:/root:/bin/sh\n", 0o644),
                ("etc/group", b"root:x:0:\n", 0o644),
                ("etc/nsswitch.conf", b"hosts: files dns\npasswd: files\ngroup: files\n", 0o644),
                ("etc/os-release", b'ID=p13-fixture\nNAME="Disposable synthetic image"\n', 0o644)):
            item = tarfile.TarInfo(name)
            item.mode = mode
            item.size = len(data)
            archive.addfile(item, io.BytesIO(data))
    raw = stream.getvalue()
    layer = gzip.compress(raw, mtime=0)
    config = json_bytes({
        "architecture": "amd64", "os": "linux",
        "config": {"Entrypoint": ["/probe"], "Env": ["PATH=/bin:/usr/bin"], "WorkingDir": "/"},
        "rootfs": {"type": "layers", "diff_ids": [sha(raw)]},
        "history": [{"created_by": "P13 synthetic static fixture"}]})
    manifest = json_bytes({
        "schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {"mediaType": "application/vnd.oci.image.config.v1+json",
                   "digest": sha(config), "size": len(config)},
        "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                    "digest": sha(layer), "size": len(layer)}]})
    for blob in (config, layer, manifest):
        (registry / sha(blob)).write_bytes(blob)
    (registry / "manifest-digest").write_text(sha(manifest))
    binary.unlink()
    print("Synthetic OCI manifest and layer prepared, no privileged image engine", flush=True)


def ubuntu_limit(cfg, box):
    """Known independently reproducible Ubuntu userns AppArmor restriction.

    The real Fedora guest may never take this branch. No successful container
    result is inferred from this limitation; the remaining Linux checks run.
    """
    if not any(line == "ID=ubuntu" for line in Path("/etc/os-release").read_text().splitlines()):
        return False
    restriction = Path("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
    if not restriction.is_file() or restriction.read_text().strip() != "1":
        return False
    control = subprocess.run(["/usr/bin/unshare", "--user", "--map-root-user",
                             f"--map-users=1:{box.subuid}:65536",
                             f"--map-groups=1:{box.subgid}:65536",
                             "/usr/bin/unshare", "--net", "/usr/bin/true"],
                            user=box.uid, group=box.gid, extra_groups=[cfg.project_gid],
                            cwd="/", capture_output=True, timeout=20)
    if control.returncode and b"Operation not permitted" in control.stderr:
        print("LIMITATION: independent unprivileged nested network namespace denied by Ubuntu AppArmor; "
              "mandatory actual Podman workload runs on Fedora enforcing V", flush=True)
        return True
    check(control.returncode == 0, "Independent rootless network control failed unexpectedly")
    return False


def verify_repair(cfg, a, b, sa, sb):
    path = Path(cfg.workspace_root) / "p13-repair"
    sa.run("from pathlib import Path\np=Path(" + repr(str(path)) +
           ")\np.mkdir()\nf=p/'restrictive';f.write_text('a');f.chmod(0o600)")
    sb.run("from pathlib import Path\np=Path(" + repr(str(path / "restrictive")) +
           ")\ntry: p.read_text()\nexcept PermissionError: pass\nelse: raise AssertionError('Restrictive mode unexpectedly readable')")
    # Actual explicitly approved workspace repair, not a periodic chmod.
    management.initialize(cfg.operator, cfg.workspace_root, True, True)
    sb.run("from pathlib import Path\np=Path(" + repr(str(path / "restrictive")) +
           ")\np.write_text(p.read_text()+'b')")
    operator = pwd.getpwnam(cfg.operator)
    result = subprocess.run([sys.executable, "-I", "-c",
                             "from pathlib import Path; import sys; p=Path(sys.argv[1]);"
                             "p.write_text(p.read_text()+'o')", str(path / "restrictive")],
                            user=operator.pw_uid, group=operator.pw_gid, extra_groups=[],
                            capture_output=True, timeout=10)
    check(result.returncode == 0 and (path/"restrictive").read_text() == "abo",
          "Approved scoped ACL repair did not restore actual collaborator writes")
    print("PASS: restrictive mode denied second box, approved scoped repair restored box and operator edits", flush=True)


def work(session, script, mode, *args, timeout=160):
    command = [sys.executable, "-I", str(script), mode, *map(str, args)]
    result = session.run("import subprocess\nsubprocess.run(" + repr(command) +
                         ",check=True,timeout=" + str(timeout-5) + ")", timeout=timeout)
    check(("PASS: P13 native box workload " + mode).encode() in result,
          "Native box workload did not report required assertions")
    print("PASS: P13 native box workload " + mode, flush=True)


def proc_record(pid):
    root = Path("/proc") / str(pid)
    status = root.joinpath("status").read_text()
    uid = tuple(int(value) for value in next(line for line in status.splitlines()
                                            if line.startswith("Uid:")).split()[1:])
    group = execution._proc_group(pid)
    namespace = root.joinpath("ns/net").stat().st_ino
    exe = root.joinpath("exe").readlink().name
    return uid, group, namespace, exe


def process_ids(box):
    result = {}
    for path in Path("/proc").iterdir():
        if not path.name.isdecimal():
            continue
        try:
            uid, group, namespace, exe = proc_record(int(path.name))
            if any(value == box.uid or box.subuid <= value < box.subuid + SUBID_COUNT for value in uid):
                result[int(path.name)] = (uid, group, namespace, exe)
        except (FileNotFoundError, ProcessLookupError, PermissionError, StopIteration):
            continue
    return result


def observe_processes(box):
    record = activation._runtime(box.id)
    parent = Path("/run/netns", record.link.namespace).stat().st_ino
    initial = Path("/proc/self/ns/net").stat().st_ino
    data = json.loads((Path(runtime.path(box)) / "run/user" / str(box.uid) / "p13-pids.json").read_text())
    check(set(data) == {"p13-pasta", "p13-host"}, "Missing container PID observations")
    processes = process_ids(box)
    execution.verify_processes(box, execution.units(box))
    check(parent != initial, "Box parent namespace is initial host")
    for name, pids in data.items():
        for key in ("pid", "conmon", "engine"):
            check(pids[key] in processes, "Native container/engine/helper process absent")
            _, cgroup, net, exe = processes[pids[key]]
            check(cgroup.startswith(execution.cgroup(box.id) + "/agy-box-cli-shell-"),
                  "Native container or helper escaped delegated box service")
            check(net != initial, "Native container or helper reached initial host namespace")
            if key == "pid":
                check((net == parent) == (name == "p13-host"), "Incorrect native container network namespace")
                maps = Path(f"/proc/{pids[key]}/uid_map").read_text().splitlines()
                rows = [tuple(map(int, row.split())) for row in maps]
                check((0, box.uid, 1) in rows and (1, box.subuid, SUBID_COUNT) in rows,
                      "Native rootless container UID mapping does not match box")
                gids = [tuple(map(int, row.split())) for row in
                        Path(f"/proc/{pids[key]}/gid_map").read_text().splitlines()]
                check((0, box.gid, 1) in gids and (1, box.subgid, SUBID_COUNT) in gids,
                      "Native rootless container GID mapping does not match box")
            else:
                check(net == parent, "Engine/conmon is outside parent box namespace")
                check(exe.startswith("conmon" if key == "conmon" else "podman"),
                      "Unexpected native engine/helper executable")
    helpers = [value for value in processes.values()
               if value[3].startswith(("pasta", "passt"))]
    check(helpers, "No actual native pasta helper process")
    for _, cgroup, namespace, _ in helpers:
        check(cgroup.startswith(execution.cgroup(box.id) + "/agy-box-cli-shell-")
              and namespace != initial, "Pasta helper escaped box cgroup or initial network")
    print("PASS: actual Podman/conmon/pasta and container PID maps, delegated cgroups, "
          "parent vs child network namespaces; no initial host namespace", flush=True)
    return set(processes)


class HostListener(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class InitialHost(socketserver.BaseRequestHandler):
    def handle(self):
        self.server.hits += 1
        self.request.sendall(b"initial-host\n")


def label(path):
    try:
        return os.getxattr(path, "security.selinux")
    except OSError:
        return None


def exercise(directory, fixture, cfg, a, b, Session, sessions):
    # The preceding data regression leaves both boxes stopped. The same
    # fixture subsequently verifies native GitHub provisioning and Git.
    for box in (a, b):
        management.stop(box.id)
    sa, sb = Session(a, cfg), Session(b, cfg)
    sessions.extend((sa, sb))
    verify_repair(cfg, a, b, sa, sb)
    if ubuntu_limit(cfg, a):
        for box in (a, b):
            management.stop(box.id)
        sa.close()
        sb.close()
        return
    script = Path(cfg.workspace_root) / "p13-devtools-worker.py"
    check(not script.exists(), "Unexpected existing worker fixture")
    script.write_bytes(Path(__file__).with_name("devtools_worker.py").read_bytes())
    script.chmod(0o644)
    image = REGISTRY + "@" + (directory / "p13-registry/manifest-digest").read_text()
    observed = fixture.observe(directory)
    prior = len(observed)
    dns_file = directory / "dns-observed"
    dns_prior = len(dns_file.read_text().splitlines())
    registry_file = directory / "registry-observed"
    host = HostListener(("0.0.0.0", PORT), InitialHost)
    host.hits = 0
    thread = threading.Thread(target=host.serve_forever, daemon=True)
    thread.start()
    outer = inner = box_capture = None
    try:
        if Path("/sys/fs/selinux/enforce").exists():
            for box in (a, b):
                for name, destination in (("tmp", "/tmp"), ("var-tmp", "/var/tmp"), ("shm", "/dev/shm")):
                    expected = subprocess.check_output(["/usr/sbin/matchpathcon", "-n", destination],
                                                       timeout=10).strip()
                    actual = label(Path(runtime.path(box)) / name)
                    check(actual is not None and actual.rstrip(b"\0") == expected,
                          "Private mount source lacks stock SELinux context: " + name)
                for name in ("stub-resolv.conf", "resolv.conf"):
                    destination = "/run/systemd/resolve/" + name
                    expected = subprocess.check_output(["/usr/sbin/matchpathcon", "-n", destination],
                                                       timeout=10).strip()
                    actual = label(Path(runtime.path(box)) / ("run/systemd/resolve/" + name))
                    check(actual is not None and actual.rstrip(b"\0") == expected,
                          "Private resolver source lacks stock SELinux context: " + name)
            print("PASS: verified stock private temp and resolver source labels under enforcing SELinux", flush=True)
        with socket.create_connection(("127.0.0.1", PORT), timeout=2) as connection:
            check(connection.recv(32) == b"initial-host\n", "Initial host positive listener unavailable")
        check(host.hits == 1, "Initial host listener observation missing")
        outer = fixture.capture(directory, None, fixture.OUTER, "p13-outer.pcap")
        inner = fixture.capture(directory, fixture.PEER, fixture.PEER_WG, "p13-inner.pcap")
        link_a, link_b = (activation._runtime(box.id).link for box in (a, b))
        box_capture = fixture.capture(directory, link_a.namespace, link_a.peer, "p13-box.pcap")
        time.sleep(.4)
        work(sa, script, "pull", image, "alpha", fixture.EXIT_C, timeout=310)
        work(sb, script, "pull", image, "beta", fixture.EXIT_B, timeout=310)
        work(sa, script, "start", "alpha", timeout=180)
        work(sb, script, "start", "beta", timeout=180)
        old_a = observe_processes(a)
        old_b = observe_processes(b)
        check(old_a.isdisjoint(old_b), "Container processes shared between identities")
        work(sa, script, "network", "alpha", fixture.EXIT_C, link_b.client, timeout=150)
        work(sb, script, "network", "beta", fixture.EXIT_B, link_a.client, timeout=150)
        check(host.hits == 1, "Container contacted independent initial host listener")
        # Independent endpoint/DNS/registry records, not only CLI output.
        logs = registry_file.read_text().splitlines()
        for source in (fixture.EXIT_C, fixture.EXIT_B):
            check(source + " GET manifest" in logs and source + " GET blob" in logs,
                  "Actual registry pull not observed through assigned SOCKS exit")
        dns = dns_file.read_text().splitlines()[dns_prior:]
        for source, tag in ((fixture.EXIT_C, "alpha"), (fixture.EXIT_B, "beta")):
            for kind in ("pasta", "host", "build", "live-pasta", "live-host"):
                check(any(row == f"{source} p13-{kind}-{tag}.agy-ci.net 1" for row in dns),
                      f"Independent authenticated DNS observation missing for {kind}-{tag}")
        flows = fixture.observe(directory)[prior:]
        for endpoint in (fixture.EP_C, fixture.EP_B):
            check(f"{endpoint} {fixture.TARGET} 18080" in flows
                  and f"{endpoint} {fixture.TARGET} 443" in flows,
                  "Native image/traffic missing from independent SOCKS observation")
        print("PASS: actual digest-pinned TLS registry pull, native build/run, distinct pasta and host-mode exits, "
              "authenticated container DNS and same local port in both boxes", flush=True)
        # One explicitly authorized, box-owned project subtree; never the
        # whole collaboration root. Verify DAC and actual Fedora labels.
        project = Path(cfg.workspace_root) / "p13-container-project"
        root_label = label(cfg.workspace_root)
        unrelated_label = label(Path(cfg.workspace_root) / "p13-repair")
        work(sa, script, "shared", project)
        file = project / "from-container"
        check(file.stat().st_uid == a.uid and file.stat().st_gid == cfg.project_gid,
              "Container bind mount changed shared ownership")
        if Path("/sys/fs/selinux/enforce").exists():
            check(Path("/sys/fs/selinux/enforce").read_text().strip() == "1"
                  and b":container_file_t:" in (label(file) or b""),
                  "Native scoped container SELinux label or enforcing state missing")
        check(label(cfg.workspace_root) == root_label
              and label(Path(cfg.workspace_root) / "p13-repair") == unrelated_label,
              "Shared root or unrelated subtree relabeled")
        sb.run("from pathlib import Path\np=Path(" + repr(str(file)) + ")\np.write_text(p.read_text()+'beta\\n')")
        operator = pwd.getpwnam(cfg.operator)
        result = subprocess.run([sys.executable, "-I", "-c",
                                 "from pathlib import Path; import sys; p=Path(sys.argv[1]); p.write_text(p.read_text()+'operator\\n')",
                                 str(file)], user=operator.pw_uid, group=operator.pw_gid,
                                extra_groups=[], capture_output=True, timeout=10)
        check(result.returncode == 0 and file.read_text() == "rootless container\nbeta\noperator\n",
              "Shared keep-id container output not editable by both boxes and operator")
        print("PASS: authorized shared :z project only, keep-id UID/GID, actual collaborator edits", flush=True)
        # Native helpers stay alive after ordinary PTY close and subsequent tab
        # sees same rootless storage/runtime. No user manager is created.
        sa.close(exit_shell=True)
        check(execution.lifecycle(a) == "RUNNING", "Closing terminal killed detached containers")
        replacement = Session(a, cfg)
        sessions.append(replacement)
        sa = replacement
        work(sa, script, "cross_tab", "alpha", fixture.EXIT_C)
        check(old_a & set(process_ids(a)), "Detached native process identity not retained")
        observe_processes(a)
        print("PASS: native cross-tab exec and assigned exit after original PTY close", flush=True)
        # Actual tunnel loss while both native engines/containers remain active.
        fixture.ipcmd("-n", gateway.GATEWAY, "link", "set", WG, "down")
        try:
            before = len(fixture.observe(directory))
            work(sa, script, "offline", "alpha", timeout=195)
            work(sb, script, "offline", "beta", timeout=195)
            check(len(fixture.observe(directory)) == before,
                  "Tunnel loss allowed an alternate SOCKS destination")
        finally:
            fixture.ipcmd("-n", gateway.GATEWAY, "link", "set", WG, "up")
        check(host.hits == 1, "Container contacted initial host during failure")
        fixture.terminate(box_capture)
        box_capture = None
        fixture.terminate(inner)
        inner = None
        fixture.terminate(outer)
        outer = None
        outer_text = fixture.capture_text(directory, "p13-outer.pcap")
        inner_text = fixture.capture_text(directory, "p13-inner.pcap")
        box_text = fixture.capture_text(directory, "p13-box.pcap")
        check("192.0.2.2.51820" in outer_text and "UDP" in outer_text
              and fixture.TARGET not in outer_text and "44.55.66." not in outer_text,
              "Container cleartext traffic reached outer host link")
        check(fixture.TARGET not in inner_text and "44.55.66." not in inner_text
              and fixture.EP_C + ".1080" in inner_text and fixture.EP_B + ".1080" in inner_text,
              "Container traffic escaped SOCKS-only tunnel policy")
        check(fixture.TARGET + ".443" in box_text and not any(
            "UDP" in row and fixture.TARGET in row for row in box_text.splitlines()),
              "Direct container UDP escaped box gate or positive TLS traffic missing")
        # Stop must clean all native helpers, including sub-UID children and
        # persistent rootless pause. B's detached local service survives A.
        a_pids = set(process_ids(a))
        management.stop(a.id)
        check(not process_ids(a) and not Path(runtime.path(a)).exists()
              and activation._runtime(a.id) is None and execution.lifecycle(a) == "STOPPED",
              "Stop left rootless engine/helper processes or runtime")
        check(all(not Path(f"/proc/{pid}").exists() for pid in a_pids), "Owned native process survived stop")
        work(sb, script, "local", "beta")
        management.stop(b.id)
        check(not process_ids(b) and not Path(runtime.path(b)).exists(), "B rootless runtime survived stop")
        sa.close()
        sb.close()
        sa, sb = Session(a, cfg), Session(b, cfg)
        sessions.extend((sa, sb))
        work(sa, script, "reopen")
        work(sb, script, "reopen")
        print("PASS: actual detached container survival, tunnel-loss fail-closed and independent captures, "
              "full owned stop and private image storage reuse after reopen", flush=True)
    except BaseException:
        # Only the disposable synthetic guest/runner is inspected. Bounded
        # relevant AVCs help diagnose native policy without disabling it.
        if Path("/sys/fs/selinux/enforce").exists():
            for argv in (["/usr/bin/journalctl", "--no-pager", "-k", "-g", "avc:.*denied", "-n", "30"],
                         ["/usr/bin/journalctl", "--no-pager", "_TRANSPORT=audit", "-g",
                          "avc:.*denied", "-n", "30"]):
                result = subprocess.run(argv, capture_output=True, text=True, timeout=15)
                print("Synthetic native-policy diagnostics:", result.stdout[-8000:], flush=True)
        raise
    finally:
        fixture.terminate(box_capture)
        fixture.terminate(inner)
        fixture.terminate(outer)
        host.shutdown()
        thread.join(timeout=3)
        host.server_close()
        for box in (a, b):
            management.stop(box.id)
        sa.close()
        sb.close()
        script.unlink()
