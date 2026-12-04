"""Temporary P17 pre-fix observation harness; modifies tests, never candidate RPM."""
from pathlib import Path
import sys
import textwrap

root = Path(sys.argv[1])
policy = sys.argv[2]
assert policy in ("stock", "updated")


def edit(path, old, new, *, python=False):
    target = root / path
    source = target.read_text()
    assert source.count(old) == 1, (path, old)
    source = source.replace(old, new)
    if python:
        compile(source, str(target), "exec")
    target.write_text(source)


domain = '''
def audit_domain(record, result):
    if record is None:
        print("AUDIT: no recorded network", flush=True)
        return
    for label, unit in (("resolver", resolver._unit(record)), ("proxy", record.link.unit)):
        raw = cmd(Tool.SYSTEMCTL.value, "show", unit,
                  "--property=MainPID,ActiveState,NoNewPrivileges", success=False).stdout
        info = dict(line.split("=", 1) for line in raw.decode().splitlines() if "=" in line)
        pid = int(info.get("MainPID", "0"))
        if pid <= 0:
            print("AUDIT:", label, "inactive", result.state, result.detail, flush=True)
            continue
        try:
            context = Path(f"/proc/{pid}/attr/current").read_text().strip("\\x00\\n")
            flags = Path(f"/proc/{pid}/status").read_text().splitlines()
        except FileNotFoundError:
            print("AUDIT:", label, "process disappeared", flush=True)
            continue
        print("AUDIT:", label, "domain=" + context, "unit_nnp=" + info.get("NoNewPrivileges", "?"),
              *[line for line in flags if line.startswith(("NoNewPrivs:", "CapEff:"))],
              "activation=" + result.state + "/" + result.detail, flush=True)


'''
activate = 'def activate_box(box, expected="ONLINE", detail=None):'
edit("tests/integration/network_ci.py", activate, domain + activate, python=True)
edit("tests/integration/network_ci.py",
     '            result = activation.activate(box)\n        if result.state != expected',
     '            result = activation.activate(box)\n        audit_domain(activation._runtime(box.id), result)\n        if result.state != expected', python=True)

point = '    print("PASS: authenticated TLS resolver + HTTPS exit check, actual NSS and local UDP/TCP DNS via both exits", flush=True)\n'
latency = '''
# Delay only the A exit using the real resolver, NSS and proxy.
marker = directory / "p17-audit-delay"
for delay in (0.5, 2.5, 5.5):
    marker.write_text(str(delay))
    try:
        started = time.monotonic()
        with mutation_lock():
            result = activation.activate(a_box)
            record = activation._runtime(a_box.id)
            audit_domain(record, result)
            print(f"AUDIT: DoT delay={delay}s activation={result.state}/{result.detail} "
                  f"elapsed={time.monotonic()-started:.2f}s gate={record.gate_mode}", flush=True)
            check(record.gate_mode == ("online" if result.state == "ONLINE" else "offline"),
                  "Latency audit failed closed incorrectly")
            check(activation._runtime(b_box.id).gate_mode == "online",
                  "Latency on one exit affected the other")
    finally:
        marker.unlink()
    time.sleep(delay + 0.3)
    a = activate_box(a_box)
print("AUDIT: explicit recovery after each delayed DoT trial succeeded", flush=True)
'''
edit("tests/integration/network_ci.py", point, point + textwrap.indent(latency.lstrip("\n"), "    "), python=True)
edit("tests/integration/network_fixture.py", "import threading\n", "import threading\nimport time\n", python=True)
point = '                name = ".".join(labels).lower()\n'
delay = '''
delay = self.server.directory / "p17-audit-delay"
if self.client_address[0] == EXITS["10.64.0.2"] and delay.is_file():
    time.sleep(float(delay.read_text()))
'''
edit("tests/integration/network_fixture.py", point, point + textwrap.indent(delay.lstrip("\n"), "                "), python=True)

summary = r'''"""Read-only, bounded AVC category summary from a disposable guest."""
import re
import subprocess
from collections import Counter


def read(args, allowed=(0,)):
    r = subprocess.run(args, capture_output=True, timeout=30)
    if r.returncode not in allowed:
        raise RuntimeError("Audit read unavailable")
    return r.stdout.decode("utf-8", "replace")


status = read(["/usr/sbin/auditctl", "-s"])
print("AUDIT: kernel audit status", status.replace("\n", " "), flush=True)
assert re.search(r"^enabled\s+[12]\s*$", status, re.M)
assert re.search(r"^lost\s+0\s*$", status, re.M)
raw = read(["/usr/sbin/ausearch", "-m", "AVC,USER_AVC", "-ts", "boot", "--raw"], (0, 1))
records = Counter()
for line in raw.splitlines():
    if "avc:" not in line or "denied" not in line:
        continue
    permission = re.search(r"denied\s+\{\s*([a-z_ ]+)\s*\}", line)
    comm = re.search(r'comm="([a-zA-Z0-9_().-]+)"', line)
    source = re.search(r"scontext=[^: ]+:[^: ]+:([a-zA-Z0-9_]+):", line)
    target = re.search(r"tcontext=[^: ]+:[^: ]+:([a-zA-Z0-9_]+):", line)
    klass = re.search(r"tclass=([a-zA-Z0-9_]+)", line)
    if all((permission, comm, source, target, klass)):
        records[(comm[1], permission[1].strip(), source[1], target[1], klass[1])] += 1
    else:
        records[("unclassified",)] += 1
print("AUDIT: AVC categories", len(records), "records", sum(records.values()), flush=True)
for fields, count in sorted(records.items())[:100]:
    print("AUDIT: AVC", count, *fields, flush=True)
'''
compile(summary, "p17_audit_summary.py", "exec")
(root / "tests/integration/p17_audit_summary.py").write_text(summary)
extra = '''
timeout 600 dnf -y --setopt=install_weak_deps=False --setopt=timeout=30 install audit
if [[ POLICY == updated ]]; then
  timeout 600 dnf -y --refresh --setopt=timeout=30 upgrade selinux-policy selinux-policy-targeted
fi
systemctl start auditd.service
rpm -q unbound redsocks selinux-policy-targeted systemd
matchpathcon -n /usr/sbin/unbound /usr/sbin/redsocks
/usr/sbin/auditctl -s
audit_report() {
  rc=$?
  trap - EXIT
  set +e
  python3 -I /home/fedora/agy-box-cli-ci/p17_audit_summary.py
  audit_rc=$?
  if (( rc != 0 )); then exit "$rc"; fi
  exit "$audit_rc"
}
trap audit_report EXIT
'''
point = '  modprobe wireguard\n  AGY_BOX_CI=1 python3 -I /home/fedora/agy-box-cli-ci/network_ci.py'
edit("scripts/fedora_guest.sh", point, textwrap.indent(extra.lstrip("\n").replace("POLICY", policy), "  ") + point)
print("AUDIT: generated test-only probes against unchanged candidate")
