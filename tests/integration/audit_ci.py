"""Validate native audit collection and report fixed, nonsecret AVC categories."""
import re
import subprocess
from collections import Counter
from pathlib import Path
import time


def read(*args, allowed=(0,)):
    result = subprocess.run(args, capture_output=True, timeout=30)
    if result.returncode not in allowed:
        raise AssertionError("Native audit read failed")
    return result.stdout.decode("utf-8", "replace")


status = read("/usr/sbin/auditctl", "-s")
assert re.search(r"^enabled\s+[12]\s*$", status, re.M), "Kernel audit disabled"
assert re.search(r"^lost\s+0\s*$", status, re.M), "Kernel audit lost records"
# Read the actual auditd disk records, not ausearch's boot-time heuristic
# (the guest clock may be corrected after boot).
for attempt in range(10):
    files = sorted(Path("/var/log/audit").glob("audit.log*"))
    raw = ""
    for path in files:
        assert path.is_file() and not path.is_symlink() and path.stat().st_size <= 64 * 1024 * 1024
        raw += path.read_text(errors="replace") + "\n"
    if "agy_box_cli_audit_probe" in raw:
        break
    time.sleep(1)
assert "agy_box_cli_audit_probe" in raw, "Audit sentinel absent from actual log"
# Qualification starts at the most recent validated sentinel (the
# previous-package upgrade fixture may have earlier known denials).
raw = raw.rsplit("agy_box_cli_audit_probe", 1)[1]
records = Counter()
resolver_denials = 0
for line in raw.splitlines():
    if "avc:" not in line or "denied" not in line:
        continue
    permission = re.search(r"denied\s+\{\s*([a-z_ ]+)\s*\}", line)
    command = re.search(r'comm="([a-zA-Z0-9_().-]+)"', line)
    source = re.search(r"scontext=[^: ]+:[^: ]+:([a-zA-Z0-9_]+):", line)
    target = re.search(r"tcontext=[^: ]+:[^: ]+:([a-zA-Z0-9_]+):", line)
    klass = re.search(r"tclass=([a-zA-Z0-9_]+)", line)
    if all((permission, command, source, target, klass)):
        fields = (command[1], permission[1].strip(), source[1], target[1], klass[1])
        records[fields] += 1
        if fields[0] in ("unbound", "(unbound)") or fields[2] == "named_t":
            resolver_denials += 1
    else:
        records[("unclassified",)] += 1
print("AUDIT: verified sentinel and zero lost records; AVC categories", len(records), "records", sum(records.values()), flush=True)
for fields, count in sorted(records.items())[:150]:
    print("AUDIT: AVC", count, *fields, flush=True)
assert resolver_denials == 0, "Unexpected native resolver AVC denials"
