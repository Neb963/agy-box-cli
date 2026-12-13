"""Validate native audit collection and report fixed, nonsecret AVC categories."""
import re
import secrets
import subprocess
import sys
from collections import Counter
from pathlib import Path
import time

WINDOW = Path("/run/agy-box-ci-audit-window")


def observe_domain(label, pid, *, expected=None):
    """Report the actual already-verified native service's SELinux domain."""
    enforce = Path("/sys/fs/selinux/enforce")
    if not enforce.exists():
        return None  # Linux and Fedora userspace suites have no enforcing kernel.
    assert enforce.read_text().strip() == "1", "Native domain observation requires enforcing SELinux"
    context = Path(f"/proc/{int(pid)}/attr/current").read_text().strip("\0\n").split(":")
    assert len(context) >= 4 and re.fullmatch(r"[a-zA-Z0-9_]+", context[2]), "Invalid native SELinux domain"
    if expected is not None:
        assert context[2] == expected, "Native service domain mismatch"
    print("SELinux native domain:", label, context[2], flush=True)
    return context[2]


def parse_avc(line):
    if "avc:" not in line or "denied" not in line:
        return None
    permission = re.search(r"denied\s+\{\s*([a-z0-9_ ]+)\s*\}", line)
    command = re.search(r'\bcomm=(?:"([^"]+)"|([a-fA-F0-9]+))', line)
    source = re.search(r"scontext=[^: ]+:[^: ]+:([a-zA-Z0-9_]+):", line)
    target = re.search(r"tcontext=[^: ]+:[^: ]+:([a-zA-Z0-9_]+):", line)
    klass = re.search(r"tclass=([a-zA-Z0-9_]+)", line)
    name = "UNKNOWN"
    if command:
        try:
            candidate = command[1] or bytes.fromhex(command[2]).decode("ascii")
            if re.fullmatch(r"[a-zA-Z0-9_().-]{1,32}", candidate):
                name = candidate
        except (ValueError, UnicodeError):
            pass
    fields = (name, permission[1].strip() if permission else "UNKNOWN",
              source[1] if source else "UNKNOWN", target[1] if target else "UNKNOWN",
              klass[1] if klass else "UNKNOWN")
    # Attribute resolver transition failures even when comm was hex encoded,
    # absent, or truncated. No raw audit paths/arguments are emitted.
    resolver = (name in ("unbound", "(unbound)") or fields[2] == "named_t"
                or fields[3] == "named_t" and fields[4] in ("process", "process2")
                or 'exe="/usr/sbin/unbound"' in line or 'exe="/usr/bin/unbound"' in line)
    return fields, resolver


def read(*args, allowed=(0,)):
    result = subprocess.run(args, capture_output=True, timeout=30)
    if result.returncode not in allowed:
        raise AssertionError("Native audit read failed")
    return result.stdout.decode("utf-8", "replace")


def relevant(fields, resolver):
    command, _, source, target, _ = fields
    return (resolver or command in {"redsocks", "weston", "gnome-keyring-d", "gcr-prompter",
                                    "chromium", "chromium-browse", "host-clipboard", "agy-box-cli"}
            or source.startswith(("agy_box_", "redsocks_"))
            or target.startswith("agy_box_"))


def begin():
    assert Path("/sys/fs/selinux/enforce").read_text().strip() == "1", "Audit window requires enforcing SELinux"
    read("/usr/bin/systemctl", "start", "auditd.service")
    read("/usr/sbin/semodule", "-DB")
    marker = "agy_box_cli_audit_" + secrets.token_hex(12)
    read("/usr/sbin/auditctl", "-m", marker)
    WINDOW.write_text(marker + "\n", encoding="ascii")


def main():
    assert Path("/sys/fs/selinux/enforce").read_text().strip() == "1", "Audit window requires enforcing SELinux"
    status = read("/usr/sbin/auditctl", "-s")
    assert re.search(r"^enabled\s+[12]\s*$", status, re.M), "Kernel audit disabled"
    assert re.search(r"^lost\s+0\s*$", status, re.M), "Kernel audit lost records"
    marker = WINDOW.read_text(encoding="ascii").strip()
    assert re.fullmatch(r"agy_box_cli_audit_[a-f0-9]{24}", marker), "Invalid audit window sentinel"
    # Auditd rotates audit.log to audit.log.1, then .2, etc. Preserve
    # chronology when the qualification crosses rotation.
    for attempt in range(10):
        files = []
        for path in Path("/var/log/audit").glob("audit.log*"):
            match = re.fullmatch(r"audit\.log(?:\.([0-9]+))?", path.name)
            assert match, "Unexpected audit rotation format"
            files.append((int(match[1] or 0), path))
        raw = ""
        for _, path in sorted(files, reverse=True):
            assert path.is_file() and not path.is_symlink() and path.stat().st_size <= 64 * 1024 * 1024
            raw += path.read_text(errors="replace") + "\n"
        if marker in raw:
            break
        time.sleep(1)
    assert marker in raw, "Audit sentinel absent from actual log"
    # Upgrade tests deliberately record the corrected candidate's sentinel
    # after preparing the previous package's known bad resolver domain.
    raw = raw.rsplit(marker, 1)[1]
    records = Counter()
    resolver_denials = 0
    required_review = Counter()
    for line in raw.splitlines():
        result = parse_avc(line)
        if result is not None:
            fields, resolver = result
            records[fields] += 1
            resolver_denials += int(resolver)
            if relevant(fields, resolver):
                required_review[fields] += 1
    print("AUDIT: verified sentinel and zero lost records; AVC categories", len(records), "records", sum(records.values()), flush=True)
    for fields, count in sorted(records.items())[:150]:
        print("AUDIT: AVC", count, *fields, flush=True)
    assert resolver_denials == 0, "Unexpected native resolver AVC denials"
    for fields, count in sorted(required_review.items()):
        print("AUDIT: REVIEW", count, *fields, flush=True)
    assert not required_review, "Relevant native AVC categories require disposition"


if __name__ == "__main__":
    if sys.argv[1:] == ["--begin"]:
        begin()
    elif not sys.argv[1:]:
        try:
            main()
        finally:
            WINDOW.unlink(missing_ok=True)
            read("/usr/sbin/semodule", "-B")
    else:
        raise SystemExit(2)
