"""Pin the exact RPM identity into the standalone operator installer."""
import hashlib
import os
from pathlib import Path
import re
import runpy
import sys


def main():
    source, output = (Path(arg) for arg in sys.argv[1:])
    commit = os.environ["GITHUB_SHA"]
    fedora = os.environ["FEDORA_TARGET"]
    template = runpy.run_path(str(source))
    if fedora not in template["SUPPORTED_FEDORA"]:
        raise SystemExit("Unsupported Fedora target")
    release = f'{template["RPM_GENERATION"]}.{commit}.fc{fedora}'
    run = os.environ["GITHUB_RUN_ID"]
    attempt = os.environ["GITHUB_RUN_ATTEMPT"]
    if not re.fullmatch(r"[0-9a-f]{40}", commit) or not run.isdecimal() or not attempt.isdecimal():
        raise SystemExit("Invalid qualification identity")
    with (output / "agy-box-cli.rpm").open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    text = source.read_text(encoding="utf-8")
    for key, value in {
        "SOURCE_COMMIT": commit, "RPM_SHA256": digest, "RPM_RELEASE": release,
        "FEDORA_TARGET": fedora,
        "QUALIFICATION_RUN": run, "QUALIFICATION_ATTEMPT": attempt,
        "CI_EVIDENCE": os.environ["AGY_CI_EVIDENCE"],
    }.items():
        marker = "@" + key + "@"
        if text.count(marker) != 1:
            raise SystemExit("Missing or repeated installer pin")
        text = text.replace(marker, value)
    compile(text, "install.sh", "exec")
    target = output / "install.sh"
    target.write_text(text, encoding="utf-8")
    target.chmod(0o755)
    installer_digest = hashlib.sha256(target.read_bytes()).hexdigest()
    (output / "install.sh.sha256").write_text(installer_digest + "  install.sh\n")
    installer = runpy.run_path(str(target))
    installer["ci_references"](os.environ["AGY_CI_EVIDENCE"])
    record = {"source_commit": commit, "rpm_sha256": digest, "qualification_run": run,
              "qualification_attempt": attempt, "installer_sha256": installer_digest,
              "ci_evidence": os.environ["AGY_CI_EVIDENCE"], "suites": installer["suite_record"](fedora),
              "fedora": fedora, "architecture": "x86_64", "rpm_release": release,
              "status": installer["ACCEPTANCE"]}
    manifest = "".join(f"{key}={value}\n" for key, value in record.items()).encode("ascii")
    (output / "qualification.txt").write_bytes(manifest)
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as results:
        print("rpm_sha256=" + digest, file=results)
        print("installer_sha256=" + installer_digest, file=results)
        print("qualification_sha256=" + hashlib.sha256(manifest).hexdigest(), file=results)
        print("acceptance_digest=" + installer["acceptance_digest"](record), file=results)


if __name__ == "__main__":
    main()
