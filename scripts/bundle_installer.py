"""Pin the exact RPM identity into the standalone operator installer."""
import hashlib
import os
from pathlib import Path
import re
import sys


def main():
    source, output = (Path(arg) for arg in sys.argv[1:])
    commit = os.environ["GITHUB_SHA"]
    run = os.environ["GITHUB_RUN_ID"]
    attempt = os.environ["GITHUB_RUN_ATTEMPT"]
    if not re.fullmatch(r"[0-9a-f]{40}", commit) or not run.isdecimal() or not attempt.isdecimal():
        raise SystemExit("Invalid qualification identity")
    with (output / "agy-box-cli.rpm").open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    text = source.read_text(encoding="utf-8")
    for key, value in {
        "SOURCE_COMMIT": commit, "RPM_SHA256": digest, "RPM_RELEASE": "4." + commit + ".fc43",
        "QUALIFICATION_RUN": run, "QUALIFICATION_ATTEMPT": attempt,
    }.items():
        marker = "@" + key + "@"
        if text.count(marker) != 1:
            raise SystemExit("Missing or repeated installer pin")
        text = text.replace(marker, value)
    compile(text, "install.sh", "exec")
    target = output / "install.sh"
    target.write_text(text, encoding="utf-8")
    target.chmod(0o755)
    (output / "install.sh.sha256").write_text(hashlib.sha256(target.read_bytes()).hexdigest() + "  install.sh\n")


if __name__ == "__main__":
    main()
