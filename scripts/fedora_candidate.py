"""Obtain the previously installed exact RPM from trusted main-branch CI."""

import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import subprocess
import sys
import tempfile
from zipfile import ZipFile

REPO = "Neb963/agy-box-cli"
API = "/repos/" + REPO
FILES = {"agy-box-cli.rpm", "agy-box-cli.rpm.sha256"}
MAX_ARCHIVE = 64 * 1024 * 1024


def github_json(path):
    if path.startswith("https://api.github.com"):
        path = path.removeprefix("https://api.github.com")
    if not path.startswith(API + "/actions/"):
        raise ValueError("Invalid Actions evidence path")
    return json.loads(subprocess.check_output(["gh", "api", path], timeout=20))


def install_checked_archive(archive, output, digest):
    with archive.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
            raise ValueError("Development archive differs from GitHub digest")
    with ZipFile(archive) as source:
        if (len(source.infolist()) != len(FILES) or set(source.namelist()) != FILES
                or any(item.file_size > MAX_ARCHIVE for item in source.infolist())):
            raise ValueError("Unexpected development archive contents")
        rpm = source.read("agy-box-cli.rpm")
        pin = hashlib.sha256(rpm).hexdigest() + "  agy-box-cli.rpm\n"
        if source.read("agy-box-cli.rpm.sha256") != pin.encode("ascii"):
            raise ValueError("Tested RPM checksum does not match the archive")
    output.mkdir()
    (output / "agy-box-cli.rpm").write_bytes(rpm)
    (output / "agy-box-cli.rpm.sha256").write_text(pin, encoding="ascii")


def main():
    source = os.environ["GITHUB_SHA"]
    output = Path(sys.argv[1])
    run_ids = [os.environ["CI_RUN"]]
    if os.environ.get("SUPPLEMENTAL_CI_RUNS"):
        run_ids.extend(os.environ["SUPPLEMENTAL_CI_RUNS"].split(","))
    if (os.environ["GITHUB_REF"] != "refs/heads/main"
            or not re.fullmatch(r"[a-f0-9]{40}", source) or len(run_ids) > 3 or len(set(run_ids)) != len(run_ids)
            or any(not re.fullmatch(r"[1-9][0-9]{0,17}", run) for run in run_ids)):
        raise SystemExit("Use exact main-branch CI run IDs")
    checks = runpy.run_path("install.sh")
    qualified_jobs = checks["qualified_jobs"]
    qualified_jobs.__globals__.update(SOURCE=source, _qualification_json=github_json)
    refs, passed = [], set()
    for index, run in enumerate(run_ids):
        attempt = github_json(f"{API}/actions/runs/{run}")["run_attempt"]
        if type(attempt) is not int or not 1 <= attempt < 10 ** 6:
            raise SystemExit("Invalid CI attempt")
        jobs = qualified_jobs(run, str(attempt), ".github/workflows/ci.yml", {"push", "workflow_dispatch"})
        if index == 0 and not checks["BUILD_JOBS"] <= jobs:
            raise SystemExit("The RPM build run must pass fast and Fedora userspace checks")
        refs.append(f"{run}/{attempt}")
        passed.update(jobs)
    if os.environ["SUITE"] == "full" and not checks["CI_JOBS"] <= passed:
        raise SystemExit("Full qualification requires both Linux suites on the same SHA")

    name = f"development-rpm-{source}-{refs[0].split('/')[1]}"
    artifacts = github_json(f"{API}/actions/runs/{run_ids[0]}/artifacts?name={name}")["artifacts"]
    matches = [item for item in artifacts if item["name"] == name and not item["expired"]]
    if len(matches) != 1:
        raise SystemExit("Expected one live userspace-tested RPM artifact for the exact build attempt")
    artifact = matches[0]
    pin = re.fullmatch(r"sha256:([a-f0-9]{64})", artifact["digest"])
    if (not pin or artifact["workflow_run"]["head_sha"] != source
            or artifact["workflow_run"]["id"] != int(run_ids[0]) or type(artifact["id"]) is not int
            or not 0 < artifact["size_in_bytes"] <= MAX_ARCHIVE):
        raise SystemExit("Development RPM artifact identity could not be verified")
    with tempfile.TemporaryDirectory() as temporary:
        archive = Path(temporary) / "development.zip"
        with archive.open("wb") as stream:
            subprocess.run(["gh", "api", f"{API}/actions/artifacts/{artifact['id']}/zip"],
                           stdout=stream, timeout=60, check=True)
        if archive.stat().st_size != artifact["size_in_bytes"]:
            raise SystemExit("Development archive length changed during download")
        install_checked_archive(archive, output, pin[1])
    print(f"Reused exact installed RPM from CI {refs[0]}; verified check evidence {', '.join(refs)}", flush=True)
    subprocess.run([sys.executable, "-m", "scripts.bundle_installer", "install.sh", str(output)],
                   env={**os.environ, "AGY_CI_EVIDENCE": ",".join(refs)}, check=True, timeout=30)


if __name__ == "__main__":
    main()
