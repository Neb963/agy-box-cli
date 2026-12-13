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
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener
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


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def download_archive(artifact_id, length, archive):
    """Keep the workflow token on GitHub and temporary URLs out of logs."""
    origin = f"https://api.github.com{API}/actions/artifacts/{artifact_id}/zip"
    request = Request(origin, headers={"Authorization": "Bearer " + os.environ["GH_TOKEN"],
                                       "Accept": "application/vnd.github+json"})
    opener = build_opener(NoRedirect())
    try:
        with opener.open(request, timeout=20):
            raise ValueError("Artifact endpoint did not return a signed download")
    except HTTPError as error:
        with error:
            target = error.headers.get("Location")
            if error.code != 302 or not target:
                raise ValueError(f"GitHub artifact request failed (HTTP {error.code})") from None
    except (OSError, URLError):
        raise ValueError("Could not request the GitHub artifact") from None
    url = urlsplit(target)
    if url.scheme != "https" or not url.hostname or url.username or url.password or url.fragment:
        raise ValueError("GitHub artifact redirect must use HTTPS")
    try:
        with opener.open(target, timeout=45) as response:
            data = response.read(length + 1)
    except HTTPError as error:
        error.close()
        raise ValueError(f"GitHub archive download failed (HTTP {error.code})") from None
    except (OSError, URLError):
        raise ValueError("Could not download the GitHub archive") from None
    if len(data) != length:
        raise ValueError("Development archive length changed during download")
    archive.write_bytes(data)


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


def fetch_rpm(run_id, attempt, source, fedora, output):
    name = f"development-rpm-fc{fedora}-{source}-{attempt}"
    artifacts = github_json(f"{API}/actions/runs/{run_id}/artifacts?name={name}")["artifacts"]
    matches = [item for item in artifacts if item["name"] == name and not item["expired"]]
    if len(matches) != 1:
        raise SystemExit("Expected one live userspace-tested RPM artifact for the exact build attempt and Fedora version")
    artifact = matches[0]
    pin = re.fullmatch(r"sha256:([a-f0-9]{64})", artifact["digest"])
    if (not pin or artifact["workflow_run"]["head_sha"] != source
            or artifact["workflow_run"]["id"] != int(run_id) or type(artifact["id"]) is not int
            or artifact["id"] <= 0
            or not 0 < artifact["size_in_bytes"] <= MAX_ARCHIVE):
        raise SystemExit("Development RPM artifact identity could not be verified")
    with tempfile.TemporaryDirectory() as temporary:
        archive = Path(temporary) / "development.zip"
        try:
            download_archive(artifact["id"], artifact["size_in_bytes"], archive)
        except ValueError as error:
            raise SystemExit(str(error)) from None
        install_checked_archive(archive, output, pin[1])


def main():
    source = os.environ["GITHUB_SHA"]
    fedora = os.environ["FEDORA_TARGET"]
    suite = os.environ["SUITE"]
    output = Path(sys.argv[1])
    run_ids = [os.environ["CI_RUN"]]
    if os.environ.get("SUPPLEMENTAL_CI_RUNS"):
        run_ids.extend(os.environ["SUPPLEMENTAL_CI_RUNS"].split(","))
    if (os.environ["GITHUB_REF"] != "refs/heads/main"
            or not re.fullmatch(r"[a-f0-9]{40}", source) or len(run_ids) > 3 or len(set(run_ids)) != len(run_ids)
            or any(not re.fullmatch(r"[1-9][0-9]{0,17}", run) for run in run_ids)):
        raise SystemExit("Use exact main-branch CI run IDs")
    checks = runpy.run_path("install.sh")
    if fedora not in checks["SUPPORTED_FEDORA"] or (suite in ("migration", "setup-upgrade-fedora44") and fedora != "44"):
        raise SystemExit("Unsupported target for this qualification suite")
    suites = checks["guest_suites"](fedora)
    if suite == "p17":
        suites = ("network", "network-updated", "setup", "setup-upgrade", "setup-upgrade-current")
    elif suite == "diagnostics":
        suites = ("coexistence", "desktop", "lifecycle")
    elif suite != "full":
        if suite not in (*suites, "package", "network", "devtools"):
            raise SystemExit("Unknown qualification suite")
        suites = (suite,)
    migration = fedora == "44" and suite in ("full", "migration")
    build = checks["build_jobs"](fedora)
    if migration:
        build |= checks["build_jobs"]("43")
    qualified_jobs = checks["qualified_jobs"]
    qualified_jobs.__globals__.update(SOURCE=source, _qualification_json=github_json)
    refs, passed = [], set()
    for index, run in enumerate(run_ids):
        attempt = github_json(f"{API}/actions/runs/{run}")["run_attempt"]
        if type(attempt) is not int or not 1 <= attempt < 10 ** 6:
            raise SystemExit("Invalid CI attempt")
        jobs = qualified_jobs(run, str(attempt), ".github/workflows/ci.yml", {"push", "workflow_dispatch"})
        if index == 0 and not build <= jobs:
            raise SystemExit("The RPM build run must pass fast and Fedora userspace checks")
        refs.append(f"{run}/{attempt}")
        passed.update(jobs)
    if suite == "full" and not checks["ci_jobs"](fedora) <= passed:
        raise SystemExit("Full qualification requires both Linux suites on the same SHA")

    attempt = refs[0].split("/")[1]
    fetch_rpm(run_ids[0], attempt, source, fedora, output)
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as results:
        print("suites=" + json.dumps(suites), file=results)
    if migration:
        with tempfile.TemporaryDirectory() as temporary:
            baseline = Path(temporary) / "fedora43"
            fetch_rpm(run_ids[0], attempt, source, "43", baseline)
            rpm = (baseline / "agy-box-cli.rpm").read_bytes()
            (output / "migration-fc43.rpm").write_bytes(rpm)
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as results:
            print("migration_sha256=" + hashlib.sha256(rpm).hexdigest(), file=results)
    print(f"Reused exact Fedora {fedora} RPM from CI {refs[0]}; verified check evidence {', '.join(refs)}", flush=True)
    subprocess.run([sys.executable, "-m", "scripts.bundle_installer", "install.sh", str(output)],
                   env={**os.environ, "AGY_CI_EVIDENCE": ",".join(refs)}, check=True, timeout=30)


if __name__ == "__main__":
    main()
