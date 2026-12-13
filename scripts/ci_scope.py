"""Conservative impact selection for the repository's three ordinary jobs."""

import json
import os
import subprocess
import sys

ALL = frozenset({"identity", "network", "package"})
TRACKING = frozenset({"phases.md", "todo.md", "memory.md", "learned.md"})
NETWORK = frozenset({"activation", "gate", "gateway", "network_policy", "network_probe",
                     "proxy_identity", "relay", "resolver", "transport", "wireguard"})
MANUAL = {"full": ALL, "identity": {"identity"}, "network": {"network"}, "package": {"package"}}


def affected(paths):
    groups = set()
    for path in paths:
        if path in TRACKING or path.startswith("tests/unit/"):
            continue
        if path in {"README.md", "tests/package_smoke.py", "tests/network_package.py",
                    "scripts/fedora_userspace.sh", "tests/integration/setup_ci.py"}:
            groups.add("package")
        elif (path.startswith("agy_box_cli/") and path.endswith(".py")
              and path.removeprefix("agy_box_cli/").removesuffix(".py") in NETWORK):
            groups.update(("network", "package"))
        elif path in {"tests/integration/network_ci.py", "tests/integration/network_fixture.py",
                      "tests/integration/devtools_ci.py", "scripts/network_linux.sh"}:
            groups.add("network")
        else:
            return ALL
    return groups


def compared_paths(base, head):
    if not base or base == "0" * 40:
        return None
    # --no-renames represents both sides of a rename as deleted/added paths.
    # Use the entire Git diff rather than an API or path-filter page.
    for revision in (base, head):
        if len(revision) != 40 or any(char not in "0123456789abcdef" for char in revision):
            return None
    exists = subprocess.run(["git", "cat-file", "-e", base + "^{commit}"], capture_output=True, timeout=10)
    if exists.returncode:
        fetched = subprocess.run(["git", "fetch", "--no-tags", "--depth=1", "origin", base],
                                 capture_output=True, timeout=35)
        if fetched.returncode:
            return None
    diff = subprocess.run(["git", "diff", "--no-renames", "--name-only", "-z", base, head, "--"],
                          capture_output=True, timeout=20)
    if diff.returncode or (diff.stdout and not diff.stdout.endswith(b"\0")):
        return None
    return [os.fsdecode(name) for name in diff.stdout.split(b"\0") if name]


def plan(event, payload, head, group=None, compare=compared_paths):
    if event == "workflow_dispatch":
        if group not in MANUAL:
            raise ValueError("Invalid manual CI group")
        # A supplemental Linux-only run completes missing evidence for the
        # same SHA. Its skipped F job cannot certify fast checks.
        return group in ("full", "package"), MANUAL[group]
    try:
        base = payload.get("before") if event == "push" else payload["pull_request"]["base"]["sha"]
        paths = compare(base, head)
    except (AttributeError, KeyError, TypeError, OSError, subprocess.SubprocessError):
        paths = None
    if paths is None:
        return True, ALL
    return any(path not in TRACKING for path in paths), affected(paths)


def main():
    with open(os.environ["GITHUB_EVENT_PATH"], encoding="utf-8") as source:
        payload = json.load(source)
    fast, groups = plan(os.environ["GITHUB_EVENT_NAME"], payload, os.environ["GITHUB_SHA"], sys.argv[1])
    selected = {"fast": fast, **{group: group in groups for group in sorted(ALL)}}
    print("Selected CI checks:", ", ".join(key for key, enabled in selected.items() if enabled) or "tracking only")
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
        for key, enabled in selected.items():
            print(f"{key}={str(enabled).lower()}", file=output)


if __name__ == "__main__":
    main()
