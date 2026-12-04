"""Fast checks against the complete tracked source tree."""

from pathlib import Path
import re
import subprocess
import sys
import unittest


def main():
    required = ("AGENTS.md", "SPEC.md", "phases.md", "todo.md", "ci-guidelines.md",
                "memory.md", "learned.md", "README.md", ".gitignore")
    for name in required:
        if not Path(name).is_file() or not Path(name).read_text().strip():
            raise SystemExit(f"Missing or empty: {name}")
    phases = re.findall(r"^## (P\d{2})\s", Path("phases.md").read_text(), re.M)
    if phases != [f"P{i:02d}" for i in range(1, 18)]:
        raise SystemExit("Missing or out-of-order phases")
    spec = Path("SPEC.md").read_text()
    if not all(section in spec for section in (
        "## 11. Release verification matrix", "## 13. Primary references"
    )):
        raise SystemExit("Missing required specification sections")

    # Focused obvious-credential guards; not a comprehensive secret scanner.
    forbidden = (
        rb"-----BEGIN (?:OPENSSH|RSA|EC|DSA|ENCRYPTED )?PRIVATE KEY-----",
        rb"\b(?:ghp_|gho_|ghu_|ghs_|ghr_|github_pat_)[A-Za-z0-9_]{24,}",
        rb"(?m)^\s*PrivateKey\s*=\s*[A-Za-z0-9+/]{43}=",
    )
    for raw in subprocess.check_output(["git", "ls-files", "-z"]).split(b"\0"):
        if raw:
            path = Path(raw.decode())
            if any(re.search(pattern, path.read_bytes()) for pattern in forbidden):
                raise SystemExit(f"Potential credential in tracked file: {path}")
    print("PASS: repository contracts and focused credential checks", flush=True)

    for path in sorted(Path("scripts").glob("*.sh")):
        subprocess.run(["bash", "-n", str(path)], check=True)
    subprocess.run([sys.executable, "-m", "compileall", "-q",
                    "agy_box_cli", "tests", "scripts"], check=True)
    suite = unittest.defaultTestLoader.discover("tests/unit", pattern="test_*.py")
    if suite.countTestCases() == 0:
        raise SystemExit("No unit tests selected")
    return 0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
