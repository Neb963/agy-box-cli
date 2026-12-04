"""Validate actual Fedora-native dependency paths and redsocks config parsing."""

import os
from pathlib import Path
import tempfile

from agy_box_cli.native import Tool, run_tool
from agy_box_cli.resolver import Upstream, configuration, ca_bundle
from agy_box_cli.network_policy import Link, redsocks_config


def main():
    if os.environ.get("AGY_BOX_CI") != "1" or os.geteuid() != 0:
        raise SystemExit("Disposable CI only")
    for tool in (Tool.IP, Tool.WG, Tool.NFT, Tool.CONNTRACK, Tool.REDSOCKS, Tool.SYSCTL,
                 Tool.SYSTEMCTL, Tool.SYSTEMD_RUN, Tool.UNBOUND, Tool.UNBOUND_CHECKCONF, Tool.SS,
                 Tool.DBUS_DAEMON, Tool.BUSCTL, Tool.KEYRING, Tool.GCR_PROMPTER, Tool.SECRET_TOOL):
        path = Path(tool.value)
        if not path.is_file() or not os.access(path, os.X_OK):
            raise AssertionError(f"Native executable missing: {tool.name} {tool.value}")
    for tool, args in ((Tool.IP, ("-V",)), (Tool.WG, ("--version",)),
                       (Tool.NFT, ("--version",)), (Tool.SYSTEMCTL, ("--version",))):
        print(run_tool(tool, args).decode().splitlines()[0])
    for executable in ("/usr/bin/podman", "/usr/bin/pasta", "/usr/bin/crun",
                       "/usr/bin/fuse-overlayfs", "/usr/bin/newuidmap", "/usr/bin/newgidmap"):
        if not Path(executable).is_file() or not os.access(executable, os.X_OK):
            raise AssertionError("Required native rootless tool missing: " + executable)
    print("PASS: native Fedora Podman, pasta, crun, fuse-overlayfs and UID/GID mapping helpers installed")
    with tempfile.TemporaryDirectory() as temporary:
        config = Path(temporary) / "redsocks.conf"
        config.write_bytes(redsocks_config(Link("0123456789abcdef", 0, 1000, "10.64.0.2")))
        config.chmod(0o600)
        run_tool(Tool.REDSOCKS, ("-t", "-c", str(config)))
        config.write_bytes(configuration(Upstream(), ca_bundle()))
        run_tool(Tool.UNBOUND_CHECKCONF, (str(config),))
    print("PASS: native Fedora network package executables and actual redsocks and Unbound configuration parsers")


if __name__ == "__main__":
    main()
