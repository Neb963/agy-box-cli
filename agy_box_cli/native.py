"""Narrow internal subprocess boundary; no public arbitrary-command interface."""

from enum import Enum
import subprocess


class NativeError(RuntimeError):
    """Native operation failed without disclosing command arguments or output."""


class Tool(Enum):
    ID = "/usr/bin/id"
    GETENT = "/usr/bin/getent"
    GROUPADD = "/usr/sbin/groupadd"
    USERADD = "/usr/sbin/useradd"
    USERMOD = "/usr/sbin/usermod"
    GETFACL = "/usr/bin/getfacl"
    SETFACL = "/usr/bin/setfacl"
    VISUDO = "/usr/sbin/visudo"
    IP = "/usr/sbin/ip"
    WG = "/usr/bin/wg"
    NFT = "/usr/sbin/nft"
    CONNTRACK = "/usr/sbin/conntrack"
    REDSOCKS = "/usr/sbin/redsocks"
    UNBOUND = "/usr/sbin/unbound"
    UNBOUND_CHECKCONF = "/usr/sbin/unbound-checkconf"
    SS = "/usr/bin/ss"
    SYSCTL = "/usr/sbin/sysctl"
    SYSTEMCTL = "/usr/bin/systemctl"
    SYSTEMD_RUN = "/usr/bin/systemd-run"
    DBUS_DAEMON = "/usr/bin/dbus-daemon"
    BUSCTL = "/usr/bin/busctl"
    KEYRING = "/usr/bin/gnome-keyring-daemon"
    GCR_PROMPTER = "/usr/libexec/gcr-prompter"
    SECRET_TOOL = "/usr/bin/secret-tool"
    MATCHPATHCON = "/usr/sbin/matchpathcon"


def run_tool(tool: Tool, args=(), *, timeout=10, pass_fds=(), input_data=None, allow_missing_unit=False):
    """Run a trusted native executable; callers validate action-specific arguments."""
    if not isinstance(tool, Tool):
        raise TypeError("Untrusted executable")
    if not isinstance(args, (tuple, list)) or any(
        not isinstance(arg, str) or "\x00" in arg for arg in args
    ):
        raise ValueError("Invalid native arguments")
    if pass_fds and (tool not in (Tool.GETFACL, Tool.SETFACL)
                     or len(pass_fds) != 1 or type(pass_fds[0]) is not int
                     or pass_fds[0] < 3):
        raise ValueError("Invalid inherited descriptor")
    if input_data is not None and (not isinstance(input_data, bytes)
                                  or tool not in (Tool.IP, Tool.WG, Tool.NFT)):
        raise ValueError("Invalid native input")
    if allow_missing_unit and (tool is not Tool.SYSTEMCTL or not args or args[0] != "show"):
        raise ValueError("Missing-unit inspection is restricted to systemctl show")
    if not isinstance(timeout, (int, float)) or not 0 < timeout <= 300:
        raise ValueError("Invalid native timeout")
    try:
        result = subprocess.run(
            [tool.value, *args],
            shell=False,
            cwd="/",
            env={"PATH": "/usr/sbin:/usr/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
                 "HOME": "/"},
            stdin=subprocess.DEVNULL if input_data is None else None,
            input=input_data,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            close_fds=True,
            pass_fds=pass_fds,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        raise NativeError(f"{tool.name}: timed out") from None
    except OSError:
        raise NativeError(f"{tool.name}: could not execute") from None
    if result.returncode and not (allow_missing_unit and result.returncode == 1
                                  and b"LoadState=not-found" in result.stdout.splitlines()):
        raise NativeError(f"{tool.name}: failed (exit {result.returncode})")
    return result.stdout
