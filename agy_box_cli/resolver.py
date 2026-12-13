"""Native per-box Unbound service and resolver mount contract."""

from dataclasses import dataclass
import ipaddress as ip
import os
from pathlib import Path
import re
import stat
import time

from .config import (CONFIG_DIR, RUNTIME_DIR, MAX_CONFIG_BYTES, ConfigError,
                     encode_record, parse_record)
from .native import Tool, NativeError, run_tool
from .proxy_identity import reserve_worker
from .state import StateError, atomic_write, open_trusted_directory, read_private_file, remove_private_file

DNS_NAME = "dns.toml"
RESOLV = b"nameserver 127.0.0.1\noptions timeout:8 attempts:2\n"
SELINUX_DOMAIN = "named_t"
CA_BUNDLES = ("/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
              "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/certs/ca-certificates.crt")


class ResolverError(StateError):
    """Fixed resolver failure category safe for diagnostics."""

    def __init__(self, detail):
        if detail not in ("RESOLVER_DOMAIN", "RESOLVER_START"):
            raise ValueError("Invalid resolver failure category")
        self.detail = detail
        super().__init__(detail)

NSS = (b"passwd: files\ngroup: files\nshadow: files\ngshadow: files\nhosts: files dns\n"
       b"networks: files\nservices: files\nprotocols: files\nrpc: files\n"
       b"ethers: files\nnetgroup: files\n")
MASKED = ("-/run/dbus", "-/run/nscd", "-/run/sss", "-/var/lib/sss/pipes",
          "-/run/systemd/userdb")


@dataclass(frozen=True)
class Upstream:
    endpoints: str = "1.1.1.1,1.0.0.1"
    auth_name: str = "one.one.one.one"

    def __post_init__(self):
        try:
            if not isinstance(self.endpoints, str):
                raise ValueError
            values = self.endpoints.split(",")
            addresses = [ip.IPv4Address(x) for x in values]
            if (not 1 <= len(addresses) <= 4 or len(set(addresses)) != len(addresses)
                    or any(not a.is_global or a.is_multicast or a.is_reserved or str(a) != v
                           for a, v in zip(addresses, values))):
                raise ValueError
            if (not isinstance(self.auth_name, str) or len(self.auth_name) > 253
                    or len(self.auth_name.split(".")) < 2 or any(
                        re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) is None
                        for label in self.auth_name.split("."))):
                raise ValueError
        except (TypeError, ValueError):
            raise ConfigError("DNS upstream requires unique public numeric IPv4 addresses and TLS DNS name") from None

    @property
    def addresses(self):
        return tuple(self.endpoints.split(","))


def load_upstream():
    with open_trusted_directory(CONFIG_DIR) as fd:
        try:
            return parse_record(read_private_file(fd, DNS_NAME, MAX_CONFIG_BYTES), Upstream)
        except FileNotFoundError:
            return Upstream()


def configure(upstream):
    """Caller holds global mutation lock."""
    if upstream == load_upstream():
        return
    with open_trusted_directory(RUNTIME_DIR) as fd:
        if any(name.startswith("net-box-") for name in os.listdir(fd)):
            raise StateError("Stop box networks before changing global DNS upstream")
    with open_trusted_directory(CONFIG_DIR) as fd:
        atomic_write(fd, DNS_NAME, encode_record(upstream))


def ca_bundle():
    # Fedora's extracted TLS bundle remains available when compatibility
    # symlinks are absent. Only use fixed distribution trust-store paths.
    for path in CA_BUNDLES:
        if os.path.isfile(path):
            return path
    raise StateError("System CA trust bundle unavailable")


def configuration(upstream, ca, *, discard_timeout=False):
    if ca not in CA_BUNDLES:
        raise ConfigError("Unsupported system CA trust bundle")
    lines = ["server:", ' interface: 127.0.0.1', " port: 53", " do-ip4: yes",
             " do-ip6: no", " do-udp: yes", " do-tcp: yes",
             " access-control: 127.0.0.0/8 allow", ' username: ""', ' chroot: ""',
             ' directory: "/"', ' pidfile: ""', " do-daemonize: no", " use-syslog: no",
             " verbosity: 0", " log-queries: no", " log-replies: no",
             ' module-config: "iterator"', " hide-identity: yes", " hide-version: yes",
             " serve-expired: no", " tcp-auth-query-timeout: 8000",
             # Forwarded TLS uses the infrastructure RTT even with TCP timeout set.
             " infra-cache-min-rtt: 6500",
             # Newer Unbound may discard a completed recursion before the
             # libc stub deadline. Retain the resource bound, not a bypass.
             *([" discard-timeout: 7500"] if discard_timeout else []),
             " tls-cert-bundle: " + ca,
             "forward-zone:", ' name: "."', " forward-tls-upstream: yes", " forward-first: no"]
    lines += [f" forward-addr: {address}@853#{upstream.auth_name}" for address in upstream.addresses]
    return ("\n".join(lines) + "\n").encode("ascii")


def _filename(record, suffix):
    return "net-dns-" + record.id + "-" + suffix


def _resolved_path(record):
    return RUNTIME_DIR + "/" + _filename(record, "resolved")


def _prepare_resolved(record):
    """Populate the bind source before mount setup; it contains no host IPC."""
    name = _filename(record, "resolved")
    with open_trusted_directory(RUNTIME_DIR) as parent:
        try:
            os.mkdir(name, 0o755, dir_fd=parent)
        except FileExistsError:
            pass
        else:
            # mkdir's mode is subject to the caller's umask.
            fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
            try:
                os.fchown(fd, 0, 0)
                os.fchmod(fd, 0o755)
            finally:
                os.close(fd)
            os.fsync(parent)
    with open_trusted_directory(_resolved_path(record), private=False) as fd:
        info = os.fstat(fd)
        if info.st_gid != 0 or stat.S_IMODE(info.st_mode) != 0o755:
            raise StateError("Invalid private resolver overlay directory")
        if set(os.listdir(fd)) - {"stub-resolv.conf", "resolv.conf"}:
            raise StateError("Unexpected private resolver overlay contents")
        for name in ("stub-resolv.conf", "resolv.conf"):
            atomic_write(fd, name, RESOLV, mode=0o644)


def _verify_resolved(record):
    with open_trusted_directory(_resolved_path(record), private=False) as fd:
        info = os.fstat(fd)
        if (info.st_gid != 0 or stat.S_IMODE(info.st_mode) != 0o755
                or set(os.listdir(fd)) != {"stub-resolv.conf", "resolv.conf"}):
            raise StateError("Invalid private resolver overlay")
        for name in ("stub-resolv.conf", "resolv.conf"):
            if read_private_file(fd, name, MAX_CONFIG_BYTES, mode=0o644) != RESOLV:
                raise StateError("Invalid private resolver stub")


def mount_properties(record, *, unbound=False):
    """Use identically for trusted probes and later ordinary execution."""
    # Mount a prepopulated directory, not an inaccessible socket or an empty
    # tmpfs requiring a new child mountpoint. Fedora enforcing rejects both.
    _verify_resolved(record)
    resolved = _resolved_path(record)
    target = os.path.realpath("/etc/resolv.conf")
    binds = [resolved + ":/run/systemd/resolve",
             RUNTIME_DIR + "/" + _filename(record, "nsswitch.conf") + ":/etc/nsswitch.conf"]
    if target.startswith("/run/systemd/resolve/"):
        if target not in ("/run/systemd/resolve/stub-resolv.conf",
                          "/run/systemd/resolve/resolv.conf"):
            raise StateError("Unsupported systemd resolver stub pathname")
        # The existing /etc/resolv.conf symlink now resolves into our directory.
    else:
        binds.append(resolved + "/stub-resolv.conf:/etc/resolv.conf")
    if unbound:
        # Unbound's native MAC profile expects its standard config pathname.
        # Only the private service mount is changed, never the host file.
        binds.append(RUNTIME_DIR + "/" + _filename(record, "unbound.conf") + ":/etc/unbound/unbound.conf")
    return ("--property=BindReadOnlyPaths=" + " ".join(binds),
            "--property=InaccessiblePaths=" + " ".join(MASKED),
            "--property=PrivateMounts=yes")


def _unit(record):
    return "agy-box-cli-dns-" + record.id + ".service"


def _description(record):
    return "agy-box-cli resolver " + record.token + " " + record.id


def _info(record):
    raw = run_tool(Tool.SYSTEMCTL, ("show", _unit(record),
                   "--property=LoadState,ActiveState,Description,User,NetworkNamespacePath,Transient,MainPID"),
                   allow_missing_unit=True)
    return dict(line.split("=", 1) for line in raw.decode().splitlines() if "=" in line)


def _owned(record, worker=None):
    from .gateway import NETNS_DIR

    info = _info(record)
    if info.get("LoadState") == "not-found":
        return False
    if (info.get("Transient") != "yes" or info.get("Description") != _description(record)
            or info.get("NetworkNamespacePath") != NETNS_DIR + "/" + record.link.namespace
            or worker is not None and info.get("User") != str(worker.uid)):
        raise StateError("Unexpected resolver service ownership")
    return True


def verify_process(record, worker):
    """Verify the actual owned service, not just its systemd configuration."""
    if not _owned(record, worker):
        raise ResolverError("RESOLVER_START")
    info = _info(record)
    if info.get("ActiveState") != "active":
        raise ResolverError("RESOLVER_START")
    try:
        pid = int(info["MainPID"])
        if pid <= 0:
            raise ValueError
        proc = Path(f"/proc/{pid}")
        if (not os.path.samefile(proc / "exe", Tool.UNBOUND.value)
                or not os.path.samefile(proc / "ns/net", "/run/netns/" + record.link.namespace)):
            raise ValueError
        status = dict(line.split(":", 1) for line in (proc / "status").read_text().splitlines()
                      if ":" in line)
        if (status["Uid"].split() != [str(worker.uid)] * 4
                or status["Gid"].split() != [str(worker.gid)] * 4
                or status["NoNewPrivs"].strip() != "1"
                or any(int(status[key].strip(), 16) & ~0x400
                       for key in ("CapEff", "CapPrm", "CapBnd"))):
            raise ValueError
        if Path("/sys/fs/selinux/enforce").exists():
            context = (proc / "attr/current").read_text().strip("\0\n").split(":")
            if len(context) < 4 or context[2] != SELINUX_DOMAIN:
                raise ResolverError("RESOLVER_DOMAIN")
        if _info(record).get("MainPID") != str(pid):
            raise ValueError
    except (OSError, KeyError, ValueError):
        raise ResolverError("RESOLVER_START") from None


def start(record, upstream):
    """One private resolver service per namespace; root-owned nonsecret overlays."""
    from .gateway import NETNS_DIR, _ns, _owned_namespace

    _owned_namespace(record.link.namespace, record)
    worker = reserve_worker(record.id, resolver=True)
    if _owned(record, worker):
        stop(record)
    config = configuration(upstream, ca_bundle())
    path = RUNTIME_DIR + "/" + _filename(record, "unbound.conf")
    with open_trusted_directory(RUNTIME_DIR) as fd:
        atomic_write(fd, _filename(record, "unbound.conf"), config, mode=0o644)
        run_tool(Tool.UNBOUND_CHECKCONF, (path,))
        # Feature-detect on the already validated private configuration.
        # Fedora's current Unbound has this option; older L-test Unbound
        # does not. Never use an operator-controlled configuration here.
        try:
            run_tool(Tool.UNBOUND_CHECKCONF, ("-o", "discard-timeout", path))
        except NativeError:
            pass
        else:
            config = configuration(upstream, ca_bundle(), discard_timeout=True)
            atomic_write(fd, _filename(record, "unbound.conf"), config, mode=0o644)
        atomic_write(fd, _filename(record, "nsswitch.conf"), NSS, mode=0o644)
        # Bind mounts retain the source inode's MAC label. Use the existing
        # distro config label on this verified, manager-owned file only.
        from .runtime import _label_mount_source
        source = os.open(_filename(record, "unbound.conf"),
                         os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
        try:
            _label_mount_source(source, "/etc/unbound/unbound.conf")
        finally:
            os.close(source)
    _prepare_resolved(record)
    run_tool(Tool.UNBOUND_CHECKCONF, (path,))
    run_tool(Tool.SYSTEMD_RUN, (
        "--quiet", "--unit=" + _unit(record), "--description=" + _description(record),
        "--service-type=exec", "--uid=" + str(worker.uid), "--gid=" + str(worker.gid),
        "--property=NetworkNamespacePath=" + NETNS_DIR + "/" + record.link.namespace,
        "--property=NoNewPrivileges=yes", "--property=CapabilityBoundingSet=CAP_NET_BIND_SERVICE",
        "--property=AmbientCapabilities=CAP_NET_BIND_SERVICE",
        "--property=ProtectSystem=strict", "--property=ProtectHome=yes",
        "--property=PrivateTmp=yes", "--property=RestrictAddressFamilies=AF_INET AF_UNIX AF_NETLINK",
        "--property=Restart=no", "--property=KillMode=control-group", "--property=TimeoutStopSec=5s",
        *(("--property=SELinuxContext=system_u:system_r:named_t:s0",)
          if Path("/sys/fs/selinux/enforce").exists() else ()),
        *mount_properties(record, unbound=True),
        Tool.UNBOUND.value, "-d", "-c", "/etc/unbound/unbound.conf",
    ), timeout=30)
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if not _owned(record, worker) or _info(record).get("ActiveState") != "active":
            raise ResolverError("RESOLVER_START")
        listeners = _ns(record.link.namespace, Tool.SS, "-H", "-lntu").decode()
        protocols = {line.split()[0] for line in listeners.splitlines()
                     if "127.0.0.1:53 " in line}
        if {"udp", "tcp"} <= protocols:
            verify_process(record, worker)
            return worker
        time.sleep(0.1)
    raise ResolverError("RESOLVER_START")


def stop(record):
    if _owned(record):
        run_tool(Tool.SYSTEMCTL, ("stop", _unit(record)), timeout=30)
        if _owned(record) and _info(record).get("ActiveState") == "failed":
            run_tool(Tool.SYSTEMCTL, ("reset-failed", _unit(record)))
    with open_trusted_directory(RUNTIME_DIR) as fd:
        for suffix, mode in (("unbound.conf", 0o644), ("resolv.conf", 0o644), ("nsswitch.conf", 0o644)):
            try:
                remove_private_file(fd, _filename(record, suffix), mode=mode)
            except FileNotFoundError:
                pass
    try:
        with open_trusted_directory(_resolved_path(record), private=False) as fd:
            info = os.fstat(fd)
            if info.st_gid != 0 or stat.S_IMODE(info.st_mode) != 0o755:
                raise StateError("Invalid private resolver overlay directory")
            if set(os.listdir(fd)) - {"stub-resolv.conf", "resolv.conf"}:
                raise StateError("Unexpected private resolver overlay contents")
            for name in ("stub-resolv.conf", "resolv.conf"):
                try:
                    remove_private_file(fd, name, mode=0o644)
                except FileNotFoundError:
                    pass
        with open_trusted_directory(RUNTIME_DIR) as parent:
            os.rmdir(_filename(record, "resolved"), dir_fd=parent)
            os.fsync(parent)
    except FileNotFoundError:
        pass
