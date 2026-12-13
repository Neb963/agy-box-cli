"""Private per-box runtime mount sources; never expose host /run or temp IPC."""

import os
from pathlib import Path
import shutil
import stat

from . import credentials, display
from .config import RUNTIME_DIR, MAX_CONFIG_BYTES, validate_box_id
from .resolver import RESOLV, NSS
from .native import Tool, run_tool
from .state import StateError, atomic_write, open_trusted_directory, read_private_file


# A private, root-owned override for ordinary local rootless engines. The
# system manager delegates the workload subtree; no host user bus or user
# manager is needed. File events/logs do not depend on host journal sockets.
# Do not request Podman's optional default ping_group_range write.
# TCP/UDP workloads do not require ICMP ping support.
# Inherit the delegated systemd service cgroup by default: a new terminal
# cannot migrate an exec process into a sibling service's cgroup (cgroup v2
# common-ancestor permission rule). Explicit per-container limits can use
# --cgroups=enabled from the creating service. Never delegate the box slice.
CONTAINERS_NAME = "agy-box-containers.conf"
CONTAINERS_PATH = "/run/" + CONTAINERS_NAME
CONTAINERS_CONF = (b'[engine]\ncgroup_manager = "cgroupfs"\nevents_logger = "file"\nremote = false\n'
                   b'[containers]\nlog_driver = "k8s-file"\ndefault_sysctls = []\ncgroups = "disabled"\n'
                   b'[network]\ndefault_rootless_network_cmd = "pasta"\n'
                   b'pasta_options = ["--dns-host", "127.0.0.1"]\n')


def name(box):
    return "exec-" + validate_box_id(box.id)


def path(box):
    return RUNTIME_DIR + "/" + name(box)


def _directory(parent, name, mode, uid=0, gid=0):
    """Fixed child of a verified manager-owned directory; no link traversal."""
    try:
        os.mkdir(name, 0o700, dir_fd=parent)
        created = True
    except FileExistsError:
        created = False
    fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                 dir_fd=parent)
    try:
        info = os.fstat(fd)
        expected = (uid, gid, mode)
        actual = (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode))
        if created or actual == (0, 0, 0o700) and not os.listdir(fd):
            os.fchmod(fd, mode)
            os.fchown(fd, uid, gid)
            os.fsync(fd)
            os.fsync(parent)
        elif actual != expected:
            raise StateError("Unsafe private runtime directory ownership or mode")
        return fd
    except BaseException:
        os.close(fd)
        raise


def _label_mount_source(fd, destination):
    # Bind mounts retain the source inode's SELinux context. Confined pasta
    # needs normal temp and resolver labels, not inherited /run labels.
    # Label only a checked, fixed manager-owned inode, never a subtree.
    if os.path.exists("/sys/fs/selinux/enforce"):
        context = run_tool(Tool.MATCHPATHCON, ("-n", destination)).strip()
        if not context or b"\n" in context:
            raise StateError("Cannot determine private mount SELinux context")
        if os.getxattr(fd, "security.selinux").rstrip(b"\0") != context:
            os.setxattr(fd, "security.selinux", context + b"\0")
        if os.getxattr(fd, "security.selinux").rstrip(b"\0") != context:
            raise StateError("Cannot verify private mount SELinux context")


def _fixed_file(fd, filename, content):
    try:
        old = read_private_file(fd, filename, MAX_CONFIG_BYTES, mode=0o644)
    except FileNotFoundError:
        atomic_write(fd, filename, content, mode=0o644)
    else:
        if old != content:
            raise StateError("Unexpected private runtime configuration")


def _prepare_resolver(run):
    systemd = _directory(run, "systemd", 0o755)
    try:
        resolved = _directory(systemd, "resolve", 0o755)
        try:
            for filename in ("stub-resolv.conf", "resolv.conf"):
                _fixed_file(resolved, filename, RESOLV)
                fd = os.open(filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=resolved)
                try:
                    info = os.fstat(fd)
                    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                            or (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) != (0, 0, 0o644)):
                        raise StateError("Unsafe private resolver file")
                    _label_mount_source(fd, "/run/systemd/resolve/" + filename)
                finally:
                    os.close(fd)
            if set(os.listdir(resolved)) != {"stub-resolv.conf", "resolv.conf"}:
                raise StateError("Unexpected socket or file in private resolver directory")
        finally:
            os.close(resolved)
    finally:
        os.close(systemd)


def _prepare_temp(root):
    for filename, destination in (("tmp", "/tmp"), ("var-tmp", "/var/tmp"), ("shm", "/dev/shm")):
        fd = _directory(root, filename, 0o1777)
        try:
            _label_mount_source(fd, destination)
        finally:
            os.close(fd)


def _prepare_inspection(root):
    inspect = _directory(root, "inspect", 0o700)
    try:
        run = _directory(inspect, "run", 0o755)
        try:
            _prepare_resolver(run)
            if set(os.listdir(run)) != {"systemd"}:
                raise StateError("Unexpected offline /run contents")
        finally:
            os.close(run)
        _prepare_temp(inspect)
        if set(os.listdir(inspect)) != {"run", "tmp", "var-tmp", "shm"}:
            raise StateError("Unexpected offline mount sources")
    finally:
        os.close(inspect)


def prepare(box, *, offline=False):
    with open_trusted_directory(RUNTIME_DIR) as parent:
        root = _directory(parent, name(box), 0o700)
        try:
            run = _directory(root, "run", 0o755)
            try:
                user = _directory(run, "user", 0o755)
                try:
                    os.close(_directory(user, str(box.uid), 0o700, box.uid, box.gid))
                finally:
                    os.close(user)
                _prepare_resolver(run)
                os.close(_directory(run, "lock", 0o1777))
                os.close(_directory(run, "agy-box-display", 0o755))
                private_bus = _directory(run, credentials.DIRECTORY, 0o755)
                try:
                    _fixed_file(private_bus, "session.conf", credentials.bus_configuration(box))
                    services = _directory(private_bus, "services", 0o755)
                    try:
                        expected = {service + ".service" for service in credentials.PROMPTERS}
                        for service in credentials.PROMPTERS:
                            _fixed_file(services, service + ".service", credentials.prompt_service(service))
                        if set(os.listdir(services)) != expected:
                            raise StateError("Unexpected private bus activation service")
                    finally:
                        os.close(services)
                    if set(os.listdir(private_bus)) != {"session.conf", "services"}:
                        raise StateError("Unexpected private bus configuration")
                finally:
                    os.close(private_bus)
                _fixed_file(run, CONTAINERS_NAME, CONTAINERS_CONF)
                if set(os.listdir(run)) != {"user", "systemd", "lock", "agy-box-display",
                                           credentials.DIRECTORY, CONTAINERS_NAME}:
                    raise StateError("Unexpected private /run contents")
            finally:
                os.close(run)
            _prepare_temp(root)
            if offline:
                _prepare_inspection(root)
            _fixed_file(root, "nsswitch.conf", NSS)
            if set(os.listdir(root)) - {"run", "tmp", "var-tmp", "shm", "inspect", "nsswitch.conf"}:
                raise StateError("Unexpected private runtime resources")
        finally:
            os.close(root)


def mount_properties(box, *, rootless=False, offline=False):
    base = path(box)
    source = base + "/inspect" if offline else base
    binds = [source + "/tmp:/tmp", source + "/var-tmp:/var/tmp", source + "/shm:/dev/shm"]
    readonly = [base + "/nsswitch.conf:/etc/nsswitch.conf"]
    # Bind an entire manager-owned /run. The offline source has only resolver
    # configuration, so its view never depends on nested mount ordering.
    if offline:
        readonly.append(source + "/run:/run")
    else:
        binds.append(source + "/run:/run")
    if not offline and os.path.isdir(display.path(box.id)):
        readonly.append(display.path(box.id) + ":" + display.MOUNT)
    target = os.path.realpath("/etc/resolv.conf")
    if target not in ("/run/systemd/resolve/stub-resolv.conf", "/run/systemd/resolve/resolv.conf"):
        if target.startswith("/run/"):
            # Other distro resolv.conf symlinks must be handled explicitly.
            raise StateError("Unsupported host resolver configuration symlink")
        readonly.append(source + "/run/systemd/resolve/stub-resolv.conf:/etc/resolv.conf")
    mounts = ("--property=BindPaths=" + " ".join(binds),
              "--property=BindReadOnlyPaths=" + " ".join(readonly))
    return (*mounts,
            "--property=InaccessiblePaths=-/var/lib/sss/pipes -/var/spool -/var/lib/docker "
            "-/var/lib/containers -/var/lib/libvirt -/var/lib/snapd "
            "-/usr/libexec/agy-box-cli/host-clipboard",
            "--property=PrivateMounts=yes", "--property=PrivateIPC=yes",
            "--property=ProtectProc=invisible", "--property=ProtectSystem=full",
            "--property=ProtectKernelModules=yes",
            # ProtectKernelTunables creates locked submounts under proc/sys.
            # Linux refuses fresh proc mounts in child user/PID namespaces
            # when those masks would be uncovered. Only ordinary workloads
            # need native rootless mounts; kernel UID/capability checks
            # still deny access to parent and global tunables.
            *(("--property=ProtectKernelTunables=yes",) if not rootless else ()))


def remove(box):
    """After every owned process exits; delete only the fixed private root."""
    target = path(box)
    if not shutil.rmtree.avoids_symlink_attacks:
        raise StateError("Safe descriptor-relative runtime cleanup unavailable")
    # Child user namespaces cannot propagate mounts to the host; nevertheless
    # refuse administrator-created mounts inside the managed tree.
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        mount = line.split()[4]
        if mount == target or mount.startswith(target + "/"):
            raise StateError("Unexpected mount inside private runtime")
    with open_trusted_directory(RUNTIME_DIR) as parent:
        try:
            fd = os.open(name(box), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
        except FileNotFoundError:
            return
        try:
            info = os.fstat(fd)
            if (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) != (0, 0, 0o700):
                raise StateError("Refusing to remove unexpected private runtime root")
        finally:
            os.close(fd)
        shutil.rmtree(name(box), dir_fd=parent)
        os.fsync(parent)
