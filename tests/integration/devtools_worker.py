"""P13 actual commands executed by the ordinary authorized box shell."""
import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys
import time

PODMAN = "/usr/bin/podman"
PORT = 38113
HOST_PORT = 38114
IMAGE = "localhost/p13-built:ci"


def require(ok, message):
    if not ok:
        raise AssertionError(message)


def command(*args, timeout=90, expected=0):
    proc = subprocess.run([PODMAN, *args], stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, text=True, timeout=timeout)
    if proc.returncode != expected:
        # Only synthetic output from the local test registry/fixture.
        raise AssertionError(f"Native podman {args[0]} returned {proc.returncode}: "
                             + (proc.stdout + proc.stderr)[-2300:])
    return proc.stdout


def line(port, expected):
    deadline = time.monotonic() + 10
    while True:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1) as sock:
                sock.settimeout(2)
                with sock.makefile("rb") as stream:
                    actual = stream.readline(100)
            require(actual == (expected + "\n").encode(), "Wrong local container listener")
            return
        except OSError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(.1)


def native_info():
    require(os.getuid() != 0, "Container engine must be invoked as box UID")
    config = Path(os.environ["CONTAINERS_CONF_OVERRIDE"])
    info = config.stat()
    require(info.st_uid == 0 and stat.S_IMODE(info.st_mode) == 0o644 and not os.access(config, os.W_OK),
            "Rootless runtime config not trusted")
    require(not any(k in os.environ for k in ("DOCKER_HOST", "CONTAINER_HOST", "CONTAINER_CONNECTION")),
            "Inherited remote engine setting")
    require(not Path("/run/docker.sock").exists() and not Path("/run/podman/podman.sock").exists()
            and not Path("/run/dbus/system_bus_socket").exists(), "Host engine/system bus visible")
    data = json.loads(command("info", "--format", "json"))
    host, store = data["host"], data["store"]
    require(host["security"]["rootless"] is True, "Podman is not rootless")
    require(host["cgroupManager"] == "cgroupfs", "Unexpected native cgroup manager")
    require(host["ociRuntime"]["name"] == "crun", "Unexpected OCI runtime")
    require(Path(store["graphRoot"]).is_relative_to(Path.home() / ".local/share/containers"),
            "Unexpected nonprivate graphroot")
    require(Path(store["runRoot"]).is_relative_to(Path(os.environ["XDG_RUNTIME_DIR"])),
            "Unexpected nonprivate runroot")
    print("Native rootless engine/storage:", host["cgroupManager"], store["graphDriverName"], flush=True)


def pull(image, tag, exit_address):
    native_info()
    command("pull", "--retry=0", image, timeout=120)
    image_id = command("image", "inspect", "--format", "{{.Id}}", image).strip()
    require(image_id.startswith("sha256:") or len(image_id) == 64, "Missing pulled image identity")
    require(command("run", "--rm", "--pull=never", image, "version").strip() == "p13-static-fixture",
            "Actual pulled image did not execute")
    command("run", "--rm", "--pull=never", image,
            "fetch", f"p13-pasta-{tag}.agy-ci.net", "18080", exit_address)
    command("run", "--rm", "--pull=never", "--network=host", image,
            "fetch", f"p13-host-{tag}.agy-ci.net", "18080", exit_address)
    # Native Buildah-backed build uses the same rootless storage and boundary.
    context = Path.home() / "p13-build-context"
    context.mkdir(mode=0o700)
    (context / "Containerfile").write_text(
        "FROM " + image + "\nRUN " +
        json.dumps(["/probe", "fetch", f"p13-build-{tag}.agy-ci.net", "18080", exit_address]) +
        "\nLABEL org.opencontainers.image.title=P13-built-fixture\n")
    command("build", "--pull=never", "--no-cache", "--tag", IMAGE, str(context), timeout=180)
    require(command("run", "--rm", "--pull=never", IMAGE, "version").strip() == "p13-static-fixture",
            "Actual built image did not execute")


def start(tag):
    command("run", "--detach", "--name", "p13-pasta", "--pull=never",
            "-p", f"127.0.0.1:{PORT}:18081", IMAGE, "serve", "18081", tag)
    command("run", "--detach", "--name", "p13-host", "--pull=never",
            "--network=host", IMAGE, "serve", str(HOST_PORT), "host-" + tag)
    line(PORT, tag)
    line(HOST_PORT, "host-" + tag)
    observed = {}
    for name in ("p13-pasta", "p13-host"):
        details = json.loads(command("container", "inspect", name))[0]
        state = details["State"]
        require(state["Running"] and state["Pid"] > 0 and state["ConmonPid"] > 0,
                "Missing native container or conmon process")
        waiter = subprocess.Popen([PODMAN, "wait", name], stdin=subprocess.DEVNULL,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                  close_fds=True, start_new_session=True)
        observed[name] = {"pid": state["Pid"], "conmon": state["ConmonPid"], "engine": waiter.pid}
    (Path(os.environ["XDG_RUNTIME_DIR"]) / "p13-pids.json").write_text(json.dumps(observed))


def network(tag, exit_address, other_address):
    line(PORT, tag)
    line(HOST_PORT, "host-" + tag)
    for name, kind in (("p13-pasta", "pasta"), ("p13-host", "host")):
        command("exec", name, "/probe", "fetch", f"p13-live-{kind}-{tag}.agy-ci.net", "18080", exit_address)
        for address in ("44.55.66.1", "192.0.2.1", other_address):
            command("exec", name, "/probe", "deny", address, str(PORT), timeout=20)
        command("exec", name, "/probe", "udp", "93.184.216.34", "443")
    # Same per-box published ports, no host engine socket.
    for path in ("/run/docker.sock", "/run/podman/podman.sock"):
        require(not Path(path).exists(), "Unexpected host engine socket")


def shared(project):
    project = Path(project)
    project.mkdir(mode=0o2775)
    command("run", "--rm", "--pull=never", "--userns=keep-id",
            "--user", f"{os.getuid()}:{os.getgid()}", "--group-add", "keep-groups",
            "--volume", str(project) + ":/project:z", IMAGE,
            "write", "/project/from-container")
    created = project / "from-container"
    require(created.read_text() == "rootless container\n" and created.stat().st_uid == os.getuid(),
            "Native keep-id bind mount did not preserve collaborator owner")


def cross_tab(tag, exit_address):
    line(PORT, tag)
    line(HOST_PORT, "host-" + tag)
    for name in ("p13-pasta", "p13-host"):
        require(command("exec", name, "/probe", "version").strip() == "p13-static-fixture",
                "Native container exec failed from another terminal")
        command("exec", name, "/probe", "fetch",
                "p13-cross-" + name + "-" + tag + ".agy-ci.net", "18080", exit_address)


def offline(tag):
    for name in ("p13-pasta", "p13-host"):
        command("exec", name, "/probe", "deny", "93.184.216.34", "18080", timeout=20)
        # The authenticated resolver now tolerates delayed TLS responses;
        # libc and pasta may retry a failed lookup. Require a real negative
        # getaddrinfo result within a finite budget, not process timeout.
        start = time.monotonic()
        command("exec", name, "/probe", "deny-dns", "p13-offline-" + name + "-" + tag + ".agy-ci.net.",
                timeout=60)
        print("Native container DNS denial:", name, round(time.monotonic() - start, 2), "s", flush=True)
    line(PORT, tag)
    line(HOST_PORT, "host-" + tag)


def reopen():
    native_info()
    require(command("ps", "--format", "{{.Names}}").strip() == "",
            "Stopped box retained active container state")
    require(command("run", "--rm", "--pull=never", IMAGE, "version").strip() == "p13-static-fixture",
            "Private image storage not retained after stop/reopen")


def main():
    mode, *args = sys.argv[1:]
    actions = {"pull": pull, "start": start, "network": network, "shared": shared,
               "offline": offline, "cross_tab": cross_tab, "local": lambda tag: (line(PORT, tag), line(HOST_PORT, "host-" + tag)),
               "reopen": reopen}
    actions[mode](*args)
    print("PASS: P13 native box workload " + mode, flush=True)


if __name__ == "__main__":
    main()
