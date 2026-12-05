"""One fixed root launcher and exact operator-only sudo authorization."""

import os
import sys

from .config import CONFIG_DIR, MAX_CONFIG_BYTES, load_config, validate_box_id, ConfigError
from .identity import operator_account
from .native import NativeError, Tool, run_tool
from .state import (StateError, atomic_write, mutation_lock, open_trusted_directory,
                    read_private_file, remove_private_file)

LAUNCHER = "/usr/libexec/agy-box-cli-launch"
SUDO_DIR = "/etc/sudoers.d"
SUDO_NAME = "agy-box-cli"


def sudoers_rule(uid, *, legacy=False):
    if type(uid) is not int or not 1 <= uid <= 4294967294:
        raise StateError("Invalid designated operator UID")
    actions = "open" if legacy else "(open|desktop)"
    return (f"#{uid} ALL=(root) NOPASSWD: NOSETENV: "
            f"{LAUNCHER} ^{actions} [0-9a-f]{{16}}$\n").encode("ascii")


def install_authorization(config):
    expected = sudoers_rule(config.operator_uid)
    with open_trusted_directory(CONFIG_DIR) as private:
        stage = ".sudoers-check"
        atomic_write(private, stage, expected, mode=0o440)
        try:
            try:
                run_tool(Tool.VISUDO, ("-c", "-f", CONFIG_DIR + "/" + stage))
            except NativeError:
                raise StateError("Candidate launcher sudoers rule failed visudo validation") from None
            with open_trusted_directory(SUDO_DIR, private=False) as directory:
                try:
                    current = read_private_file(directory, SUDO_NAME, MAX_CONFIG_BYTES, mode=0o440)
                except FileNotFoundError:
                    current = None
                if current not in (None, expected, sudoers_rule(config.operator_uid, legacy=True)):
                    raise StateError("Refusing to overwrite an unexpected sudoers policy")
                if current != expected:
                    atomic_write(directory, SUDO_NAME, expected, mode=0o440)
                try:
                    run_tool(Tool.VISUDO, ("-c",))
                except BaseException as error:
                    if current is None:
                        remove_private_file(directory, SUDO_NAME, mode=0o440)
                    elif current != expected:
                        atomic_write(directory, SUDO_NAME, current, mode=0o440)
                    if isinstance(error, NativeError):
                        raise StateError("Complete installed sudoers policy failed visudo validation") from None
                    raise
        finally:
            remove_private_file(private, stage, mode=0o440)


def validate_launch(argv, environ, config, euid):
    if euid != 0:
        raise StateError("Launcher must be invoked via authorized sudo")
    if len(argv) != 2 or argv[0] not in ("open", "desktop"):
        raise StateError("Launcher accepts only open or desktop and one immutable box ID")
    box_id = validate_box_id(argv[1])
    if (environ.get("SUDO_UID") != str(config.operator_uid)
            or environ.get("SUDO_USER") != config.operator):
        raise StateError("Launcher caller is not the designated operator")
    operator_account(config.operator, config.operator_uid)
    return box_id


def main(argv=None):
    from . import audit
    with audit.operation("launcher") as event:
        result = _main(argv)
        event.success = result == 0
        return result


def _main(argv=None):
    from . import audit
    argv = sys.argv[1:] if argv is None else argv
    try:
        if os.geteuid() != 0:
            raise StateError("Launcher must be invoked via authorized sudo")
        if len(argv) != 2 or argv[0] not in ("open", "desktop"):
            raise StateError("Launcher accepts only open or desktop and one immutable box ID")
        validate_box_id(argv[1])
        with mutation_lock():
            from .management import load_box, pending_create, ensure_initialized
            config = ensure_initialized()
            box_id = validate_launch(argv, os.environ, config, os.geteuid())
            audit.identify(box_id)
            from .lifecycle import require_available
            require_available(box_id)
            if pending_create(box_id) is not None:
                raise StateError("Box creation is incomplete")
            box = load_box(box_id)
            if argv[0] == "desktop":
                from .agy_binary import require_clear, verify_installed
                from .identity import check_box_identity
                from .execution import excluded
                from .display import ensure_locked
                require_clear()
                if excluded(box_id):
                    raise StateError("Interrupted execution operation; run stop or copy --recover before opening")
                if check_box_identity(box, config.project_gid) != box:
                    raise StateError("Box identity differs from canonical configuration")
                verify_installed()
                # Refresh only manager-generated resources as the operator.
                # This also migrates old named profiles on their next launch,
                # without changing the administrator's ordinary default.
                from .desktop import publish
                publish(config, box)
                ensure_locked(box, config, required=True)
                return 0
            from .execution import launch_locked
            process = launch_locked(box, config, os.environ.get("TERM", "xterm-256color"))
        # Never retain the mutation lock for a live terminal or detached job.
        return process.wait()
    except (StateError, ConfigError, NativeError, OSError) as error:
        print("agy-box-cli-launch: " + (str(error) if not isinstance(error, OSError)
                                        else "Protected state unavailable"), file=sys.stderr)
        return 3
