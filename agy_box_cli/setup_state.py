"""Protected, redacted installation state; no VPN key or token is serialized."""
from . import agy_binary, display, github, lifecycle, management, wireguard
from .config import CONFIG_DIR, CONFIG_NAME, STATE_DIR, Config, InitRequest
from .diagnostics import ERRORS, host_checks
from .identity import operator_account
from .state import StateError, mutation_lock


def status(*, check=False):
    management._root()
    with mutation_lock():
        existing = management._read(CONFIG_DIR, CONFIG_NAME, Config, optional=True)
        pending = management._read(STATE_DIR, management.INIT_PENDING, InitRequest, optional=True)
        selected = pending or existing
        removed = lifecycle.uninstall_state()
        records, creating = management._all_records()
        result = {
            "operator": selected.operator if selected else None,
            "workspace": selected.workspace_root if selected else None,
            "initialized": False, "init_pending": pending is not None,
            "uninstall": removed.phase if removed else None,
            "wireguard": "missing", "agy": "missing",
            "agy_pending": agy_binary.pending() is not None,
            "boxes": [{"id": box.id, "name": box.name, "pending": box.id in creating}
                      for box in records.values()],
            "checks": [], "ready": False,
        }
        try:
            management.ensure_initialized()
            result["initialized"] = True
        except ERRORS:
            pass
        try:
            wireguard.load_tunnel()
            result["wireguard"] = "valid"
        except FileNotFoundError:
            pass
        except ERRORS:
            result["wireguard"] = "invalid"
        try:
            agy_binary.verify_installed()
            result["agy"] = "valid"
        except ERRORS:
            pass
    if check:
        rows = host_checks()
        def verify(name, test, action):
            try:
                if not test():
                    raise StateError("Not ready")
            except ERRORS:
                rows.append((name, "ERROR", action))
            else:
                rows.append((name, "OK", "-"))
        verify("KDE_WAYLAND", lambda: display.parent_session(operator_account(existing.operator, existing.operator_uid)) if existing else False,
               "Use your ordinary KDE Plasma Wayland session")
        # Same native source check as provisioning; do not retain credentials
        # or any API result in this diagnostic.
        verify("GITHUB_SOURCE", lambda: bool(github.source(existing)) if existing else False,
               "Sign into GitHub using the administrator's native gh account")
        result["checks"] = rows
        result["ready"] = all(row[1] == "OK" for row in rows)
    return result
