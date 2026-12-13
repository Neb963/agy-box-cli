"""Protected, redacted installation state; no VPN key or token is serialized."""
from . import agy_binary, display, github, lifecycle, management, wireguard
from .config import CONFIG_DIR, CONFIG_NAME, STATE_DIR, Config, InitRequest
from .diagnostics import ERRORS, host_checks
from .identity import operator_account
from .state import StateError, mutation_lock


def _snapshot():
    return (management._read(CONFIG_DIR, CONFIG_NAME, Config, optional=True),
            management._read(STATE_DIR, management.INIT_PENDING, InitRequest, optional=True),
            lifecycle.uninstall_state(), lifecycle.package_maintenance(),
            agy_binary.pending(), management.inventory())


def status(*, check=False):
    management._root()
    with mutation_lock():
        snapshot = _snapshot()
        existing, pending, removed, package_pending, binary_pending, inventory = snapshot
        _, creating, _ = inventory
        boxes = management.inventory_boxes(*inventory)
        selected = pending or existing
        result = {
            "operator": selected.operator if selected else None,
            "workspace": selected.workspace_root if selected else None,
            "initialized": False, "init_pending": pending is not None,
            "uninstall": removed.phase if removed else None,
            "package_maintenance": package_pending,
            "wireguard": "missing", "agy": "missing",
            "agy_version": None,
            "agy_pending": binary_pending is not None,
            "boxes": [{"id": box.id, "name": box.name, "pending": box.id in creating}
                      for _, box in sorted(boxes.items())],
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
            result["agy"] = "unverified"
            if existing is not None:
                result["agy_version"] = agy_binary.verify_usable(existing)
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
               "No unique verified live KWin compositor; use the ordinary KDE Plasma Wayland session")
        # Same native source check as provisioning; do not retain credentials
        # or any API result in this diagnostic.
        try:
            if existing is None:
                raise StateError("Setup required")
            github.source(existing)
        except github.SourceError as error:
            result["github_source"] = error.reason
            rows.append(("GITHUB_SOURCE", "ERROR", str(error)))
        except ERRORS:
            result["github_source"] = "PROVIDER_UNAVAILABLE"
            rows.append(("GITHUB_SOURCE", "ERROR", github.SOURCE_ACTIONS["PROVIDER_UNAVAILABLE"]))
        else:
            result["github_source"] = "OK"
            rows.append(("GITHUB_SOURCE", "OK", "-"))
        # A stopped box is normal. An offline or incomplete live path is
        # not. Doctor performs no activation; it can only block unsafe paths.
        if result["initialized"]:
            try:
                observations = management.diagnose()
                if {box.id: box for box, _ in observations} != boxes:
                    raise StateError("Box inventory changed")
                states = {box.id: values for box, values in observations}
                for box in result["boxes"]:
                    values = states[box["id"]]
                    box.update(runtime=values[0], network=values[1],
                               github=values[-3], detail=values[-1])
                    box["problem"] = (values[0] in ("ERROR", "STARTING", "TRANSFER_PENDING")
                                      or values[1] == "OFFLINE" or values[-3] == "INCOMPLETE"
                                      or values[0] == "RUNNING" and (values[1], values[5]) != ("ONLINE", "yes")
                                      or values[-1] in ("WRONG_EXIT", "DUPLICATE", "ENFORCEMENT"))
            except ERRORS:
                rows.append(("BOX_STATE", "ERROR", "Inspect agy-box-cli doctor and repeat Installation doctor"))
        with mutation_lock():
            changed = _snapshot() != snapshot
        if changed:
            rows.append(("INVENTORY", "ERROR", "Installation state changed during checks. Repeat Installation doctor."))
        result["checks"] = rows
        result["ready"] = all(row[1] == "OK" for row in rows) and not any(
            box["pending"] or box.get("problem") for box in result["boxes"])
    return result
