"""On-demand diagnostics: fixed layer labels and explicit corrective actions."""

import os
from pathlib import Path

from . import agy_binary, browser, display, execution, host_guard, management, resolver, transfer, wireguard
from .config import ConfigError, RUNTIME_DIR
from .identity import operator_account
from .native import NativeError
from .state import StateError, mutation_lock
from .workspace import verify_workdir

ERRORS = (StateError, ConfigError, NativeError, OSError, ValueError)


def host_checks():
    management._root()
    rows = []
    def check(component, test, action):
        try:
            test()
        except ERRORS:
            rows.append((component, "ERROR", action))
        else:
            rows.append((component, "OK", "-"))
    def require(condition):
        if not condition:
            raise StateError("Prerequisite unavailable")
    with mutation_lock():
        check("INITIALIZATION", management.ensure_initialized,
              "Repeat approved init; inspect account, collaboration group, authorization or pending removal")
        check("WORKSPACE", lambda: verify_workdir(management.load_config(),
              management.load_config().workspace_root), "Inspect selected project root permissions; use approved scoped repair")
        check("WIREGUARD", wireguard.load_tunnel, "Import a valid dedicated WireGuard file using init --wireguard")
        check("DNS_CONFIG", lambda: (resolver.load_upstream(), resolver.ca_bundle()),
              "Inspect authenticated DoT upstream and system CA package")
        check("SYSTEMD", lambda: require(host_guard.running_systemd()), "Use a booted Fedora systemd host")
        check("SELINUX", lambda: require(Path("/sys/fs/selinux/enforce").read_text().strip() == "1"),
              "Use enforcing Fedora; investigate relevant AVC denials")
        check("HOST_GUARD", host_guard.verify, "Inspect owned egress guard; stop affected boxes before recovery")
        check("AGY_BINARY", lambda: agy_binary.verify_usable(management.load_config()),
              "Verify administrator-local candidate; use agy-binary promote with approved digest")
        check("AGY_UPDATE", agy_binary.require_clear, "Run agy-binary resume")
        check("TRANSFER", lambda: require(transfer.pending() is None), "Run copy --recover before using affected boxes")
        check("BROWSER", lambda: require(os.access(browser.BIN, os.X_OK)),
              "Install the required Fedora Chromium package; do not bypass the secure launcher")
    return rows


def box_checks(box, config, *, blocked=False):
    """Report display ownership and actual read-only AGY metadata status."""
    if not host_guard.running_systemd():
        return ("NOT_RUNNING", "NOT_CHECKED", "NOT_CHECKED")
    if blocked:
        return ("NOT_CHECKED", "NOT_CHECKED", "NOT_CHECKED")
    try:
        operator = operator_account(config.operator, config.operator_uid)
        info = display._info(box, operator)
        if info is None:
            desktop = "HEADLESS"
        else:
            saved = management._read(RUNTIME_DIR, display._record_name(box.id), display.Parent, optional=True)
            desktop = ("PRESENT_UNVERIFIED" if info.get("ActiveState") == "active"
                       and saved is not None and display.parent_session(operator) == saved else "STALE")
    except ERRORS:
        desktop = "ERROR"
    try:
        agy_binary.verify_installed()
        data = execution.inspect_locked(box, config, diagnostic=True)
        version, metadata = data["version"], data["metadata"]
    except ERRORS:
        version, metadata = "UNKNOWN", "ERROR"
    return (desktop, version, metadata)


ACTIONS = {
    "ENFORCEMENT": "Unsafe boundary: stop BOX; inspect gateway/firewall and recover before open",
    "DIAGNOSTIC_ERROR": "Diagnostic refused; stop BOX and inspect enforcement/owned service state",
    "IDENTITY_ERROR": "Inspect dedicated UID/GID, locked account and private home; do not activate",
    "WORKSPACE_ERROR": "Inspect workdir and approved scoped workspace ACL repair",
    "UNASSIGNED": "Import dedicated WireGuard and explicitly configure a supported relay",
    "STOPPED": "Open BOX when ready; last observation is historical",
    "TRANSPORT": "Inspect tunnel, relay and proxy availability; open BOX to retry",
    "PROXY": "Inspect assigned proxy worker; stop BOX and open to retry",
    "RESOLVER": "Authenticated DNS lookup failed; inspect assigned exit and DoT reachability; retry open",
    "RESOLVER_DOMAIN": "Resolver SELinux domain invalid; verify installation, stop BOX and reopen; do not disable SELinux",
    "RESOLVER_START": "Private resolver startup failed; run installation doctor and retry open",
    "CHECK_FAILED": "Exit verification unsuccessful; open BOX to retry safely",
    "WRONG_EXIT": "SAFETY: external path blocked; inspect assignment and explicitly correct relay",
    "DUPLICATE": "SAFETY: external path blocked; inspect affected assignments and explicitly correct relay",
    "DESKTOP_TRANSPORT": "Independent encrypted transport unavailable; inspect desktop Mullvad routing/lockdown",
    "TRANSFER_PENDING": "Run copy --recover",
    "AGY_UPDATE_PENDING": "Run agy-binary resume",
    "RECOVERY_PENDING": "Run stop BOX; recover interrupted operation",
    "CREATE_PENDING": "Run create --resume ID",
    "GITHUB_INCOMPLETE": "Run auth refresh BOX or create --resume ID for incomplete allocation",
    "REPEAT_DELETE_RETAIN": "Repeat delete BOX --retain",
    "REPEAT_DELETE_PURGE": "Repeat delete BOX --purge --confirm ID",
    "RETAINED_IDS_RESERVED": "Private home retained; numeric IDs reserved",
    "PURGED_IDS_RESERVED": "Private home purged; numeric IDs reserved",
    "VERIFIED": "-",
}


def action(status):
    state, _, _, _, _, enabled, desktop, version, metadata, github, provider, collection, detail = status
    notes = []
    hint = ACTIONS.get(detail)
    if hint and hint != "-":
        notes.append(hint)
    if state == "ERROR" and not notes:
        notes.append("Inspect owned execution and credential services; stop BOX before retry")
    if desktop in ("ERROR", "STALE"):
        notes.append("Reopen shortcut after restoring KDE Wayland session")
    if version == "UNKNOWN":
        notes.append("Verify shared AGY executable and its native --version result")
    if metadata == "ERROR":
        notes.append("Inspect shared AGY version and run conversations BOX for redacted metadata errors")
    if (provider == "UNAVAILABLE" and state != "STOPPED") or collection == "UNAVAILABLE":
        notes.append("Inspect private Secret Service and stop and reopen the box")
    if collection in ("LOCKED", "UNINITIALIZED"):
        notes.append("Open the box desktop and run agy for the native collection prompt")
    if github in ("UNPROVISIONED", "INCOMPLETE", "UNAVAILABLE"):
        notes.append("Retry auth refresh BOX after network and private provider are ready")
    return "; ".join(notes) or "-"
