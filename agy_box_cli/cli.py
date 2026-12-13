"""Public entry point. Incomplete identities cannot launch."""

import argparse
import os
import sys
import subprocess

from . import __version__
from .config import ConfigError
from .native import NativeError
from .state import StateError


class Parser(argparse.ArgumentParser):
    def __init__(self, *args, **kwargs):
        kwargs.setdefault("allow_abbrev", False)
        super().__init__(*args, **kwargs)


def parser():
    cli = Parser(prog="agy-box-cli", description="Manage persistent Antigravity CLI identities.")
    cli.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    commands = cli.add_subparsers(dest="command")
    init = commands.add_parser("init", help="Initialize infrastructure")
    init.add_argument("--operator", help="Designated local administrator account")
    init.add_argument("--workspace", help="Workspace (defaults to saved configuration or /srv/projects)")
    wg = init.add_mutually_exclusive_group()
    wg.add_argument("--wireguard", metavar="FILE", help="Import a private declarative WireGuard configuration")
    wg.add_argument("--wireguard-stdin", action="store_true", help="Read one private configuration from a pipe")
    init.add_argument("--dns-address", action="append", help="Alternative numeric IPv4 DoT upstream (repeatable)")
    init.add_argument("--dns-name", help="Alternative DoT TLS authentication hostname")
    init.add_argument("--dns-reset", action="store_true", help="Restore the built-in authenticated DNS upstream")
    init.add_argument("--approve-workspace", action="store_true",
                      help="Approve permission changes to the selected workspace root")
    init.add_argument("--repair-existing", action="store_true",
                      help="Also repair existing entries within that approved tree")
    create = commands.add_parser("create", help="Create a box identity")
    for option in ("name", "color", "relay", "workdir", "resume"):
        create.add_argument("--" + option)
    create.add_argument("--confirm", action="store_true", help="Confirm explicit relay correction during resume")
    listing = commands.add_parser("list", help="List boxes")
    listing.add_argument("--json", action="store_true", help="Machine-readable nonsecret box selection data")
    setup = commands.add_parser("setup-status", help="Installation readiness and recovery state")
    setup.add_argument("--check", action="store_true", help="Check native prerequisites and GitHub source authorization")
    commands.add_parser("relays", help="List supported exit relays")
    for name, description in (
        ("open", "Open a box terminal"),
        ("desktop-open", "Open the native box Konsole shortcut"),
        ("config", "Configure a box"),
        ("conversations", "List conversations"),
        ("stop", "Stop a box runtime"),
        ("delete", "Remove a box"),
    ):
        command = commands.add_parser(name, help=description)
        command.add_argument("box", metavar="BOX")
        if name == "conversations":
            command.add_argument("--json", action="store_true", help="Validated conversation selection data")
        if name == "config":
            for option in ("name", "color", "relay", "workdir"):
                command.add_argument("--" + option)
            command.add_argument("--confirm", action="store_true", help="Confirm explicit relay reassignment")
        if name == "delete":
            choice = command.add_mutually_exclusive_group()
            choice.add_argument("--retain", dest="decision", action="store_const", const="retain",
                                help="Retire the identity and retain its private home")
            choice.add_argument("--purge", dest="decision", action="store_const", const="purge",
                                help="Permanently remove only the private home")
            command.add_argument("--confirm", metavar="ID", help="Exact immutable ID for purge")
    copy = commands.add_parser("copy", help="Transfer an individual conversation")
    copy.add_argument("src", metavar="SRC", nargs="?")
    copy.add_argument("dst", metavar="DST", nargs="?")
    copy.add_argument("id", metavar="ID", nargs="?")
    copy.add_argument("--overwrite", action="store_true")
    copy.add_argument("--allow-incomplete", action="store_true",
                      help="Explicitly acknowledge reported unresolved dependencies")
    copy.add_argument("--recover", action="store_true", help="Recover the interrupted transfer")
    copy.add_argument("--plan", action="store_true", help="Inspect unresolved dependencies and collisions without export")
    auth = commands.add_parser("auth", help="Manage GitHub credential provisioning")
    refresh = auth.add_subparsers(dest="action", required=True).add_parser("refresh")
    refresh.add_argument("box", metavar="BOX")
    binary = commands.add_parser("agy-binary", help="Manually promote or recover the shared AGY executable")
    actions = binary.add_subparsers(dest="binary_action", required=True)
    promote = actions.add_parser("promote")
    promote.add_argument("--sha256", required=True)
    rollback = actions.add_parser("rollback")
    rollback.add_argument("--sha256", required=True)
    rollback.add_argument("--compatible-state", action="store_true")
    actions.add_parser("resume")
    doctor = commands.add_parser("doctor", help="Diagnose configuration and runtime")
    doctor.add_argument("box", metavar="BOX", nargs="?")
    return cli


def main(argv=None):
    cli = parser()
    args = cli.parse_args(argv)
    if args.command is None:
        from .menu import run
        return run()
    from . import audit
    with audit.operation(args.command) as event:
        result = dispatch(cli, args)
        event.success = result == 0
        return result


def dispatch(cli, args):
    if args.command == "copy":
        if args.recover:
            if any((args.src, args.dst, args.id, args.overwrite, args.allow_incomplete, args.plan)):
                cli.error("copy --recover accepts no other arguments")
        elif not all((args.src, args.dst, args.id)):
            cli.error("copy requires SRC DST ID or --recover")
    try:
        if args.command == "desktop-open":
            from .display import open_desktop
            from .config import validate_box_id
            try:
                reference = validate_box_id(args.box)
            except ConfigError:
                from .menu import local_reference
                reference = local_reference(args.box)
            open_desktop(reference)
            return 0
        if args.command == "open":
            from .authorization import LAUNCHER
            from .config import validate_box_id
            if not sys.stdin.isatty() or not sys.stdout.isatty():
                raise StateError("Open requires an interactive terminal; no changes made")
            if os.geteuid() == 0:
                from . import management, authorization
                from .state import mutation_lock
                with mutation_lock():
                    management.ensure_initialized()
                    records, pending = management._all_records()
                    box_id = management._resolve(args.box, records, pending)
                return authorization.main(["open", box_id])
            try:
                box_id = validate_box_id(args.box)
            except ConfigError:
                from .menu import local_reference
                box_id = local_reference(args.box)
            os.execv("/usr/bin/sudo", ("sudo", "-n", "--", LAUNCHER, "open", box_id))
        if args.command == "delete":
            from . import lifecycle
            reference, decision, confirmation = args.box, args.decision, args.confirm
            if decision is None:
                if not sys.stdin.isatty() or not sys.stdout.isatty() or confirmation is not None:
                    raise StateError("Choose --retain or --purge; no changes made")
                box = lifecycle.describe(reference)
                reference = box.id
                print(f"Box {box.name} ({box.id}); private home {box.home}. Shared data is preserved.")
                decision = input("Type retain or purge (anything else cancels): ").strip()
                if decision == "purge":
                    confirmation = input("Type the exact immutable box ID to confirm purge: ").strip()
            result = lifecycle.delete(reference, decision, confirmation=confirmation)
            print(f"{result.id}: {result.decision} complete; UID/GID and subordinate IDs remain reserved.")
            return 0
        if args.command == "copy":
            import json
            from . import transfer
            if args.recover:
                print(transfer.recovery_message(transfer.recover()))
            else:
                def show_plan(plan):
                    target = plan["destination_name"]
                    print(f"Destination {target} [{plan['destination']}]")
                    print("Selected IDs " + ", ".join(plan["ids"]))
                    if plan["unresolved"]:
                        print("Unresolved dependencies " + ", ".join(plan["unresolved"]))
                    if plan["collisions"]:
                        print("Existing artifacts will be backed up before replacement.")
                        for artifact in plan["collisions"]:
                            print("  " + artifact)

                def review(plan):
                    show_plan(plan)
                    if plan["unresolved"]:
                        prompt = ("Copy with these omissions and back up and replace the listed artifacts?"
                                  if plan["collisions"] else "Copy with the listed omissions?")
                    else:
                        prompt = "Overwrite?"
                    while True:
                        answer = input(prompt + " [y/N]: ").strip().lower()
                        if answer in ("", "n", "no", "y", "yes"):
                            return answer in ("y", "yes")
                        print("Enter y or n.")

                result = transfer.copy(args.src, args.dst, args.id,
                                       overwrite=args.overwrite, allow_incomplete=args.allow_incomplete,
                                       review=review if sys.stdin.isatty() and sys.stdout.isatty() else None,
                                       plan_only=args.plan)
                if args.plan:
                    show_plan(result)
                    return 0
                if result is None:
                    print("Copy canceled.")
                    return 0
                print("Copied IDs: " + ", ".join(result["ids"]))
                print("Source workspace: " + (json.dumps(result["workspace"], ensure_ascii=True)
                      if result["workspace"] is not None else "unknown"))
                if result["unresolved"]:
                    print("Acknowledged unresolved dependencies: " + ", ".join(result["unresolved"]))
                print("Identified dependencies only; complete lineage is not guaranteed.")
                if result["backup"]:
                    print("Private overwrite backup: ~/.gemini/antigravity-cli/" + result["backup"])
            return 0
        if args.command == "agy-binary":
            from .agy_binary import update
            digest = update(args.binary_action, getattr(args, "sha256", None),
                            compatible=getattr(args, "compatible_state", False))
            print("Shared AGY installed: sha256=" + digest)
            return 0
        if args.command == "relays":
            from .relay import catalog
            for relay in sorted(catalog().values(), key=lambda entry: entry.id):
                print(f"{relay.id}\t{relay.hostname}")
            return 0
        if args.command == "setup-status":
            import json
            from .setup_state import status
            result = status(check=args.check)
            print(json.dumps(result, ensure_ascii=True))
            return 0 if not args.check or result["ready"] else 3
        if args.command in ("init", "create", "list", "config", "doctor", "stop", "auth", "conversations"):
            from . import management
            if args.command == "init":
                operator = args.operator or os.environ.get("SUDO_USER")
                if not operator:
                    raise ConfigError("Specify --operator for identity initialization")
                from .resolver import Upstream, load_upstream
                if bool(args.dns_address) != bool(args.dns_name):
                    raise ConfigError("Specify --dns-address and --dns-name together")
                if args.dns_reset and args.dns_address:
                    raise ConfigError("Choose either --dns-reset or a custom upstream")
                dns = Upstream() if args.dns_reset else (
                    Upstream(",".join(args.dns_address), args.dns_name) if args.dns_address else None)
                tunnel = None
                if args.wireguard is not None:
                    management._root()
                    from .identity import operator_account
                    from .wireguard import read_import
                    tunnel = read_import(args.wireguard, operator_account(operator).pw_uid)
                elif args.wireguard_stdin:
                    management._root()
                    from .wireguard import parse_tunnel
                    from .config import MAX_CONFIG_BYTES
                    if sys.stdin.isatty():
                        raise ConfigError("Use the installer for private paste, or pipe one configuration")
                    tunnel = parse_tunnel(sys.stdin.buffer.read(MAX_CONFIG_BYTES + 1))
                management.initialize(operator, args.workspace, args.approve_workspace,
                                      args.repair_existing)
                if tunnel is not None or dns is not None:
                    from .state import mutation_lock
                    from .wireguard import import_tunnel
                    from .resolver import configure as configure_dns
                    with mutation_lock():
                        management.ensure_initialized()
                        if tunnel is not None:
                            import_tunnel(tunnel)
                        if dns is not None:
                            configure_dns(dns)
                    print("Network configuration saved.")
                else:
                    print("Identity foundation initialized.")
                current = load_upstream()
                print(f"Authenticated DNS {current.auth_name} via {', '.join(current.addresses)}")
                return 0
            if args.command == "create":
                if args.resume is None and sys.stdin.isatty() and sys.stdout.isatty():
                    from .menu import pick_relay
                    from .colors import select
                    if args.name is None:
                        args.name = input("Box name: ").strip()
                    if args.color is None:
                        args.color = select(used={b.color for b, _ in management.list_boxes()})
                    if args.relay is None:
                        args.relay = pick_relay()
                box = management.create(args.name, args.color, args.relay, args.workdir, args.resume,
                                        confirm=args.confirm)
                print(f"{box.id}: box provisioned. Do not use ordinary gh auth logout; it may revoke the shared credential.")
                return 0
            if args.command == "auth":
                box = management.refresh_github(args.box)
                print(f"{box.id}: GitHub credential securely provisioned. Do not use ordinary gh auth logout.")
                return 0
            if args.command == "config":
                box = management.configure(args.box, name=args.name, color=args.color,
                                           relay=args.relay, workdir=args.workdir, confirm=args.confirm)
                print(f"{box.id}\t{box.name}\t{box.color}\t{box.relay}\t{box.workdir}")
                return 0
            if args.command == "conversations":
                import json
                data = management.conversations(args.box)
                if args.json:
                    print(json.dumps(data, ensure_ascii=True))
                    return 0
                if not data["initialized"]:
                    print("Uninitialized AGY state; no conversations.")
                    return 0
                print("ID\tTITLE\tWORKSPACE\tMODIFIED\tSTATUS\tSIZE\tIDENTIFIED_CHILDREN")
                # JSON encoding protects the terminal against control characters
                # in native titles and paths; unknown is distinct from empty.
                def field(value):
                    return "unknown" if value is None else json.dumps(value, ensure_ascii=True)
                for row in data["conversations"]:
                    print("\t".join((row["id"], field(row["title"]), field(row["workspace"]),
                                     row["modified"], row["status"], row["size"],
                                     field(row["children"]))))
                return 0
            if args.command == "stop":
                quality = management.stop(args.box)
                print("Owned execution and network runtime stopped.")
                print({"GRACEFUL": "Workloads terminated gracefully.",
                       "FORCED": "Systemd forced workload termination.",
                       "ABORTED": "A workload terminated with SIGABRT.",
                       "UNKNOWN": "Workload termination outcome could not be verified.",
                       "NO_WORKLOAD": "No workloads required termination."}[quality])
                return 0
            if args.command == "doctor":
                from . import clipboard
                from .diagnostics import host_checks, action
                print("HOST_COMPONENT\tSTATE\tACTION")
                for row in host_checks():
                    print("\t".join(row), flush=True)
                print("ID\tRELAY\tRUNTIME\tNETWORK\tLAST_EXIT\tCHECKED_AT_EPOCH\tOBSERVED_AT_EPOCH\tENABLED\tDISPLAY\tAGY_VERSION\tAGY_METADATA\tGITHUB\tCREDENTIAL_PROVIDER\tCOLLECTION\tDETAIL\tACTION")
                boxes = management.diagnose(args.box, extra=True)
                for box, status in boxes:
                    print("\t".join((box.id, box.relay, *status, action(status))))
                if boxes:
                    config = management.load_config()
                    print("ID\tSYSTEM_CLIPBOARD\tLAST_TRANSFER\tTRANSFER_AT_EPOCH")
                    for box, _ in boxes:
                        print("\t".join((box.id, *clipboard.status(box, config))))
                return 0
            if args.command == "list" and args.json:
                import json
                print(json.dumps(management.list_boxes(selection=True), ensure_ascii=True))
                return 0
            print("ID\tNAME\tRELAY\tRUNTIME\tNETWORK\tLAST_EXIT\tCHECKED_AT_EPOCH\tOBSERVED_AT_EPOCH\tENABLED\tDETAIL\tPROVISIONING")
            for box, state, status in management.list_boxes(network=True):
                print("\t".join((box.id, box.name, box.relay, *status, state)))
            return 0
    except (ConfigError, StateError, NativeError, OSError) as error:
        print("agy-box-cli: " + (str(error) if not isinstance(error, OSError)
                                  else "Protected state or native account resources unavailable"),
              file=sys.stderr)
        return 3
    except subprocess.TimeoutExpired:
        print("agy-box-cli: native operation timed out; inspect doctor before retrying", file=sys.stderr)
        return 3
    except (EOFError, KeyboardInterrupt):
        print("agy-box-cli: interrupted; no usable box was launched", file=sys.stderr)
        return 3
    raise AssertionError("Unhandled parsed CLI command")
