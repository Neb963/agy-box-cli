"""Public entry point. Incomplete identities cannot launch."""

import argparse
import os
import sys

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
    init.add_argument("--workspace", default="/srv/projects")
    init.add_argument("--wireguard", metavar="FILE", help="Import a private declarative WireGuard configuration")
    init.add_argument("--dns-address", action="append", help="Alternative numeric IPv4 DoT upstream (repeatable)")
    init.add_argument("--dns-name", help="Alternative DoT TLS authentication hostname")
    init.add_argument("--approve-workspace", action="store_true",
                      help="Approve permission changes to the selected workspace root")
    init.add_argument("--repair-existing", action="store_true",
                      help="Also repair existing entries within that approved tree")
    create = commands.add_parser("create", help="Create a box identity")
    for option in ("name", "color", "relay", "workdir", "resume"):
        create.add_argument("--" + option)
    commands.add_parser("list", help="List boxes")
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
        if name == "config":
            for option in ("name", "color", "relay", "workdir"):
                command.add_argument("--" + option)
            command.add_argument("--confirm", action="store_true", help="Confirm explicit relay reassignment")
    copy = commands.add_parser("copy", help="Transfer an individual conversation")
    copy.add_argument("src", metavar="SRC")
    copy.add_argument("dst", metavar="DST")
    copy.add_argument("id", metavar="ID")
    copy.add_argument("--overwrite", action="store_true")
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
        cli.print_help()
    try:
        if args.command == "desktop-open":
            from .display import open_desktop
            open_desktop(args.box)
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
                raise StateError("Use immutable box ID for passwordless open, or sudo agy-box-cli open NAME") from None
            os.execv("/usr/bin/sudo", ("sudo", "-n", "--", LAUNCHER, "open", box_id))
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
        if args.command in ("init", "create", "list", "config", "doctor", "stop", "auth", "conversations"):
            from . import management
            if args.command == "init":
                operator = args.operator or os.environ.get("SUDO_USER")
                if not operator:
                    raise ConfigError("Specify --operator for identity initialization")
                from .resolver import Upstream
                if bool(args.dns_address) != bool(args.dns_name):
                    raise ConfigError("Specify --dns-address and --dns-name together")
                dns = Upstream(",".join(args.dns_address), args.dns_name) if args.dns_address else None
                tunnel = None
                if args.wireguard is not None:
                    management._root()
                    from .identity import operator_account
                    from .wireguard import read_import
                    tunnel = read_import(args.wireguard, operator_account(operator).pw_uid)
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
                    print("Network configuration imported; open requires a verified execution boundary.")
                else:
                    print("Identity foundation initialized; select/import network configuration before opening.")
                return 0
            if args.command == "create":
                if args.resume is None and sys.stdin.isatty():
                    for field in ("name", "color", "relay"):
                        if getattr(args, field) is None:
                            setattr(args, field, input(field + ": ").strip())
                box = management.create(args.name, args.color, args.relay, args.workdir, args.resume)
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
                management.stop(args.box)
                print("Owned execution and network runtime stopped.")
                return 0
            if args.command == "doctor":
                print("ID\tRELAY\tRUNTIME\tNETWORK\tLAST_EXIT\tCHECKED_AT_EPOCH\tOBSERVED_AT_EPOCH\tENABLED\tGITHUB\tCREDENTIALS\tDETAIL")
                for box, status in management.diagnose(args.box):
                    print("\t".join((box.id, box.relay, *status)))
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
    except (EOFError, KeyboardInterrupt):
        print("agy-box-cli: interrupted; no usable box was launched", file=sys.stderr)
        return 3
    print("agy-box-cli: operation unavailable in this development checkpoint; no changes made.",
          file=sys.stderr)
    return 3
