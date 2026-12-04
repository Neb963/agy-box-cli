"""Public entry point. Incomplete operations never launch or mutate state."""

import argparse
import sys

from . import __version__


class Parser(argparse.ArgumentParser):
    def __init__(self, *args, **kwargs):
        kwargs.setdefault("allow_abbrev", False)
        super().__init__(*args, **kwargs)


def parser():
    cli = Parser(prog="agy-box-cli", description="Manage persistent Antigravity CLI identities.")
    cli.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    commands = cli.add_subparsers(dest="command")
    for name, description in (
        ("init", "Initialize infrastructure"),
        ("create", "Create a box"),
        ("list", "List boxes"),
        ("relays", "List supported exit relays"),
    ):
        commands.add_parser(name, help=description)
    for name, description in (
        ("open", "Open a box terminal"),
        ("config", "Configure a box"),
        ("conversations", "List conversations"),
        ("stop", "Stop a box runtime"),
        ("delete", "Remove a box"),
    ):
        command = commands.add_parser(name, help=description)
        command.add_argument("box", metavar="BOX")
    copy = commands.add_parser("copy", help="Transfer an individual conversation")
    copy.add_argument("src", metavar="SRC")
    copy.add_argument("dst", metavar="DST")
    copy.add_argument("id", metavar="ID")
    copy.add_argument("--overwrite", action="store_true")
    auth = commands.add_parser("auth", help="Manage GitHub credential provisioning")
    refresh = auth.add_subparsers(dest="action", required=True).add_parser("refresh")
    refresh.add_argument("box", metavar="BOX")
    doctor = commands.add_parser("doctor", help="Diagnose configuration and runtime")
    doctor.add_argument("box", metavar="BOX", nargs="?")
    return cli


def main(argv=None):
    cli = parser()
    args = cli.parse_args(argv)
    if args.command is None:
        cli.print_help()
    # This gate must remain until the corresponding production path is safe.
    print("agy-box-cli: operation unavailable in this development checkpoint; no changes made.",
          file=sys.stderr)
    return 3
