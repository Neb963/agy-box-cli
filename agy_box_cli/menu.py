"""TTY-only menu; every action uses the same public argument parser."""

import os
import subprocess
import sys


def _ask(label, *, optional=False, read=input):
    value = read(label + ": ").strip()
    if not value and not optional:
        raise ValueError("A value is required; no changes made")
    return value


def arguments(choice, read=input):
    def ask(label, optional=False):
        return _ask(label, optional=optional, read=read)

    def yes(label):
        answer = ask(label + " [yes/no]", True).lower()
        if answer not in ("", "yes", "no"):
            raise ValueError("Enter yes or no; no changes made")
        return answer == "yes"

    def options(fields):
        args = []
        for flag, label in fields:
            value = ask(label + " (blank: unchanged/default)", True)
            if value:
                args.extend((flag, value))
        return args

    if choice == "1":
        return ["list"]
    if choice == "2":
        return ["create", "--name", ask("Name"), "--color", ask("Color (#RRGGBB)"),
                "--relay", ask("Relay ID"), *options((("--workdir", "Working directory"),))]
    if choice == "3":
        return ["open", ask("Box ID (or name when running with sudo)")]
    if choice == "4":
        reference = ask("Box")
        args = options((("--name", "Name"), ("--color", "Color (#RRGGBB)"),
                        ("--relay", "Relay ID"), ("--workdir", "Working directory")))
        if "--relay" in args:
            if not yes("Confirm stopping runtime and reassigning the relay"):
                raise ValueError("Relay change canceled; no changes made")
            args.append("--confirm")
        return ["config", reference, *args]
    if choice == "5":
        return ["relays"]
    if choice == "6":
        return ["conversations", ask("Box")]
    if choice == "7":
        args = ["copy", ask("Stopped source box"), ask("Stopped destination box"),
                ask("Full conversation UUID")]
        if yes("Authorize replacing colliding selected artifacts"):
            args.append("--overwrite")
        if yes("Acknowledge unresolved dependencies if reported"):
            args.append("--allow-incomplete")
        return args
    if choice == "8":
        return ["auth", "refresh", ask("Box")]
    if choice == "9":
        return ["stop", ask("Box")]
    if choice == "10":
        # The direct command displays the exact home and confirms the decision.
        return ["delete", ask("Box")]
    if choice == "11":
        reference = ask("Box (blank: all and host)", True)
        return ["doctor", *([reference] if reference else [])]
    if choice == "12":
        args = ["init", *options((("--operator", "Operator"), ("--workspace", "Workspace"),
                                  ("--wireguard", "Private WireGuard file")))]
        address = ask("Alternative DoT IPv4 addresses (space-separated, blank: default)", True)
        if address:
            for item in address.split():
                args.extend(("--dns-address", item))
            args.extend(("--dns-name", ask("DoT TLS hostname")))
        if yes("Approve permission changes to selected existing workspace"):
            args.append("--approve-workspace")
            if yes("Also approve repair of existing entries in that tree"):
                args.append("--repair-existing")
        return args
    if choice == "13":
        return ["desktop-open", ask("Immutable box ID")]
    if choice == "14":
        return ["copy", "--recover"]
    if choice == "15":
        return ["create", "--resume", ask("Immutable box ID")]
    if choice == "16":
        action = ask("Shared AGY action (promote/rollback/resume)")
        if action == "resume":
            return ["agy-binary", "resume"]
        if action not in ("promote", "rollback"):
            raise ValueError("Unknown AGY action; no changes made")
        args = ["agy-binary", action, "--sha256", ask("Approved SHA-256")]
        if action == "rollback":
            if not yes("Confirm compatible private AGY data"):
                raise ValueError("Rollback canceled; no changes made")
            args.append("--compatible-state")
        return args
    if choice == "?":
        return ["--help"]
    raise ValueError("Unknown selection")


def dispatch(args):
    # No shell interpolation, no new privileged authorization. Management
    # requires ordinary administrator sudo; open/desktop retain their narrow
    # existing launcher authorization. A child keeps the menu alive on exit.
    command = ["/usr/bin/agy-box-cli", *args]
    if os.geteuid() != 0 and args[0] not in ("open", "desktop-open", "relays", "--help"):
        command = ["/usr/bin/sudo", "--", *command]
    return subprocess.run(command, check=False).returncode


def run():
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        print("agy-box-cli: menu requires an interactive terminal; no changes made", file=sys.stderr)
        return 3
    while True:
        print("\nAGY boxes\n"
              " 1 List          2 Create        3 Open         4 Configure\n"
              " 5 Relays        6 Conversations 7 Copy         8 Refresh GitHub\n"
              " 9 Stop         10 Delete       11 Doctor      12 Initialize\n"
              "13 Desktop      14 Recover copy 15 Resume create 16 Shared AGY\n"
              " ? Help          0 Exit", flush=True)
        try:
            choice = input("Select: ").strip()
            if choice == "0":
                return 0
            status = dispatch(arguments(choice))
            if status:
                print(f"Command exited with status {status}.")
        except (EOFError, KeyboardInterrupt):
            print("\nMenu closed.")
            return 0
        except ValueError as error:
            print(str(error), file=sys.stderr)
        except OSError:
            print("Cannot start installed CLI; check the RPM installation", file=sys.stderr)
