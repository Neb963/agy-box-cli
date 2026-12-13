"""TTY-only menu; every action uses the same public argument parser."""

import json
import os
from pathlib import Path
import subprocess
import sys

from . import colors
from .config import ConfigError, validate_box_id, validate_name
from .state import StateError


def _ask(label, *, optional=False, read=input):
    value = read(label + ": ").strip()
    if not value and not optional:
        raise ValueError("A value is required; no changes made")
    return value


def box_rows():
    command = ["/usr/bin/agy-box-cli", "list", "--json"]
    if os.geteuid() != 0:
        command = ["/usr/bin/sudo", "--", *command]
    try:
        result = subprocess.run(command, stdout=subprocess.PIPE, text=True, timeout=60, check=False)
    except subprocess.TimeoutExpired:
        raise StateError("Box selection timed out. Retry the action after the current operation finishes.") from None
    if result.returncode:
        raise StateError("Box selection failed. Check the command or sudo message above and retry.")
    try:
        rows = json.loads(result.stdout)
        if not isinstance(rows, list) or any(
            not isinstance(row, dict) or type(row.get("name")) is not str
            or type(row.get("id")) is not str or validate_box_id(row["id"]) != row["id"]
            or type(row.get("color")) is not str or type(row.get("relay")) is not str
            for row in rows
        ):
            raise ValueError
    except (ValueError, TypeError):
        raise StateError("Invalid box selection data. Check the installed manager and retry.") from None
    return rows


def local_rows():
    """Unprivileged display data only; the fixed launcher revalidates the ID."""
    from .desktop import MARKER, PREFIX
    result = []
    for path in sorted((Path.home() / ".local/share/applications").glob(PREFIX + "*.desktop")):
        try:
            if path.is_symlink() or not path.is_file() or path.stat().st_size > 8192:
                continue
            box_id = validate_box_id(path.stem.removeprefix(PREFIX))
            lines = path.read_text(encoding="utf-8").splitlines()
            if (not lines or lines[0] != MARKER.rstrip() + " " + box_id
                    or "Exec=/usr/bin/agy-box-cli desktop-open " + box_id not in lines):
                continue
            names = [line.removeprefix("Name=AGY: ").replace("\\\\", "\\")
                     for line in lines if line.startswith("Name=AGY: ")]
            if len(names) == 1:
                result.append({"id": box_id, "name": validate_name(names[0])})
        except (OSError, ValueError):
            continue
    return result


def local_reference(name):
    matches = [row["id"] for row in local_rows() if row["name"].casefold() == name.casefold()]
    if len(matches) != 1:
        raise StateError("Unknown or ambiguous box name; use the menu or desktop shortcut; no changes made")
    return matches[0]


def pick_box(read=input, *, local=False, pending=False, optional=False, label="Box", rows=None):
    if rows is None:
        rows = local_rows() if local and os.geteuid() != 0 else box_rows()
    if pending:
        rows = [row for row in rows if row.get("creation_pending")]
    if not rows and not optional:
        raise StateError("No matching boxes; use Create or Refresh GitHub as appropriate")
    for index, row in enumerate(rows, 1):
        print(f" {index:2}  {row['name']}  {row.get('runtime', '')}  {row.get('provisioning', '')}")
    value = _ask(label + " (number, name or ID" + (", blank: all" if optional else "") + ")",
                 optional=optional, read=read)
    if not value and optional:
        return None
    # A bare number can also be the literal name of a different box.
    # The explicit forms preserve both interpretations without guessing.
    if value.startswith("name:"):
        matches = [row for row in rows if row["name"].casefold() == value[5:].casefold()]
    else:
        index = value.removeprefix("#")
        explicit_row = value.startswith("#") and index.isdecimal()
        matches = [] if explicit_row else [
            row for row in rows if row["id"] == value or row["name"].casefold() == value.casefold()
        ]
        if index.isdecimal() and len(index) <= 64 and 1 <= int(index) <= len(rows):
            selected = rows[int(index) - 1]
            if selected not in matches:
                matches.append(selected)
    if len(matches) > 1:
        targets = ", ".join(f"{row['name']} [{row['id'][:8]}]" for row in matches)
        raise ValueError(f"Ambiguous selection ({targets}). Retry with #row, name:NAME or the full ID.")
    if len(matches) != 1:
        raise ValueError("Select an existing box; no changes made")
    return matches[0]["id"]


def _option(flag, value):
    return [flag + "=" + value] if value.startswith("-") else [flag, value]


def conversation_rows(box_id):
    from .conversations import validate_result
    command = ["/usr/bin/agy-box-cli", "conversations", "--json", validate_box_id(box_id)]
    if os.geteuid() != 0:
        command = ["/usr/bin/sudo", "--", *command]
    try:
        result = subprocess.run(command, capture_output=False, stdout=subprocess.PIPE,
                                text=True, timeout=75, check=False)
        if result.returncode:
            raise StateError("Conversation selection failed. Check the message above and retry.")
        data = validate_result(json.loads(result.stdout))
    except subprocess.TimeoutExpired:
        raise StateError("Conversation selection timed out. Retry the action.") from None
    except (ValueError, TypeError):
        raise StateError("Invalid conversation selection data. Retry the action.") from None
    if not data["conversations"]:
        raise StateError("No conversations in the selected box.")
    rows = sorted(data["conversations"], key=lambda row: row["id"])
    return sorted(rows, key=lambda row: row["modified"], reverse=True)


def pick_conversation(box_id, read):
    rows = conversation_rows(box_id)
    by_id = {row["id"] for row in rows}
    filtered = rows
    start = 0
    while True:
        for index, row in enumerate(filtered[start:start + 20], start + 1):
            title = json.dumps(row["title"] or "(untitled)", ensure_ascii=True)
            print(f" {index:3}  {row['modified']}  {row['id']}  {title}")
        if not filtered:
            print("No matching histories.")
        value = read("History number or UUID (n/p page, f filter, q cancel): ").strip()
        if value == "q":
            raise StateError("Copy canceled.")
        if value == "f":
            query = read("Filter by title or UUID (blank: all): ").strip().casefold()
            filtered = [row for row in rows if query in row["id"] or query in (row["title"] or "").casefold()]
            start = 0
        elif value == "n" and start + 20 < len(filtered):
            start += 20
        elif value == "p" and start:
            start -= 20
        elif value in by_id:
            return value
        elif value.isdecimal() and len(value) <= 64 and 1 <= int(value) <= len(filtered):
            return filtered[int(value) - 1]["id"]
        else:
            print("Choose a listed history or enter its full UUID.")


def pick_relay(read=input, *, optional=False, current=None, rows=None):
    from .relay import catalog
    if optional and read("Change exit relay? [y/N]: ").strip().lower() not in ("y", "yes"):
        return None
    rows = box_rows() if rows is None else rows
    used = {row["relay"] for row in rows if row["id"] != current}
    entries = [item for key, item in sorted(catalog().items()) if key not in used]
    if not entries:
        raise StateError("No unused supported relay is available")
    while True:
        query = read("Filter unused relays (country, city or ID; Enter: all, q: cancel): ").strip()
        if query.lower() == "q":
            raise ValueError("Relay selection canceled; no changes made")
        matches = [item for item in entries if query.casefold() in
                   (item.id + " " + item.location).casefold()]
        if not matches:
            print("No matching unused relay.")
            continue
        page = 0
        while True:
            start = page * 20
            for index, item in enumerate(matches[start:start+20], start+1):
                print(f" {index:3}  {item.location or item.id.rsplit('-wg-', 1)[0]}  [{item.id}]")
            print(f"{start+1}-{min(start+20, len(matches))} of {len(matches)}")
            value = read("Relay number (n: next, p: previous, f: filter, q: cancel): ").strip().lower()
            if value == "q":
                raise ValueError("Relay selection canceled; no changes made")
            if value == "f":
                break
            if value == "n" and start+20 < len(matches):
                page += 1
            elif value == "p" and page:
                page -= 1
            elif value.isdecimal() and 1 <= int(value) <= len(matches):
                return matches[int(value)-1].id
            elif any(item.id == value for item in matches):
                return value
            else:
                print("Select a listed relay.")


def arguments(choice, read=input):
    def ask(label, optional=False):
        return _ask(label, optional=optional, read=read)

    def yes(label):
        while True:
            answer = ask(label + " [y/N]", True).lower()
            if answer in ("", "y", "yes", "n", "no"):
                return answer in ("y", "yes")
            print("Enter y or n.")

    def options(fields):
        args = []
        for flag, label in fields:
            value = ask(label + " (blank: unchanged/default)", True)
            if value:
                args.extend(_option(flag, value))
        return args

    if choice == "1":
        return ["list"]
    if choice == "2":
        rows = box_rows()
        name = validate_name(ask("Name"))
        if any(row["name"].casefold() == name.casefold() for row in rows):
            raise ValueError("A box already has that name.")
        color = colors.select(read, used={row["color"] for row in rows})
        relay = pick_relay(read, rows=rows)
        print(f"Create {name}: exit {relay}, shared workspace.")
        return ["create", *_option("--name", name), "--color", color, "--relay", relay]
    if choice == "3":
        return ["open", pick_box(read, local=True)]
    if choice == "4":
        reference = pick_box(read)
        args = options((("--name", "Name"), ("--workdir", "Working directory")))
        color = colors.select(read, optional=True)
        if color is not None:
            args.extend(("--color", color))
        relay = pick_relay(read, optional=True, current=reference)
        if relay is not None:
            if not yes("Confirm stopping runtime and reassigning the relay"):
                raise ValueError("Relay change canceled; no changes made")
            args.extend(("--relay", relay, "--confirm"))
        return ["config", reference, *args]
    if choice == "5":
        return ["relays"]
    if choice == "6":
        return ["conversations", pick_box(read)]
    if choice == "7":
        rows = [row for row in box_rows() if row.get("runtime") == "STOPPED"
                and not row.get("creation_pending") and row["provisioning"] in ("READY", "IDENTITY_READY")]
        if len(rows) < 2:
            raise StateError("Copy requires two fully created, stopped boxes. Stop the affected runtimes first.")
        source = pick_box(read, label="Stopped source box", rows=rows)
        identifier = pick_conversation(source, read)
        destination = pick_box(read, label="Stopped destination box",
                               rows=[row for row in rows if row["id"] != source])
        return ["copy", source, destination, identifier]
    if choice == "8":
        return ["auth", "refresh", pick_box(read)]
    if choice == "9":
        return ["stop", pick_box(read)]
    if choice == "10":
        # The direct command displays the exact home and confirms the decision.
        return ["delete", pick_box(read)]
    if choice == "11":
        reference = pick_box(read, optional=True)
        return ["doctor", *([reference] if reference else [])]
    if choice == "12":
        args = ["init", *options((("--operator", "Operator"), ("--workspace", "Workspace"),
                                  ("--wireguard", "Private WireGuard file")))]
        address = ask("DoT IPv4 addresses (blank: keep current, default: reset)", True)
        if address.casefold() == "default":
            args.append("--dns-reset")
        elif address:
            for item in address.split():
                args.extend(("--dns-address", item))
            args.extend(("--dns-name", ask("DoT TLS hostname")))
        if yes("Approve permission changes to selected existing workspace"):
            args.append("--approve-workspace")
            if yes("Also approve repair of existing entries in that tree"):
                args.append("--repair-existing")
        return args
    if choice == "13":
        return ["desktop-open", pick_box(read, local=True)]
    if choice == "14":
        return ["copy", "--recover"]
    if choice == "15":
        reference = pick_box(read, pending=True)
        relay = pick_relay(read, optional=True, current=reference)
        if relay is not None:
            if not yes("Confirm changing the incomplete box exit and stopping its runtime"):
                raise ValueError("Relay change canceled; no changes made")
            return ["create", "--resume", reference, "--relay", relay, "--confirm"]
        return ["create", "--resume", reference]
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
            status = dispatch(arguments(choice, input))
            if status:
                print(f"Command exited with status {status}.")
        except (EOFError, KeyboardInterrupt):
            print("\nMenu closed.")
            return 0
        except (ValueError, StateError) as error:
            print(str(error), file=sys.stderr)
        except OSError:
            print("Cannot start installed CLI; check the RPM installation", file=sys.stderr)
