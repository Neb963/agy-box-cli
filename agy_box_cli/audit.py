"""Fixed management journal fields; never record user arguments or output."""

from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
import os
import secrets
import syslog

from .config import validate_box_id

ACTIONS = frozenset(("init", "create", "list", "relays", "open", "desktop-open",
                     "config", "conversations", "copy", "auth", "stop", "delete",
                     "doctor", "setup-status", "agy-binary", "launcher"))
_current = ContextVar("management_audit", default=None)


@dataclass
class Event:
    action: str
    correlation: str = field(default_factory=lambda: secrets.token_hex(8))
    boxes: set = field(default_factory=set)
    success: bool = False


def _write(action, box, component, result, correlation):
    syslog.openlog("agy-box-cli")
    syslog.syslog(syslog.LOG_INFO, f"operation={action} box={box} component={component} "
                  f"result={result} correlation={correlation}")


@contextmanager
def operation(action):
    if action not in ACTIONS:
        raise ValueError("Invalid management audit action")
    event = Event(action)
    token = _current.set(event)
    try:
        yield event
    finally:
        _current.reset(token)
        if os.geteuid() == 0:
            _write(action, ",".join(sorted(event.boxes)) or "-", "management",
                   "OK" if event.success else "ERROR", event.correlation)


def identify(box_id):
    event = _current.get()
    if event is not None:
        event.boxes.add(validate_box_id(box_id))


def current_action():
    event = _current.get()
    return event.action if event else None


def blocked(box_id, reason):
    if reason not in ("WRONG_EXIT", "DUPLICATE"):
        raise ValueError("Invalid safety action")
    event = _current.get()
    _write(event.action if event else "doctor", validate_box_id(box_id), "network",
           "BLOCKED_" + reason, event.correlation if event else secrets.token_hex(8))
