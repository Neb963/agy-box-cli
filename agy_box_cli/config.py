"""Canonical TOML state, validated before any privileged operation."""

from dataclasses import dataclass, field, fields
import json
from pathlib import PurePosixPath
import posixpath
import re
import tomllib
import unicodedata

CONFIG_DIR = "/etc/agy-box-cli"
BOX_DIR = CONFIG_DIR + "/boxes"
RUNTIME_DIR = "/run/agy-box-cli"
STATE_DIR = "/var/lib/agy-box-cli"
CONFIG_NAME = "config.toml"
MAX_CONFIG_BYTES = 65536
PROJECT_GROUP = "agy-box-cli-projects"
SUBID_COUNT = 65536
MAX_ID = 4294967294


class ConfigError(ValueError):
    """Invalid or unsupported configuration; messages never include field values."""


def validate_box_id(value: str) -> str:
    if not isinstance(value, str) or re.fullmatch(r"[0-9a-f]{16}", value) is None:
        raise ConfigError("Invalid immutable box ID")
    return value


def validate_operator(value: str) -> str:
    if (not isinstance(value, str)
            or re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_.-]{0,31}", value) is None
            or value == "root" or value.startswith("agy-box-")):
        raise ConfigError("Invalid operator account name")
    return value


def validate_workspace_path(value: str) -> str:
    if (not isinstance(value, str) or not value.startswith("/") or value.startswith("//")
            or value == "/" or posixpath.normpath(value) != value
            or any(unicodedata.category(char).startswith("C") or unicodedata.category(char) in ("Zl", "Zp")
                   for char in value)
            or not PurePosixPath(value).is_absolute()):
        raise ConfigError("Workspace path must be a normalized absolute directory path other than /")
    return value


def validate_workdir(root: str, value: str) -> str:
    validate_workspace_path(root)
    validate_workspace_path(value)
    if posixpath.commonpath((root, value)) != root:
        raise ConfigError("Working directory must be inside the shared workspace")
    return value


def validate_name(value: str) -> str:
    if (not isinstance(value, str) or not 1 <= len(value) <= 80 or value != value.strip()
            or any(unicodedata.category(c)[0] in "CZ" and c != " " for c in value)
            or unicodedata.normalize("NFC", value) != value
            or re.fullmatch(r"[0-9a-fA-F]{16}", value)):
        raise ConfigError("Invalid box display name")
    return value


def validate_color(value: str) -> str:
    if not isinstance(value, str) or re.fullmatch(r"#[0-9a-fA-F]{6}", value) is None:
        raise ConfigError("Box color must be #RRGGBB")
    return value.lower()


def validate_relay(value: str) -> str:
    # Provider catalog and endpoint validation belong to P04.
    if not isinstance(value, str) or re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+){1,7}", value) is None or len(value) > 80:
        raise ConfigError("Invalid relay identifier")
    return value


def positive_id(value: int) -> int:
    if type(value) is not int or not 1 <= value <= MAX_ID:
        raise ConfigError("Invalid numeric identity")
    return value


@dataclass(frozen=True)
class Config:
    operator: str
    operator_uid: int
    workspace_root: str
    project_gid: int

    def __post_init__(self):
        validate_operator(self.operator)
        positive_id(self.operator_uid)
        validate_workspace_path(self.workspace_root)
        positive_id(self.project_gid)


@dataclass(frozen=True)
class BoxRequest:
    id: str
    name: str
    color: str
    relay: str
    workdir: str
    relay_hostname: str = field(default="", kw_only=True)
    relay_endpoint: str = field(default="", kw_only=True)

    def __post_init__(self):
        validate_box_id(self.id)
        validate_name(self.name)
        object.__setattr__(self, "color", validate_color(self.color))
        validate_relay(self.relay)
        validate_workspace_path(self.workdir)
        if self.relay_hostname or self.relay_endpoint:
            from .relay import Assignment
            Assignment(self.relay, self.relay_hostname, self.relay_endpoint)
        elif self.relay_hostname != "" or self.relay_endpoint != "":
            raise ConfigError("Invalid relay assignment")

    @property
    def account(self):
        return "agy-box-" + self.id

    @property
    def home(self):
        return "/home/" + self.account


@dataclass(frozen=True)
class Box(BoxRequest):
    uid: int
    gid: int
    subuid: int
    subgid: int

    def __post_init__(self):
        super().__post_init__()
        for number in (self.uid, self.gid, self.subuid, self.subgid):
            positive_id(number)
        if max(self.subuid, self.subgid) + SUBID_COUNT - 1 > MAX_ID:
            raise ConfigError("Invalid subordinate identity range")


@dataclass(frozen=True)
class InitRequest:
    operator: str
    operator_uid: int
    workspace_root: str
    approved: bool
    repair_existing: bool

    def __post_init__(self):
        validate_operator(self.operator)
        positive_id(self.operator_uid)
        validate_workspace_path(self.workspace_root)
        if type(self.approved) is not bool or type(self.repair_existing) is not bool:
            raise ConfigError("Invalid workspace approval")
        if self.repair_existing and not self.approved:
            raise ConfigError("Existing workspace repair requires explicit approval")


def encode_record(record) -> bytes:
    lines = ["version = 1"]
    for field in fields(record):
        value = getattr(record, field.name)
        if isinstance(value, str):
            literal = json.dumps(value, ensure_ascii=False)
        elif type(value) is bool:
            literal = "true" if value else "false"
        elif type(value) is int:
            literal = str(value)
        else:
            raise TypeError("Unsupported state value")
        lines.append(f"{field.name} = {literal}")
    return ("\n".join(lines) + "\n").encode()


def parse_record(data: bytes, kind):
    if len(data) > MAX_CONFIG_BYTES:
        raise ConfigError("Configuration exceeds size limit")
    try:
        values = tomllib.loads(data.decode("utf-8"))
    except (UnicodeError, tomllib.TOMLDecodeError):
        raise ConfigError("Invalid TOML configuration") from None
    # P02/P03 identity records may predate provider assignment. Preserve
    # their identity; explicit relay selection must complete them before activation.
    if kind in (Box, BoxRequest) and not ({"relay_hostname", "relay_endpoint"} & values.keys()):
        values.update(relay_hostname="", relay_endpoint="")
    if set(values) != {"version", *(f.name for f in fields(kind))}:
        raise ConfigError("Missing or unsupported configuration fields")
    if type(values["version"]) is not int or values.pop("version") != 1:
        raise ConfigError("Unsupported configuration version")
    return kind(**values)


def parse_config(data: bytes) -> Config:
    return parse_record(data, Config)


def load_config() -> Config:
    from .state import open_trusted_directory, read_private_file

    with open_trusted_directory(CONFIG_DIR) as directory:
        return parse_config(read_private_file(directory, CONFIG_NAME, MAX_CONFIG_BYTES))
