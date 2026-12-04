"""Strict parsing of the canonical global configuration (no secret fields)."""

from dataclasses import dataclass
from pathlib import PurePosixPath
import posixpath
import re
import tomllib

CONFIG_DIR = "/etc/agy-box-cli"
RUNTIME_DIR = "/run/agy-box-cli"
STATE_DIR = "/var/lib/agy-box-cli"
CONFIG_NAME = "config.toml"
MAX_CONFIG_BYTES = 65536


class ConfigError(ValueError):
    """Invalid or unsupported configuration; messages never include field values."""


def validate_box_id(value: str) -> str:
    # 16 hexadecimal digits keep the derived Linux account below 32 characters.
    if not isinstance(value, str) or re.fullmatch(r"[0-9a-f]{16}", value) is None:
        raise ConfigError("Invalid immutable box ID")
    return value


def validate_workspace_path(value: str) -> str:
    if (not isinstance(value, str) or not value.startswith("/") or value.startswith("//")
            or value == "/" or posixpath.normpath(value) != value
            or any(ord(char) < 32 or ord(char) == 127 for char in value)
            or not PurePosixPath(value).is_absolute()):
        raise ConfigError("Workspace root must be a normalized absolute directory path other than /")
    return value


@dataclass(frozen=True)
class Config:
    operator: str
    workspace_root: str


def parse_config(data: bytes) -> Config:
    if len(data) > MAX_CONFIG_BYTES:
        raise ConfigError("Configuration exceeds size limit")
    try:
        values = tomllib.loads(data.decode("utf-8"))
    except (UnicodeError, tomllib.TOMLDecodeError):
        raise ConfigError("Invalid TOML configuration") from None
    if set(values) != {"version", "operator", "workspace_root"}:
        raise ConfigError("Missing or unsupported configuration fields")
    if type(values["version"]) is not int or values["version"] != 1:
        raise ConfigError("Unsupported configuration version")
    operator = values["operator"]
    if (not isinstance(operator, str)
            or re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_.-]{0,31}", operator) is None
            or operator == "root" or operator.startswith("agy-box-")):
        raise ConfigError("Invalid operator account name")
    return Config(operator, validate_workspace_path(values["workspace_root"]))


def load_config() -> Config:
    from .state import open_trusted_directory, read_private_file

    with open_trusted_directory(CONFIG_DIR) as directory:
        return parse_config(read_private_file(directory, CONFIG_NAME, MAX_CONFIG_BYTES))
