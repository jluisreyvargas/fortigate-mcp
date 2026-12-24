"""Load the device registry and global settings from config.yaml."""
from __future__ import annotations

import os
import sys
from dataclasses import dataclass, field
from pathlib import Path

import yaml

DEFAULT_MAX_RESPONSE_CHARS = 12_000


class ConfigError(Exception):
    pass


@dataclass
class DeviceConfig:
    name: str
    host: str
    token: str = field(repr=False)
    port: int = 443
    verify_ssl: bool = True
    ca_cert: Path | None = None      # CA that signed the certificate (hostname IS checked)
    pinned_cert: Path | None = None  # the device's own certificate (only that one is trusted)
    vdom: str | None = None


@dataclass
class Config:
    read_only: bool = True
    max_response_chars: int = DEFAULT_MAX_RESPONSE_CHARS
    devices: dict[str, DeviceConfig] = field(default_factory=dict)
    path: Path | None = None


def _warn(msg: str) -> None:
    # stdout belongs to the MCP protocol — diagnostics must go to stderr.
    print(f"fortigate-mcp: {msg}", file=sys.stderr)


def _bool(raw: dict, key: str, default: bool, where: str) -> bool:
    """Accept only real YAML booleans: bool("false") is True in Python."""
    value = raw.get(key)
    if value is None:
        return default
    if not isinstance(value, bool):
        raise ConfigError(f"{where}: '{key}' must be true or false (without quotes)")
    return value


def _path(value, base: Path) -> Path | None:
    if not value:
        return None
    p = Path(str(value)).expanduser()
    return p if p.is_absolute() else base / p


def find_config_path() -> Path | None:
    env = os.environ.get("FORTIGATE_MCP_CONFIG")
    if env:
        # An explicit path must not silently fall back to another file.
        p = Path(env).expanduser()
        if not p.is_file():
            raise ConfigError(f"FORTIGATE_MCP_CONFIG points to a missing file: {p}")
        return p
    for p in (Path.cwd() / "config.yaml", default_config_path()):
        if p.is_file():
            return p
    return None


def default_config_path() -> Path:
    """Location where bootstrap writes a new config when none exists yet."""
    return Path.home() / ".fortigate-mcp" / "config.yaml"


def load_config(path: Path | None = None) -> Config:
    path = path or find_config_path()
    if path is None:
        return Config()

    if os.name == "posix" and path.stat().st_mode & 0o077:
        _warn(f"{path} holds API tokens but other users can read it; run: chmod 600 {path}")

    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    devices: dict[str, DeviceConfig] = {}
    for name, d in (raw.get("devices") or {}).items():
        d = d or {}
        if not d.get("host") or not d.get("token"):
            _warn(f"device '{name}' skipped: host or token is missing")
            continue
        dev = DeviceConfig(
            name=str(name),
            host=str(d["host"]),
            token=str(d["token"]),
            port=int(d.get("port", 443)),
            verify_ssl=_bool(d, "verify_ssl", True, f"device '{name}'"),
            ca_cert=_path(d.get("ca_cert"), path.parent),
            pinned_cert=_path(d.get("pinned_cert"), path.parent),
            vdom=d.get("vdom") or None,
        )
        if dev.ca_cert and dev.pinned_cert:
            raise ConfigError(f"device '{name}': use ca_cert or pinned_cert, not both")
        if not dev.verify_ssl:
            _warn(f"device '{name}': verify_ssl is false, so the token could be "
                  "sent to an impostor; prefer pinned_cert or ca_cert")
        devices[str(name)] = dev
    return Config(
        read_only=_bool(raw, "read_only", True, "config"),
        max_response_chars=max(2_000, int(raw.get("max_response_chars", DEFAULT_MAX_RESPONSE_CHARS))),
        devices=devices,
        path=path,
    )
