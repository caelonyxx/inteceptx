"""Validated, user-local application configuration."""

from __future__ import annotations

import json
import os
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True, slots=True)
class AppConfig:
    """Configuration values with conservative safe defaults."""

    proxy_host: str = "127.0.0.1"
    proxy_port: int = 8080
    intercept_enabled: bool = False
    request_timeout_seconds: float = 15.0
    max_history_entries: int = 10_000
    log_level: str = "INFO"

    def __post_init__(self) -> None:
        if not isinstance(self.proxy_host, str):
            raise ValueError("proxy_host must be a string")
        if type(self.proxy_port) is not int:
            raise ValueError("proxy_port must be an integer")
        if type(self.intercept_enabled) is not bool:
            raise ValueError("intercept_enabled must be a boolean")
        if type(self.request_timeout_seconds) not in {int, float}:
            raise ValueError("request_timeout_seconds must be numeric")
        if type(self.max_history_entries) is not int:
            raise ValueError("max_history_entries must be an integer")
        if not isinstance(self.log_level, str):
            raise ValueError("log_level must be a string")
        if self.proxy_host not in {"127.0.0.1", "::1", "localhost"}:
            raise ValueError("The initial proxy may only bind to loopback addresses")
        if not 1 <= self.proxy_port <= 65535:
            raise ValueError("proxy_port must be between 1 and 65535")
        if not 0.1 <= self.request_timeout_seconds <= 300:
            raise ValueError("request_timeout_seconds must be between 0.1 and 300")
        if not 100 <= self.max_history_entries <= 1_000_000:
            raise ValueError("max_history_entries must be between 100 and 1,000,000")
        if self.log_level not in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}:
            raise ValueError("Unsupported log level")


def config_path() -> Path:
    """Return the platform-appropriate per-user configuration path."""
    if sys.platform == "win32":
        root = Path(os.environ["APPDATA"]) if os.environ.get("APPDATA") else Path.home() / "AppData" / "Roaming"
    elif sys.platform == "darwin":
        root = Path.home() / "Library" / "Application Support"
    else:
        root = Path(os.environ["XDG_CONFIG_HOME"]) if os.environ.get("XDG_CONFIG_HOME") else Path.home() / ".config"
    return root / "InterceptX" / "config.json"


def load_config(path: Path | None = None) -> AppConfig:
    """Load config, creating defaults when absent; reject malformed config."""
    target = path or config_path()
    if not target.exists():
        return AppConfig()
    try:
        raw: Any = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"Could not read configuration at {target}: {exc}") from exc
    if not isinstance(raw, dict):
        raise ValueError("Configuration root must be a JSON object")
    allowed = set(AppConfig.__dataclass_fields__)
    unknown = set(raw) - allowed
    if unknown:
        raise ValueError(f"Unknown configuration keys: {', '.join(sorted(unknown))}")
    try:
        return AppConfig(**raw)
    except TypeError as exc:
        raise ValueError(f"Invalid configuration fields: {exc}") from exc


def save_config(config: AppConfig, path: Path | None = None) -> Path:
    """Atomically persist configuration with user-only permissions where supported."""
    target = path or config_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    try:
        target.parent.chmod(0o700)
    except OSError:
        pass
    temporary = target.with_suffix(target.suffix + ".tmp")
    try:
        with temporary.open("w", encoding="utf-8", newline="\n") as stream:
            try:
                os.chmod(temporary, 0o600)
            except OSError:
                pass
            stream.write(json.dumps(asdict(config), indent=2) + "\n")
            stream.flush()
            os.fsync(stream.fileno())
        temporary.replace(target)
        try:
            target.chmod(0o600)
        except OSError:
            pass
    finally:
        temporary.unlink(missing_ok=True)
    return target
