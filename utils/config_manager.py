"""
config_manager.py
------------------
Handles loading, validating, and persisting application configuration
to a JSON file (config/settings.json). Centralizes every user-tunable
setting (username, ports, download folder, theme, network password, etc.)
so no other module needs to hard-code values or rely on globals.
"""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass, asdict, field
from pathlib import Path
from typing import Any, Dict


DEFAULT_CONFIG: Dict[str, Any] = {
    "device_id": "",                       # unique id, generated on first run
    "username": "User",
    "device_name": "MyDevice",
    "tcp_port": 52525,                     # port used for chat/file control connections
    "discovery_port": 52526,               # UDP broadcast port for peer discovery
    "download_folder": str(Path.home() / "ConnectShare_Downloads"),
    "theme": "dark",                       # "dark" or "light"
    "network_password": "connectshare",    # shared secret - all peers must match to talk
    "chunk_size_bytes": 1024 * 1024,       # 1 MB per file chunk
    "broadcast_interval_sec": 3.0,
    "peer_timeout_sec": 10.0,
    "max_concurrent_transfers": 3,
}


@dataclass
class AppConfig:
    """Typed, dot-accessible wrapper around the raw config dictionary."""

    device_id: str = ""
    username: str = "User"
    device_name: str = "MyDevice"
    tcp_port: int = 52525
    discovery_port: int = 52526
    download_folder: str = str(Path.home() / "ConnectShare_Downloads")
    theme: str = "dark"
    network_password: str = "connectshare"
    chunk_size_bytes: int = 1024 * 1024
    broadcast_interval_sec: float = 3.0
    peer_timeout_sec: float = 10.0
    max_concurrent_transfers: int = 3

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class ConfigManager:
    """
    Reads/writes config/settings.json and exposes a strongly-typed
    AppConfig instance. No module-level globals are used; the instance
    is owned and passed around by main.py.
    """

    def __init__(self, config_path: Path) -> None:
        self._config_path = config_path
        self._config: AppConfig = self._load()

    # ------------------------------------------------------------------ #
    # Public API
    # ------------------------------------------------------------------ #
    @property
    def config(self) -> AppConfig:
        return self._config

    def get(self, key: str, default: Any = None) -> Any:
        return getattr(self._config, key, default)

    def update(self, **kwargs: Any) -> None:
        """Update one or more fields and persist immediately."""
        self.apply_overrides(**kwargs)
        self.save()

    def apply_overrides(self, **kwargs: Any) -> None:
        """Update fields in memory only (no disk write). Used for CLI overrides."""
        for key, value in kwargs.items():
            if hasattr(self._config, key):
                setattr(self._config, key, value)
        if "download_folder" in kwargs:
            Path(self._config.download_folder).mkdir(parents=True, exist_ok=True)

    def save(self) -> None:
        self._config_path.parent.mkdir(parents=True, exist_ok=True)
        with open(self._config_path, "w", encoding="utf-8") as fh:
            json.dump(self._config.to_dict(), fh, indent=4)

    # ------------------------------------------------------------------ #
    # Internal helpers
    # ------------------------------------------------------------------ #
    def _load(self) -> AppConfig:
        data: Dict[str, Any] = dict(DEFAULT_CONFIG)

        if self._config_path.exists():
            try:
                with open(self._config_path, "r", encoding="utf-8") as fh:
                    on_disk = json.load(fh)
                data.update(on_disk)
            except (json.JSONDecodeError, OSError):
                # Corrupt config -> fall back to defaults, will be
                # overwritten on next save().
                pass

        if not data.get("device_id"):
            data["device_id"] = str(uuid.uuid4())

        cfg = AppConfig(**{k: data.get(k, v) for k, v in DEFAULT_CONFIG.items()})

        # Ensure download folder exists.
        Path(cfg.download_folder).mkdir(parents=True, exist_ok=True)

        self._config_path.parent.mkdir(parents=True, exist_ok=True)
        with open(self._config_path, "w", encoding="utf-8") as fh:
            json.dump(cfg.to_dict(), fh, indent=4)

        return cfg