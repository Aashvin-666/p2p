"""
logger.py
---------
Centralized logging configuration. Produces a rotating log file under
logs/connectshare.log plus console output. Also exposes helper functions
to persist structured chat and transfer history as JSON, satisfying the
project's "save transfer history / save chat history" requirement.
"""

from __future__ import annotations

import json
import logging
import logging.handlers
from pathlib import Path
from typing import Any, Dict, List


def setup_logger(log_dir: Path, name: str = "ConnectShare") -> logging.Logger:
    """Create (or fetch) a configured logger writing to log_dir/connectshare.log."""
    log_dir.mkdir(parents=True, exist_ok=True)
    logger = logging.getLogger(name)

    if logger.handlers:  # Already configured (e.g., re-imported) - avoid duplicates.
        return logger

    logger.setLevel(logging.DEBUG)

    fmt = logging.Formatter(
        "%(asctime)s | %(levelname)-8s | %(threadName)-15s | %(name)s | %(message)s"
    )

    file_handler = logging.handlers.RotatingFileHandler(
        log_dir / "connectshare.log", maxBytes=2 * 1024 * 1024, backupCount=3, encoding="utf-8"
    )
    file_handler.setLevel(logging.DEBUG)
    file_handler.setFormatter(fmt)

    console_handler = logging.StreamHandler()
    console_handler.setLevel(logging.INFO)
    console_handler.setFormatter(fmt)

    logger.addHandler(file_handler)
    logger.addHandler(console_handler)
    return logger


class HistoryStore:
    """
    Small JSON-backed append log used for both chat history and transfer
    history. Each peer/context gets its own file so history stays scoped
    and simple to inspect.
    """

    def __init__(self, base_dir: Path) -> None:
        self._base_dir = base_dir
        self._base_dir.mkdir(parents=True, exist_ok=True)
        self._lock = logging.threading.RLock() if False else None
        # Use a real threading lock (avoid importing threading at module top-level in odd contexts).
        import threading
        self._lock = threading.RLock()

    def _path_for(self, key: str) -> Path:
        safe_key = "".join(c for c in key if c.isalnum() or c in ("-", "_")) or "unknown"
        return self._base_dir / f"{safe_key}.json"

    def append(self, key: str, record: Dict[str, Any]) -> None:
        path = self._path_for(key)
        with self._lock:
            records: List[Dict[str, Any]] = self._load_unlocked(key)
            records.append(record)
            try:
                with open(path, "w", encoding="utf-8") as fh:
                    json.dump(records, fh, indent=2, ensure_ascii=False)
            except OSError:
                logging.getLogger("ConnectShare").exception("Failed to persist history for %s", key)

    def load(self, key: str) -> List[Dict[str, Any]]:
        with self._lock:
            return self._load_unlocked(key)

    def _load_unlocked(self, key: str) -> List[Dict[str, Any]]:
        path = self._path_for(key)
        if not path.exists():
            return []
        try:
            with open(path, "r", encoding="utf-8") as fh:
                return json.load(fh)
        except (json.JSONDecodeError, OSError):
            return []

    def save(self, key: str, records: List[Dict[str, Any]]) -> None:
        path = self._path_for(key)
        with self._lock:
            try:
                with open(path, "w", encoding="utf-8") as fh:
                    json.dump(records, fh, indent=2, ensure_ascii=False)
            except OSError:
                logging.getLogger("ConnectShare").exception("Failed to persist history for %s", key)