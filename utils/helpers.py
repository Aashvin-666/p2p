"""
helpers.py
----------
Stateless utility functions shared across modules: networking helpers,
hashing, human-readable formatting for sizes/speed/ETA, and timestamps.
Kept free of any class state so it can be imported anywhere without
creating circular dependencies.
"""

from __future__ import annotations

import hashlib
import socket
import time
from datetime import datetime
from pathlib import Path


def get_local_ip() -> str:
    """
    Determine the LAN IP address of this machine by opening a UDP socket
    to a public address (no packets are actually sent for UDP connect).
    Falls back to localhost if the network is unreachable.
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("8.8.8.8", 80))
        return sock.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        sock.close()


def get_broadcast_address(local_ip: str) -> str:
    """Best-effort broadcast address derived from the local IP."""
    if not local_ip or local_ip.startswith("127."):
        return "255.255.255.255"

    parts = local_ip.split(".")
    if len(parts) == 4:
        if parts[0] == "169" and parts[1] == "254":
            return "255.255.255.255"
        return ".".join(parts[:3] + ["255"])
    return "255.255.255.255"


def sha256_of_file(path: Path, chunk_size: int = 1024 * 1024) -> str:
    """Compute the SHA256 hex digest of an entire file, streamed in chunks."""
    hasher = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            block = fh.read(chunk_size)
            if not block:
                break
            hasher.update(block)
    return hasher.hexdigest()


def sha256_of_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def format_size(num_bytes: float) -> str:
    """Human readable byte size, e.g. 3.4 MB, 2.1 GB."""
    step = 1024.0
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if num_bytes < step:
            return f"{num_bytes:.1f} {unit}"
        num_bytes /= step
    return f"{num_bytes:.1f} PB"


def format_speed(bytes_per_sec: float) -> str:
    return f"{format_size(bytes_per_sec)}/s"


def format_eta(seconds: float) -> str:
    if seconds <= 0 or seconds == float("inf"):
        return "--:--"
    seconds = int(seconds)
    h, rem = divmod(seconds, 3600)
    m, s = divmod(rem, 60)
    if h:
        return f"{h:d}:{m:02d}:{s:02d}"
    return f"{m:02d}:{s:02d}"


def now_timestamp() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def monotonic() -> float:
    return time.monotonic()