"""Ephemeral pairing-token and session-cookie manager for the web bridge.

Security properties:
  * The pairing token is cryptographically random and exists only in memory
    for the lifetime of one bridge start (or until explicitly regenerated).
  * The network password is NEVER used here, never placed in a URL, cookie,
    QR code or log message.
  * Comparisons use ``secrets.compare_digest`` so timing leaks are avoided.
  * Each device gets a non-secret ``virtual_peer_id`` (``mobile:<8-hex>``)
    that is deliberately different from its cookie session ID and token.
  * Regenerating a token revokes every phone session immediately.  The
    server layer uses the returned session IDs to close live WebSockets.
"""

from __future__ import annotations

import re
import secrets
import threading
import time
from typing import Iterable, Set

COOKIE_NAME = "connectshare_session"
TOKEN_BYTES = 24
MAX_DEVICE_NAME = 48
MAX_USERNAME = 32
_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")


def sanitize_device_text(value: object, *, limit: int = MAX_DEVICE_NAME,
                         default: str = "Mobile Device") -> str:
    """Strip control characters and truncate a user-visible device label."""
    text = _CONTROL_CHARS.sub(" ", str(value or ""))
    text = " ".join(text.split())[:limit].strip()
    return text or default


def device_label_from_user_agent(raw: object) -> str:
    """Return a short, non-sensitive device label from a User-Agent header."""
    ua = str(raw or "").lower()
    if "ipad" in ua or "tablet" in ua:
        return "iPad" if "ipad" in ua else "Tablet"
    if "iphone" in ua:
        return "iPhone"
    if "android" in ua:
        return "Android Phone"
    if "mobile" in ua or "android" in ua:
        return "Mobile Browser"
    if "windows" in ua or "mac os" in ua or "macintosh" in ua or "linux" in ua:
        return "Desktop Browser"
    return "Mobile Browser"


class AuthManager:
    """In-memory pairing/session state.  Thread-safe and side-effect free."""

    def __init__(self, pairing_token: str | None = None,
                 default_device_name: str | None = None,
                 default_username: str | None = None) -> None:
        self._lock = threading.RLock()
        self._token = (pairing_token or secrets.token_urlsafe(TOKEN_BYTES)).strip()
        if not self._token:
            self._token = secrets.token_urlsafe(TOKEN_BYTES)
        self._default_device_name = sanitize_device_text(
            default_device_name, default="Mobile Browser"
        )
        self._default_username = sanitize_device_text(
            default_username, limit=MAX_USERNAME, default="Phone"
        )
        self._sessions: dict[str, float] = {}
        self._devices: dict[str, dict] = {}
        self._session_device: dict[str, str] = {}

    # ------------------------------------------------------------------ #
    # Pairing token
    # ------------------------------------------------------------------ #
    @property
    def token(self) -> str:
        with self._lock:
            return self._token

    def validate_token(self, candidate: str | None) -> bool:
        if not candidate:
            return False
        with self._lock:
            return secrets.compare_digest(str(candidate).strip(), self._token)

    def regenerate(self, new_token: str | None = None) -> tuple[str, Set[str]]:
        """Rotate the token and revoke all sessions/devices.

        Returns ``(new_token, revoked_session_ids)``.  Callers must close
        WebSockets belonging to the revoked IDs.
        """
        with self._lock:
            revoked = set(self._sessions)
            self._sessions.clear()
            self._devices.clear()
            self._session_device.clear()
            replacement = (new_token or secrets.token_urlsafe(TOKEN_BYTES)).strip()
            if not replacement or secrets.compare_digest(replacement, self._token):
                # Never keep the same token after a "regenerate" click.
                replacement = secrets.token_urlsafe(TOKEN_BYTES)
            self._token = replacement
            return self._token, revoked

    # ------------------------------------------------------------------ #
    # Sessions
    # ------------------------------------------------------------------ #
    def issue_session(self, user_agent: str | None = None) -> str:
        with self._lock:
            session_id = secrets.token_urlsafe(TOKEN_BYTES)
            while session_id in self._sessions:
                session_id = secrets.token_urlsafe(TOKEN_BYTES)
            now = time.monotonic()
            self._sessions[session_id] = now
            virtual_id = f"mobile:{secrets.token_hex(4)}"
            while virtual_id in self._devices:
                virtual_id = f"mobile:{secrets.token_hex(4)}"
            self._devices[virtual_id] = {
                "virtual_peer_id": virtual_id,
                "username": self._default_username,
                "device_name": device_label_from_user_agent(user_agent),
                "device_type": "mobile",
                "platform": "Mobile Browser",
                "status": "offline",
                "last_seen": now,
                "last_seen_epoch": time.time(),
                "sessions": set(),
            }
            self._session_device[session_id] = virtual_id
            return session_id

    def is_valid_session(self, session_id: str | None) -> bool:
        if not session_id:
            return False
        with self._lock:
            return session_id in self._sessions

    def revoke_session(self, session_id: str | None) -> None:
        if not session_id:
            return
        with self._lock:
            self._sessions.pop(session_id, None)
            virtual_id = self._session_device.pop(session_id, None)
            if virtual_id is not None:
                device = self._devices.get(virtual_id)
                if device is not None:
                    device["sessions"].discard(session_id)

    def revoke_many(self, session_ids: Iterable[str]) -> None:
        with self._lock:
            for session_id in session_ids:
                self._sessions.pop(session_id, None)
                virtual_id = self._session_device.pop(session_id, None)
                if virtual_id is not None:
                    device = self._devices.get(virtual_id)
                    if device is not None:
                        device["sessions"].discard(session_id)

    def active_session_count(self) -> int:
        with self._lock:
            return len(self._sessions)

    # ------------------------------------------------------------------ #
    # Device identity and presence
    # ------------------------------------------------------------------ #
    def virtual_peer_id_for_session(self, session_id: str | None) -> str | None:
        with self._lock:
            return self._session_device.get(session_id or "") if session_id else None

    def device_for_session(self, session_id: str | None) -> dict | None:
        virtual_id = self.virtual_peer_id_for_session(session_id)
        if virtual_id is None:
            return None
        with self._lock:
            device = self._devices.get(virtual_id)
            return dict(device) if device else None

    def mark_online(self, session_id: str | None) -> dict | None:
        virtual_id = self.virtual_peer_id_for_session(session_id)
        if virtual_id is None:
            return None
        with self._lock:
            device = self._devices.get(virtual_id)
            if device is None:
                return None
            device["sessions"].add(session_id)
            device["status"] = "online"
            device["last_seen"] = time.monotonic()
            device["last_seen_epoch"] = time.time()
            return self._public_device_locked(device)

    def mark_disconnected(self, session_id: str | None) -> dict | None:
        virtual_id = self.virtual_peer_id_for_session(session_id)
        if virtual_id is None:
            return None
        with self._lock:
            device = self._devices.get(virtual_id)
            if device is None:
                return None
            device["sessions"].discard(session_id)
            if not device["sessions"]:
                device["status"] = "offline"
                device["last_seen_epoch"] = time.time()
            return self._public_device_locked(device)

    def update_device(self, session_id: str | None, *, device_name: str,
                      username: str | None = None) -> dict | None:
        virtual_id = self.virtual_peer_id_for_session(session_id)
        if virtual_id is None:
            return None
        with self._lock:
            device = self._devices.get(virtual_id)
            if device is None:
                return None
            device["device_name"] = sanitize_device_text(device_name, default="Mobile Device")
            if username is not None:
                clean_username = sanitize_device_text(
                    username, limit=MAX_USERNAME, default=device["username"]
                )
                device["username"] = clean_username
            device["last_seen"] = time.monotonic()
            device["last_seen_epoch"] = time.time()
            return self._public_device_locked(device)

    def touch(self, session_id: str | None) -> None:
        virtual_id = self.virtual_peer_id_for_session(session_id)
        if virtual_id is None:
            return
        with self._lock:
            device = self._devices.get(virtual_id)
            if device is not None:
                device["last_seen"] = time.monotonic()
                device["last_seen_epoch"] = time.time()

    def _public_device_locked(self, device: dict) -> dict:
        return {
            "virtual_peer_id": str(device.get("virtual_peer_id", "")),
            "peer_id": str(device.get("virtual_peer_id", "")),
            "username": str(device.get("username", "")),
            "device_name": str(device.get("device_name", "")),
            "device_type": "mobile",
            "platform": str(device.get("platform", "Mobile Browser")),
            "status": str(device.get("status", "offline")),
            "last_seen_epoch": float(device.get("last_seen_epoch", 0.0)),
        }

    def connected_devices(self, *, grace_sec: float = 20.0) -> list[dict]:
        """Thread-safe, sanitized mobile-device snapshot for LAN peers."""
        now = time.monotonic()
        result: list[dict] = []
        with self._lock:
            for device in self._devices.values():
                online = bool(device.get("sessions")) or (
                    now - float(device.get("last_seen", 0.0)) <= grace_sec
                )
                public = self._public_device_locked(device)
                public["status"] = "online" if online else "offline"
                age = max(0.0, time.time() - float(device.get("last_seen_epoch", 0.0)))
                public["last_seen"] = "just now" if age < 2 else f"{int(age)}s ago"
                result.append(public)
        result.sort(key=lambda item: item["virtual_peer_id"])
        return result

    def sessions_for_virtual_peer(self, virtual_peer_id: str) -> list[str]:
        with self._lock:
            device = self._devices.get(virtual_peer_id)
            return list(device.get("sessions", set())) if device else []
