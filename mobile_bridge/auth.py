"""Ephemeral pairing-token and session-cookie manager for the web bridge.

Security properties:
  * The pairing token is cryptographically random and exists only in memory
    for the lifetime of one bridge start (or until explicitly regenerated).
  * The network password is NEVER used here, never placed in a URL, cookie,
    QR code or log message.
  * Comparisons use ``secrets.compare_digest`` so timing leaks are avoided.
  * Regenerating a token revokes every phone session immediately.  The
    server layer uses the returned session IDs to close live WebSockets.
"""

from __future__ import annotations

import secrets
import threading
import time
from typing import Iterable, Set


COOKIE_NAME = "connectshare_session"
TOKEN_BYTES = 24


class AuthManager:
    """In-memory pairing/session state.  Thread-safe and side-effect free."""

    def __init__(self, pairing_token: str | None = None) -> None:
        self._lock = threading.RLock()
        self._token = (pairing_token or secrets.token_urlsafe(TOKEN_BYTES)).strip()
        if not self._token:
            self._token = secrets.token_urlsafe(TOKEN_BYTES)
        self._sessions: dict[str, float] = {}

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
        """Rotate the token and revoke all sessions.

        Returns ``(new_token, revoked_session_ids)``.  Callers must close
        WebSockets belonging to the revoked IDs.
        """
        with self._lock:
            revoked = set(self._sessions)
            self._sessions.clear()
            replacement = (new_token or secrets.token_urlsafe(TOKEN_BYTES)).strip()
            if not replacement or secrets.compare_digest(replacement, self._token):
                # Never keep the same token after a "regenerate" click.
                replacement = secrets.token_urlsafe(TOKEN_BYTES)
            self._token = replacement
            return self._token, revoked

    # ------------------------------------------------------------------ #
    # Sessions
    # ------------------------------------------------------------------ #
    def issue_session(self) -> str:
        with self._lock:
            session_id = secrets.token_urlsafe(TOKEN_BYTES)
            while session_id in self._sessions:
                session_id = secrets.token_urlsafe(TOKEN_BYTES)
            self._sessions[session_id] = time.monotonic()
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

    def revoke_many(self, session_ids: Iterable[str]) -> None:
        with self._lock:
            for session_id in session_ids:
                self._sessions.pop(session_id, None)

    def active_session_count(self) -> int:
        with self._lock:
            return len(self._sessions)
