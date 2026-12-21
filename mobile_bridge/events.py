"""Thread-safe multi-subscriber event fan-out for ConnectShare.

The desktop GUI keeps its existing queue-based event path; this hub simply
fans the very same events out to additional subscribers (the WebSocket
broadcaster and, in tests, any other listener).  Manager callbacks are not
replaced or wrapped, so all existing GUI behaviour is preserved.
"""

from __future__ import annotations

import dataclasses
import logging
import threading
import time
from pathlib import Path
from typing import Any, Callable, Iterable

logger = logging.getLogger("ConnectShare.MobileBridge.Events")

EventCallback = Callable[[str, dict], None]
Dispatcher = Callable[[Callable[[], None]], None]

# State changes always jump the queue; only raw progress is rate-limited.
TERMINAL_TRANSFER_STATES = frozenset({
    "completed", "failed", "cancelled", "rejected", "paused", "queued",
})


def json_safe(value: Any) -> Any:
    """Convert arbitrary event payloads into JSON-serialisable values.

    ``peer_update`` events contain ``PeerInfo`` dataclasses; the GUI still
    receives the original objects, while WebSocket subscribers get plain
    dictionaries.
    """
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return json_safe(dataclasses.asdict(value))
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, dict):
        return {str(k): json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [json_safe(v) for v in value]
    return str(value)


class EventHub:
    """Fan out events to a GUI callback and any number of other subscribers."""

    def __init__(self, *, progress_interval: float = 0.09) -> None:
        self._lock = threading.RLock()
        self._gui_callback: EventCallback | None = None
        self._gui_dispatcher: Dispatcher | None = None
        self._subscribers: list[EventCallback] = []
        self._progress_interval = max(0.0, float(progress_interval))
        self._last_transfer_emit: dict[str, float] = {}
        self._pending_transfer: dict[str, dict] = {}

    # ------------------------------------------------------------------ #
    # Registration
    # ------------------------------------------------------------------ #
    def set_gui_callback(self, callback: EventCallback | None,
                         dispatcher: Dispatcher | None = None) -> None:
        """Register the GUI sink.

        ``dispatcher`` may marshal the call onto a Tk thread (e.g.
        ``lambda fn: app.after(0, fn)``).  If omitted the callback is called
        synchronously; the default GUI sink only writes to a thread-safe
        ``queue.Queue`` so that is safe.
        """
        with self._lock:
            self._gui_callback = callback
            self._gui_dispatcher = dispatcher

    def subscribe(self, subscriber: EventCallback) -> Callable[[], None]:
        with self._lock:
            if subscriber not in self._subscribers:
                self._subscribers.append(subscriber)

        def unsubscribe() -> None:
            with self._lock:
                if subscriber in self._subscribers:
                    self._subscribers.remove(subscriber)

        return unsubscribe

    def unsubscribe(self, subscriber: EventCallback) -> None:
        with self._lock:
            if subscriber in self._subscribers:
                self._subscribers.remove(subscriber)

    def clear(self) -> None:
        with self._lock:
            self._subscribers.clear()
            self._gui_callback = None
            self._gui_dispatcher = None
            self._last_transfer_emit.clear()
            self._pending_transfer.clear()

    # ------------------------------------------------------------------ #
    # Publishing
    # ------------------------------------------------------------------ #
    def publish(self, event_type: str, payload: dict, *, final: bool = False) -> None:
        """Publish one event to every registered sink.

        ``final=True`` marks manager terminal emits so they are never
        throttled even if the payload status has not been normalised yet.
        """
        if event_type == "transfer_update":
            if not self._should_emit_transfer(payload, final):
                return

        safe_payload = json_safe(payload)
        self._fanout(event_type, payload, safe_payload)

        # Wrong-password / protocol rejections are already surfaced to the
        # desktop HUD as ``security_error``.  Phone clients additionally get
        # the documented ``auth_error`` event.
        if event_type == "security_error":
            auth_payload = {
                "kind": json_safe(payload.get("kind", "")),
                "reason": json_safe(payload.get("reason", "Security error")),
                "ip": json_safe(payload.get("ip", "")),
                "peer_id": json_safe(payload.get("peer_id", "")),
            }
            self._fanout("auth_error", auth_payload, auth_payload, subscribers_only=True)

    def _should_emit_transfer(self, payload: dict, final: bool) -> bool:
        task_id = str(payload.get("task_id") or "")
        status = str(payload.get("status") or "").lower()
        important = final or status in TERMINAL_TRANSFER_STATES
        now = time.monotonic()
        with self._lock:
            if important or not task_id:
                self._last_transfer_emit[task_id or "*"] = now
                self._pending_transfer.pop(task_id, None)
                return True
            last = self._last_transfer_emit.get(task_id, 0.0)
            if now - last < self._progress_interval:
                # Keep the freshest state so the next allowed frame is current;
                # GET /api/transfers always exposes the authoritative state.
                self._pending_transfer[task_id] = dict(payload)
                return False
            self._last_transfer_emit[task_id] = now
            self._pending_transfer.pop(task_id, None)
            return True

    def _fanout(self, event_type: str, raw_payload: dict, safe_payload: dict,
                *, subscribers_only: bool = False) -> None:
        with self._lock:
            gui_callback = self._gui_callback
            dispatcher = self._gui_dispatcher
            subscribers = list(self._subscribers)

        if not subscribers_only and gui_callback is not None:
            try:
                if dispatcher is not None:
                    dispatcher(lambda: self._call(gui_callback, event_type, raw_payload))
                else:
                    self._call(gui_callback, event_type, raw_payload)
            except Exception:
                logger.exception("GUI event dispatch failed for %s", event_type)

        for subscriber in subscribers:
            try:
                self._call(subscriber, event_type, safe_payload)
            except Exception:
                logger.exception("Bridge event subscriber failed for %s", event_type)

    @staticmethod
    def _call(callback: EventCallback, event_type: str, payload: dict) -> None:
        callback(event_type, dict(payload))
