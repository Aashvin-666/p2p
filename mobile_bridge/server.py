"""Opt-in FastAPI LAN Web Companion ("Mobile Bridge") for ConnectShare.

Importing this module is side-effect free: no port is opened, no thread is
started and no file is written.  All work happens after an explicit
``MobileBridge.start()`` call (``--enable-web`` or the desktop HUD toggle).

Every ``/api/*`` route and ``/ws`` requires either the ephemeral
``connectshare_session`` cookie or ``Authorization: Bearer <pairing-token>``.
The network password is never used, logged or exposed by this module.
"""

from __future__ import annotations

import asyncio
import logging
import os
import re
from contextlib import asynccontextmanager
import ipaddress
import socket
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Callable
from urllib.parse import quote

from chat.message import ChatMessage
from mobile_bridge.auth import (
    COOKIE_NAME,
    AuthManager,
    MAX_DEVICE_NAME,
    MAX_USERNAME,
    sanitize_device_text,
)
from mobile_bridge.events import EventHub, TERMINAL_TRANSFER_STATES
from utils.logger import HistoryStore

# Keep imports optional so a missing dependency produces a clear *start*
# error rather than breaking ``import gui.app`` / ``import mobile_bridge.server``.
try:
    import uvicorn
    from fastapi import FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
    from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse
except ImportError as _exc:  # pragma: no cover - exercised only when deps missing
    uvicorn = None  # type: ignore[assignment]
    FastAPI = object  # type: ignore[assignment,misc]
    HTTPException = Exception  # type: ignore[assignment,misc]
    Request = WebSocket = object  # type: ignore[assignment,misc]
    WebSocketDisconnect = Exception  # type: ignore[assignment,misc]
    FileResponse = HTMLResponse = JSONResponse = RedirectResponse = object  # type: ignore[assignment,misc]
    IMPORT_ERROR = str(_exc)
else:
    IMPORT_ERROR = ""

logger = logging.getLogger("ConnectShare.MobileBridge")

DEFAULT_WEB_PORT = 8080
DEFAULT_MAX_UPLOAD_BYTES = 500 * 1024 * 1024
CHUNK_BYTES = 1024 * 1024
STATIC_DIR = Path(__file__).resolve().parent / "static"
INDEX_FILE = STATIC_DIR / "index.html"
CONNECTSHARE_HISTORY_KEY = re.compile(r"[^A-Za-z0-9_-]")

# Paused is *not* terminal: the sender thread may still hold the file open.
CLEANUP_TRANSFER_STATES = frozenset({"completed", "failed", "cancelled", "rejected"})
WINDOWS_RESERVED = {
    "CON", "PRN", "AUX", "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}


class BridgeStartError(RuntimeError):
    """Raised when the bridge cannot bind/start; the desktop app stays alive."""


class BridgeDependencyError(RuntimeError):
    """Raised when an optional web dependency is missing."""


class _UploadTooLarge(Exception):
    pass


def sanitize_filename(raw_name: str) -> str:
    """Return a safe basename or raise ``ValueError`` for traversal attempts."""
    name = str(raw_name or "").strip()
    if not name or "\x00" in name:
        raise ValueError("Invalid filename")
    if "/" in name or "\\" in name or ".." in name:
        raise ValueError("Invalid filename (directory parts are not allowed)")
    # Remove control characters instead of accepting them into a path.
    name = "".join(ch for ch in name if ord(ch) >= 32 and ord(ch) != 127)
    name = name.strip().strip(". ")
    if not name:
        raise ValueError("Invalid filename")
    stem, ext = os.path.splitext(name)
    if name.upper() in WINDOWS_RESERVED or stem.upper() in WINDOWS_RESERVED:
        name = f"_{name}"
    return name


def sanitized_diagnostics(raw: dict) -> dict:
    """Whitelist discovery diagnostics (never leak tokens/passwords)."""
    raw = raw if isinstance(raw, dict) else {}
    interfaces = []
    for entry in raw.get("interfaces") or []:
        if not isinstance(entry, dict):
            continue
        interfaces.append({
            "ip": str(entry.get("ip", ""))[:64],
            "prefix": int(entry.get("prefix", 24) or 24),
            "netmask": str(entry.get("netmask", ""))[:32],
            "broadcast_addr": str(entry.get("broadcast_addr", ""))[:64],
            "name": str(entry.get("name", ""))[:80],
        })
    counts = raw.get("peer_counts") if isinstance(raw.get("peer_counts"), dict) else {}
    return {
        "local_ip": str(raw.get("local_ip", ""))[:64],
        "interfaces": interfaces,
        "broadcast_targets": [str(x)[:64] for x in (raw.get("broadcast_targets") or [])],
        "tcp_port": int(raw.get("tcp_port", 0) or 0),
        "discovery_port": int(raw.get("discovery_port", 0) or 0),
        "local_test": bool(raw.get("local_test", False)),
        "last_scan_at": raw.get("last_scan_at"),
        "last_broadcast_error": str(raw.get("last_broadcast_error") or "")[:200],
        "manual_targets": [
            {
                "ip": str(item.get("ip", ""))[:64],
                "discovery_port": int(item.get("discovery_port", 0) or 0),
            }
            for item in (raw.get("manual_targets") or [])
            if isinstance(item, dict)
        ],
        "peer_counts": {
            key: int(counts.get(key, 0) or 0)
            for key in ("total", "online", "stale", "offline", "remote_bridge", "manual_unverified")
        },
    }


def _dedupe_path(directory: Path, filename: str) -> Path:
    candidate = directory / filename
    if not candidate.exists():
        return candidate
    stem, ext = os.path.splitext(filename)
    index = 1
    while True:
        candidate = directory / f"{stem} ({index}){ext}"
        if not candidate.exists():
            return candidate
        index += 1


def _probe_port(host: str, port: int) -> None:
    """Fail fast if the web port is already in use (Windows exclusive bind)."""
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    exclusive = getattr(socket, "SO_EXCLUSIVEADDRUSE", None)
    try:
        if exclusive is not None:
            try:
                probe.setsockopt(socket.SOL_SOCKET, exclusive, 1)
            except OSError:
                probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        else:
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        probe.bind((host, port))
    except OSError as exc:
        raise BridgeStartError(f"Web port {host}:{port} is already in use: {exc}") from exc
    finally:
        probe.close()


def _is_loopback(host: str) -> bool:
    return host in ("127.0.0.1", "localhost", "::1")


class _WebSocketBroadcaster:
    """Owns live WebSockets; all cross-thread calls go through the event loop."""

    def __init__(self, bridge: "MobileBridge") -> None:
        self._bridge = bridge
        self._connections: dict[Any, str] = {}
        self._lock = threading.RLock()

    def add(self, ws: Any, session_id: str) -> None:
        with self._lock:
            self._connections[ws] = session_id

    def remove(self, ws: Any) -> None:
        with self._lock:
            self._connections.pop(ws, None)

    def count(self) -> int:
        with self._lock:
            return len(self._connections)

    def emit_threadsafe(self, event_type: str, payload: dict) -> None:
        loop = self._bridge._loop
        if loop is None or loop.is_closed():
            return
        message = {"type": event_type, "payload": payload, "ts": time.time()}

        def schedule() -> None:
            try:
                asyncio.create_task(self.broadcast(message))
            except RuntimeError:
                pass

        try:
            loop.call_soon_threadsafe(schedule)
        except RuntimeError:
            pass

    def send_targets_threadsafe(self, event_type: str, payload: dict,
                                session_ids: set[str]) -> int:
        """Send to specific sessions; returns the number of active sessions."""
        with self._lock:
            active = {sid for sid in self._connections.values() if sid in session_ids}
        if not active:
            return 0
        self.emit_threadsafe(event_type, {**payload, "_target_sessions": sorted(active)})
        return len(active)

    async def broadcast(self, message: dict) -> None:
        with self._lock:
            targets = list(self._connections.items())
        target_ids = set(message.get("payload", {}).get("_target_sessions") or [])
        dead: list[Any] = []
        for ws, session_id in targets:
            if target_ids and session_id not in target_ids:
                continue
            outgoing = dict(message)
            if target_ids:
                payload = dict(message.get("payload") or {})
                payload.pop("_target_sessions", None)
                outgoing = {**message, "payload": payload}
            try:
                await ws.send_json(outgoing)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.remove(ws)

    async def send_one(self, ws: Any, message: dict) -> None:
        try:
            await ws.send_json(message)
        except Exception:
            self.remove(ws)

    async def aclose_all(self, code: int = 1001, reason: str = "Bridge stopping") -> None:
        with self._lock:
            targets = list(self._connections.items())
        for ws, _session_id in targets:
            try:
                await ws.close(code=code, reason=reason)
            except Exception:
                pass
            self.remove(ws)

    def close_sessions_threadsafe(self, session_ids: set[str], code: int = 1008,
                                  reason: str = "Session revoked") -> None:
        if not session_ids:
            return
        loop = self._bridge._loop
        if loop is None or loop.is_closed():
            return

        async def close_matching() -> None:
            with self._lock:
                targets = [(ws, sid) for ws, sid in self._connections.items() if sid in session_ids]
            for ws, _sid in targets:
                try:
                    await ws.close(code=code, reason=reason)
                except Exception:
                    pass
                self.remove(ws)

        try:
            loop.call_soon_threadsafe(lambda: asyncio.create_task(close_matching()))
        except RuntimeError:
            pass


class MobileBridge:
    """FastAPI app plus a managed Uvicorn background thread."""

    def __init__(
        self,
        *,
        cfg: Any,
        discovery: Any,
        chat_manager: Any,
        transfer_manager: Any,
        data_dir: Path | str,
        hub: EventHub | None = None,
        host: str | None = None,
        port: int = DEFAULT_WEB_PORT,
        local_test: bool = False,
        token: str | None = None,
        max_upload_bytes: int = DEFAULT_MAX_UPLOAD_BYTES,
    ) -> None:
        self.cfg = cfg
        self.discovery = discovery
        self.chat_manager = chat_manager
        self.transfer_manager = transfer_manager
        self.data_dir = Path(data_dir)
        self.staging_dir = self.data_dir / "mobile_bridge" / "staging"
        self.shared_dir = self.data_dir / "mobile_bridge" / "shared"
        self.hub = hub if hub is not None else EventHub()
        self.auth = AuthManager(
            token,
            default_device_name=getattr(cfg, "device_name", "ConnectShare"),
            default_username=getattr(cfg, "username", "User"),
        )
        self.max_upload_bytes = int(max_upload_bytes)

        self._host = host or ("127.0.0.1" if local_test else "0.0.0.0")
        self._port = int(port)
        self._local_test = bool(local_test)
        self._mode = "local-test" if _is_loopback(self._host) else "lan"
        detected_ip = getattr(discovery, "local_ip", None) or ""
        self._lan_ip = "127.0.0.1" if _is_loopback(self._host) else (detected_ip or "127.0.0.1")
        self._download_dir = Path(getattr(cfg, "download_folder", self.data_dir / "downloads"))

        self._lock = threading.RLock()
        self._staged_lock = threading.RLock()
        self._app: Any = None
        self._server: Any = None
        self._thread: threading.Thread | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._loop_ready = threading.Event()
        self._running = False
        self._start_error: BaseException | None = None
        self._watch_task: asyncio.Task | None = None
        self._state_listener: Callable[[], None] | None = None

        self._host_transfers: dict[str, dict] = {}
        self._staged: dict[str, Path] = {}
        self._staged_paths: dict[str, float] = {}
        self._shares: dict[str, dict] = {}
        self._broadcaster = _WebSocketBroadcaster(self)
        self._unsubscribe = self.hub.subscribe(self._on_event)
        self._connect_devices_provider()

    def _connect_devices_provider(self) -> None:
        setter = getattr(self.discovery, "set_connected_devices_provider", None)
        if callable(setter):
            setter(self.get_connected_devices)

    # ------------------------------------------------------------------ #
    # Public properties / state
    # ------------------------------------------------------------------ #
    @property
    def is_running(self) -> bool:
        return self._running

    @property
    def host(self) -> str:
        return self._host

    @property
    def port(self) -> int:
        return self._port

    @property
    def mode(self) -> str:
        return self._mode

    @property
    def token(self) -> str:
        return self.auth.token

    @property
    def lan_ip(self) -> str:
        return self._lan_ip

    @property
    def web_url(self) -> str:
        return f"http://{self._lan_ip}:{self._port}/"

    @property
    def pair_url(self) -> str:
        return f"http://{self._lan_ip}:{self._port}/pair?t={quote(self.auth.token, safe='')}"

    def connected_clients(self) -> int:
        return self._broadcaster.count()

    def set_state_listener(self, listener: Callable[[], None] | None) -> None:
        self._state_listener = listener

    def _notify_state(self) -> None:
        listener = self._state_listener
        if listener is not None:
            try:
                listener()
            except Exception:
                logger.exception("Mobile bridge state listener failed")

    def get_connected_devices(self) -> list[dict]:
        """Thread-safe provider used by discovery announcements."""
        return self.auth.connected_devices()

    def regenerate_token(self) -> str:
        """Rotate the token, revoke cookies and close all phone WebSockets."""
        new_token, revoked = self.auth.regenerate()
        self._broadcaster.close_sessions_threadsafe(
            revoked, code=1008, reason="Pairing token regenerated"
        )
        logger.info("Mobile pairing token regenerated; %d session(s) revoked", len(revoked))
        self.hub.publish("peers_update", {"peers": self._unified_peers()})
        self.hub.publish("auth_error", {"reason": "Pairing token was regenerated on the laptop"})
        return new_token

    def _publish_peers(self) -> None:
        self.hub.publish("peers_update", {"peers": self._unified_peers()})

    # ------------------------------------------------------------------ #
    # Lifecycle
    # ------------------------------------------------------------------ #
    def start(self) -> bool:
        """Start Uvicorn in a daemon thread.  Never raises on an app crash."""
        with self._lock:
            if self._running or (self._thread is not None and self._thread.is_alive()):
                return False
            if IMPORT_ERROR:
                raise BridgeDependencyError(
                    "Mobile Bridge dependencies are missing. Install with: "
                    "pip install fastapi uvicorn websockets python-multipart qrcode"
                )
            if not (1 <= self._port <= 65535):
                raise BridgeStartError(f"Invalid web port: {self._port}")
            _probe_port(self._host, self._port)

            self._start_error = None
            self._loop_ready.clear()
            self.staging_dir.mkdir(parents=True, exist_ok=True)
            self.shared_dir.mkdir(parents=True, exist_ok=True)
            self._download_dir.mkdir(parents=True, exist_ok=True)

            config = uvicorn.Config(
                self.app,
                host=self._host,
                port=self._port,
                log_level="warning",
                access_log=False,
                loop="asyncio",
            )
            self._server = uvicorn.Server(config)

            def run_server() -> None:
                try:
                    self._server.run()
                except BaseException as exc:  # noqa: BLE001 - recorded, not re-raised in GUI thread
                    self._start_error = exc
                    logger.exception("Mobile bridge server thread failed")
                finally:
                    self._loop_ready.set()

            self._thread = threading.Thread(target=run_server, name="MobileBridgeHTTP", daemon=True)

        self._thread.start()
        deadline = time.monotonic() + 10.0
        ready = False
        while time.monotonic() < deadline:
            if self._start_error is not None:
                break
            if self._loop_ready.is_set() and getattr(self._server, "started", False):
                ready = True
                break
            time.sleep(0.05)
        if not ready:
            detail = self._start_error or BridgeStartError(
                "Mobile bridge did not finish starting (port may be blocked)"
            )
            self.stop()
            raise BridgeStartError(str(detail)) from detail

        with self._lock:
            self._running = True
        logger.info("Mobile bridge started on http://%s:%d (%s mode)", self._host, self._port, self._mode)
        self._notify_state()
        self._publish_peers()
        return True

    def stop(self) -> None:
        """Close WebSockets, stop Uvicorn, join the thread and clean staging."""
        with self._lock:
            thread = self._thread
            server = self._server
            loop = self._loop

        if loop is not None and not loop.is_closed():
            try:
                import asyncio as _asyncio

                future = _asyncio.run_coroutine_threadsafe(
                    self._broadcaster.aclose_all(), loop
                )
                future.result(timeout=2.0)
            except Exception:
                pass
            if self._watch_task is not None:
                try:
                    import asyncio as _asyncio

                    async def cancel_watch() -> None:
                        self._watch_task.cancel()  # type: ignore[union-attr]

                    _asyncio.run_coroutine_threadsafe(cancel_watch(), loop).result(timeout=1.0)
                except Exception:
                    pass

        if server is not None:
            server.should_exit = True
        self._loop_ready.set()
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=6.0)
            if thread.is_alive():
                logger.warning("Mobile bridge HTTP thread did not exit within 6s")

        with self._lock:
            self._running = False
            self._loop = None
            self._watch_task = None
        self.cleanup_staging(include_all=True)
        logger.info("Mobile bridge stopped")
        self._notify_state()

    def close(self) -> None:
        """Idempotent teardown used by the desktop close handler."""
        try:
            self._unsubscribe()
        except Exception:
            pass
        self.stop()

    def cleanup_staging(self, *, include_all: bool = False) -> None:
        """Remove abandoned ``.part`` files (and, on shutdown, staged files)."""
        if not self.staging_dir.exists():
            return
        now = time.monotonic()
        with self._staged_lock:
            active_paths = set(self._staged.values())
            paths = dict(self._staged_paths)
        try:
            entries = list(self.staging_dir.iterdir())
        except OSError:
            return
        for path in entries:
            try:
                if not path.is_file():
                    continue
                if path.name.endswith(".part"):
                    path.unlink(missing_ok=True)
                    continue
                if include_all:
                    path.unlink(missing_ok=True)
                    continue
                if path in active_paths:
                    continue
                created = paths.get(path.name, 0.0)
                if created and (now - created) > 5.0:
                    path.unlink(missing_ok=True)
            except OSError:
                pass
        if include_all:
            with self._staged_lock:
                self._staged.clear()
                self._staged_paths.clear()

    # ------------------------------------------------------------------ #
    # Event fan-out sink
    # ------------------------------------------------------------------ #
    def _on_event(self, event_type: str, payload: dict) -> None:
        # Terminal cleanup is handled by _staging_watch_loop using the
        # authoritative TransferTask status, never from a progress frame.
        # Desktop-only projections are consumed by the Tk HUD; phones receive
        # their mirrored view through explicit targeted sends instead.
        if payload.get("host_view") is True:
            return
        self._broadcaster.emit_threadsafe(event_type, payload)

    async def _staging_watch_loop(self) -> None:
        while True:
            await asyncio.sleep(0.4)
            with self._staged_lock:
                items = list(self._staged.items())
            for task_id, path in items:
                task = None
                try:
                    task = self.transfer_manager.get_task(task_id)
                except Exception:
                    pass
                status = getattr(task, "status", None)
                if isinstance(task, dict):
                    status = task.get("status")
                if status in CLEANUP_TRANSFER_STATES or status is None:
                    self._cleanup_staged(task_id, path)
            self.cleanup_staging(include_all=False)

    def _cleanup_staged(self, task_id: str, path: Path) -> None:
        with self._staged_lock:
            self._staged.pop(task_id, None)
            self._staged_paths.pop(path.name, None)
        for candidate in (path, path.with_name(path.name + ".part")):
            try:
                candidate.unlink(missing_ok=True)
            except OSError:
                pass

    # ------------------------------------------------------------------ #
    # Auth helpers
    # ------------------------------------------------------------------ #
    def _session_from_request(self, request: Any) -> str | None:
        session_id = request.cookies.get(COOKIE_NAME)
        if self.auth.is_valid_session(session_id):
            self.auth.touch(session_id)
            return session_id
        header = request.headers.get("authorization", "")
        if header.lower().startswith("bearer "):
            token = header[7:].strip()
            if self.auth.validate_token(token):
                return self.auth.issue_session(getattr(request, "headers", {}).get("user-agent"))
        return None

    def _require(self, request: Any) -> str:
        session_id = self._session_from_request(request)
        if session_id is None:
            raise HTTPException(status_code=401, detail="Unauthorized")
        return session_id

    def _ws_session(self, ws: Any) -> str | None:
        session_id = ws.cookies.get(COOKIE_NAME) if hasattr(ws, "cookies") else None
        if self.auth.is_valid_session(session_id):
            return session_id
        query_token = ws.query_params.get("t") if hasattr(ws, "query_params") else None
        header = ws.headers.get("authorization", "") if hasattr(ws, "headers") else ""
        bearer = header[7:].strip() if header.lower().startswith("bearer ") else ""
        candidate = query_token or bearer
        user_agent = ws.headers.get("user-agent", "") if hasattr(ws, "headers") else ""
        if candidate and self.auth.validate_token(candidate):
            return self.auth.issue_session(user_agent)
        if candidate and self.auth.is_valid_session(candidate):
            return candidate
        return None

    async def _deny_ws(self, ws: Any) -> None:
        try:
            if hasattr(ws, "send_denial_response"):
                await ws.send_denial_response(
                    JSONResponse({"detail": "Unauthorized"}, status_code=401)
                )
                return
        except Exception:
            pass
        try:
            await ws.close(code=1008, reason="Unauthorized")
        except Exception:
            pass

    # ------------------------------------------------------------------ #
    # Unified presence and bridge chat helpers
    # ------------------------------------------------------------------ #
    @staticmethod
    def _last_seen_sec(last_seen: float | None) -> int:
        if not last_seen:
            return 0
        return max(0, int(time.time() - float(last_seen)))

    @staticmethod
    def _age_label(seconds: int) -> str:
        if seconds < 2:
            return "just now"
        if seconds < 60:
            return f"{seconds}s ago"
        if seconds < 3600:
            return f"{seconds // 60}m ago"
        return f"{seconds // 3600}h ago"

    def _self_device(self) -> dict:
        device_id = str(getattr(self.cfg, "device_id", ""))
        return {
            "peer_id": device_id or "self",
            "username": str(getattr(self.cfg, "username", "")),
            "device_name": str(getattr(self.cfg, "device_name", "This Laptop")),
            "device_type": "host",
            "platform": self._public_platform(),
            "source": "self_host",
            "via_host_name": "",
            "ip": self._lan_ip,
            "tcp_port": int(getattr(self.cfg, "tcp_port", 0) or 0),
            "status": "online",
            "last_seen": time.time(),
            "last_seen_sec": 0,
            "last_seen_age": "just now",
            "can_chat": True,
            "can_send_file": True,
        }

    @staticmethod
    def _public_platform() -> str:
        import platform

        return {"Windows": "Windows", "Darwin": "macOS", "Linux": "Linux"}.get(
            platform.system() or "", "Unknown"
        )

    def _local_bridge_devices(self) -> list[dict]:
        result = []
        for device in self.auth.connected_devices():
            last = float(device.get("last_seen_epoch", 0.0) or 0.0)
            age = self._last_seen_sec(last)
            result.append({
                "peer_id": device["virtual_peer_id"],
                "username": device.get("username", "Phone"),
                "device_name": device.get("device_name", "Mobile Device"),
                "device_type": "mobile",
                "platform": device.get("platform", "Mobile Browser"),
                "source": "local_bridge",
                "via_host_name": "via this laptop",
                "ip": "",
                "tcp_port": 0,
                "status": device.get("status", "offline"),
                "last_seen": last,
                "last_seen_sec": age,
                "last_seen_age": self._age_label(age),
                "can_chat": True,
                "can_send_file": True,
            })
        return result

    def _lan_devices(self) -> list[dict]:
        own_id = str(getattr(self.cfg, "device_id", ""))
        result = []
        try:
            peers = self.discovery.get_peers()
        except Exception:
            logger.exception("Could not read discovery peers")
            peers = {}
        for peer_id, peer in peers.items():
            if peer_id == own_id or peer_id.startswith("mobile:"):
                continue
            source = getattr(peer, "source", "lan")
            if source not in ("lan", "remote_bridge"):
                continue
            last = float(getattr(peer, "last_seen", 0.0) or 0.0)
            age = self._last_seen_sec(last)
            via_host = str(getattr(peer, "via_host_name", "") or "")
            remote = source == "remote_bridge"
            result.append({
                "peer_id": peer_id,
                "username": str(getattr(peer, "username", "Unknown")),
                "device_name": str(getattr(peer, "device_name", "Unknown")),
                "device_type": "mobile" if remote else str(getattr(peer, "device_type", "desktop") or "desktop"),
                "platform": str(getattr(peer, "platform", "") or ""),
                "source": source,
                "via_host_name": f"via {via_host}" if via_host else ("view only" if remote else ""),
                "ip": str(getattr(peer, "ip", "") or ""),
                "tcp_port": int(getattr(peer, "tcp_port", 0) or 0),
                "status": str(getattr(peer, "status", "offline") or "offline"),
                "last_seen": last,
                "last_seen_sec": age,
                "last_seen_age": self._age_label(age),
                "can_chat": not remote,
                "can_send_file": not remote,
            })
        return result

    def _unified_peers(self) -> list[dict]:
        groups = {"self_host": [], "local_bridge": [], "lan": [], "remote_bridge": []}
        self_host = self._self_device()
        groups["self_host"].append(self_host)
        # Stable alias for phone web UI.
        host_alias = dict(self_host)
        host_alias["peer_id"] = "host"
        groups["self_host"].append(host_alias)
        groups["local_bridge"].extend(self._local_bridge_devices())
        for item in self._lan_devices():
            groups[item["source"]].append(item)
        for group in groups.values():
            group.sort(key=lambda item: (
                0 if item["status"] == "online" else 1 if item["status"] == "stale" else 2,
                item["device_name"].lower(),
            ))
        order = {"self_host": 0, "local_bridge": 1, "lan": 2, "remote_bridge": 3}
        ordered = [item for key in ("self_host", "local_bridge", "lan", "remote_bridge") for item in groups[key]]
        ordered.sort(key=lambda item: (order.get(item["source"], 9),))
        return ordered

    def get_unified_peers(self) -> list[dict]:
        """Public, sanitized snapshot used by the desktop HUD."""
        return self._unified_peers()

    def _peer_record(self, peer_id: str) -> dict | None:
        if peer_id == "host":
            host = self._self_device()
            host["peer_id"] = "host"
            host["can_chat"] = True
            host["can_send_file"] = True
            return host
        for item in self._unified_peers():
            if item["peer_id"] == peer_id:
                return item
        return None

    def _bridge_history_key(self, peer_id: str) -> str:
        return "peer_" + CONNECTSHARE_HISTORY_KEY.sub("_", peer_id)

    def _bridge_history(self, peer_id: str) -> HistoryStore:
        with self._lock:
            if not hasattr(self, "_bridge_history_store"):
                self._bridge_history_store = HistoryStore(self.data_dir / "mobile_bridge" / "chat")
            return self._bridge_history_store

    def _history_view(self, messages: list[dict], *, host_view: bool) -> list[dict]:
        view: list[dict] = []
        for message in messages:
            item = dict(message)
            author = str(item.get("author_role") or "")
            if author == "host":
                item["direction"] = "outgoing" if host_view else "incoming"
            elif author == "mobile":
                item["direction"] = "incoming" if host_view else "outgoing"
            else:
                fallback = str(item.get("direction") or "incoming")
                item["direction"] = fallback if host_view else ("incoming" if fallback == "outgoing" else "outgoing")
            view.append(item)
        return view

    def _resolve_bridge_peer_id(self, peer_id: str, session_id: str | None = None) -> str:
        if peer_id == "host":
            return self.auth.virtual_peer_id_for_session(session_id) or "host"
        return peer_id

    def get_chat_history(self, peer_id: str, *, host_view: bool = True, session_id: str | None = None) -> list[dict]:
        """Read bridge-persisted chat without touching core ChatManager history."""
        canonical = self._resolve_bridge_peer_id(peer_id, session_id)
        history = self._bridge_history(canonical).load(self._bridge_history_key(canonical))
        view = self._history_view(history, host_view=host_view)
        if not host_view and peer_id == "host":
            # Phone client uses the stable 'host' alias.
            for item in view:
                item["peer_id"] = "host"
        return view

    def _publish_bridge_chat(self, peer_id: str, message: dict) -> dict:
        """Publish the desktop view and return the phone view for targeting."""
        desktop = self._history_view([message], host_view=True)[0]
        self.hub.publish("chat_message", {"host_view": True, **desktop})
        return self._history_view([message], host_view=False)[0]

    def _can_message(self, peer_id: str) -> tuple[bool, int]:
        record = self._peer_record(peer_id)
        if record is None:
            return False, 404
        if not record.get("can_chat"):
            return False, 403
        return True, 200

    def post_chat(self, peer_id: str, text: str, *, author_role: str = "mobile",
                  sender_name: str | None = None, target_sessions: set[str] | None = None,
                  status: str | None = None) -> dict:
        """Persist and fan out one bridge chat message; used by API and HUD."""
        allowed, code = self._can_message(peer_id)
        if not allowed:
            raise PermissionError("Unknown peer" if code == 404 else "This device is view only")
        clean_text = str(text or "").strip()
        if not clean_text:
            raise ValueError("Message cannot be blank")
        if len(clean_text) > 8000:
            raise ValueError("Message is too long")

        role = "host" if author_role == "host" else "mobile"
        targets = set(target_sessions or set())
        if status is None:
            if role == "host":
                status = "sent" if targets else "pending"
            else:
                status = "sent" if (targets or peer_id == "host") else "pending"
        name = str(sender_name or (
            getattr(self.cfg, "username", "Laptop") if role == "host" else "Phone"
        ))
        message = ChatMessage.create(
            peer_id=peer_id,
            sender_name=name,
            content=clean_text,
            direction="outgoing" if role == "host" else "incoming",
            status=status,
        ).to_dict()
        message["author_role"] = role
        message["target_peer_id"] = "host" if role == "mobile" else peer_id
        self._bridge_history(peer_id).append(self._bridge_history_key(peer_id), message)
        phone_view = self._publish_bridge_chat(peer_id, message)
        if targets:
            self._broadcaster.send_targets_threadsafe(
                "chat_message", {"host_view": False, **phone_view}, targets
            )
        self.hub.publish("chat_status", {
            "host_view": True,
            "peer_id": peer_id,
            "message_id": message["message_id"],
            "status": status,
        })
        return {"message_id": message["message_id"], "status": status}

    def send_chat_from_host(self, peer_id: str, text: str) -> dict:
        """Desktop HUD entry point for laptop -> paired phone chat."""
        record = self._peer_record(peer_id)
        if record is None or not record.get("can_chat"):
            raise PermissionError("This device is unavailable for chat")
        targets: set[str] = set()
        if record.get("source") == "local_bridge":
            targets = set(self.auth.sessions_for_virtual_peer(peer_id))
        return self.post_chat(
            peer_id, text, author_role="host",
            sender_name=str(getattr(self.cfg, "username", "Laptop")),
            target_sessions=targets,
            status="sent" if targets else "pending",
        )

    def share_file_from_host(self, file_path: str | Path, peer_id: str | None = None) -> dict:
        """Copy a desktop file into the bridge share vault and notify phones."""
        record = self._store_shared_file(None, str(file_path))
        public = {
            "share_id": record["share_id"],
            "filename": record["filename"],
            "size": record["size"],
            "created_at": record["created_at"],
            "url": "/api/shared/" + quote(record["share_id"], safe=""),
            "peer_id": peer_id or "host",
            "from_peer_id": "host",
        }
        self.hub.publish("mobile_share", {"host_view": True, **public})
        targets = set(
            self.auth.sessions_for_virtual_peer(peer_id)
        ) if peer_id and str(peer_id).startswith("mobile:") else set()
        if targets:
            self._broadcaster.send_targets_threadsafe("mobile_share", public, targets)
        else:
            self._broadcaster.emit_threadsafe("mobile_share", public)
        return record

    def _store_shared_file(self, session_id: str | None, raw_path: str) -> dict:
        virtual_id = self.auth.virtual_peer_id_for_session(session_id) or "host"
        source = Path(raw_path).expanduser().resolve()
        if not source.is_file():
            raise ValueError("File not found")
        base = self.shared_dir.resolve()
        try:
            source.relative_to(base)
        except ValueError:
            pass  # The user's original file is never moved or deleted.
        share_id = uuid.uuid4().hex
        final_path = _dedupe_path(self.shared_dir, source.name)
        part_path = final_path.with_name(f"{final_path.name}.{share_id[:8]}.part")
        try:
            with source.open("rb") as src, part_path.open("wb") as dst:
                while True:
                    chunk = src.read(CHUNK_BYTES)
                    if not chunk:
                        break
                    dst.write(chunk)
            os.replace(part_path, final_path)
        except OSError as exc:
            part_path.unlink(missing_ok=True)
            raise ValueError(f"Could not share file: {exc}") from exc
        record = {
            "share_id": share_id,
            "filename": final_path.name,
            "size": final_path.stat().st_size,
            "created_at": time.time(),
            "source_path": str(source),
            "from_peer_id": virtual_id,
            "path": str(final_path),
        }
        with self._lock:
            self._shares[share_id] = record
        return record

    # ------------------------------------------------------------------ #
    # App construction
    # ------------------------------------------------------------------ #
    @property
    def app(self) -> Any:
        if self._app is None:
            self._app = self._build_app()
        return self._app

    def _build_app(self) -> Any:
        if IMPORT_ERROR:
            raise BridgeDependencyError(
                "Mobile Bridge dependencies are missing: " + IMPORT_ERROR
            )

        bridge = self

        async def startup() -> None:
            bridge._loop = asyncio.get_running_loop()
            bridge._loop_ready.set()
            bridge._watch_task = asyncio.create_task(bridge._staging_watch_loop())

        async def shutdown() -> None:
            await bridge._broadcaster.aclose_all()
            if bridge._watch_task is not None:
                bridge._watch_task.cancel()

        @asynccontextmanager
        async def lifespan(_app):
            await startup()
            try:
                yield
            finally:
                await shutdown()

        app = FastAPI(title="ConnectShare Mobile Bridge", docs_url=None, redoc_url=None,
                      openapi_url=None, lifespan=lifespan)

        def peers_payload() -> dict:
            items = bridge._unified_peers()
            return {
                "peers": items,
                "self_host": [item for item in items if item["source"] == "self_host"],
                "mobile_devices": [item for item in items if item["device_type"] == "mobile"],
                "lan_desktops": [item for item in items if item["device_type"] == "desktop"],
                "online_count": sum(1 for p in items if p["status"] == "online" and p["source"] != "self_host"),
                "supports_direct_drop": True,
            }

        def error_page(message: str, status: int) -> HTMLResponse:
            from html import escape

            body = (
                "<!doctype html><html><head><meta charset='utf-8'>"
                "<meta name='viewport' content='width=device-width,initial-scale=1'>"
                "<title>ConnectShare Pairing</title><style>"
                "body{background:#070B14;color:#E6EDF7;font-family:Segoe UI,system-ui,sans-serif;"
                "display:grid;place-items:center;min-height:100vh;margin:0;padding:24px}"
                ".box{background:#0E1626;border:1px solid #1B2942;border-radius:16px;"
                "padding:28px;max-width:380px;width:100%}h1{font-size:18px;color:#00E5FF;margin:0 0 12px}"
                "p{color:#8FA3BF;line-height:1.5}</style></head><body><div class='box'>"
                f"<h1>ConnectShare</h1><p>{escape(message)}</p></div></body></html>"
            )
            return HTMLResponse(body, status_code=status)

        @app.get("/pair")
        async def pair(request: Request):
            candidate = request.query_params.get("t")
            if not bridge.auth.validate_token(candidate):
                return error_page("This pairing link is invalid or has expired.", 403)
            session_id = bridge.auth.issue_session(request.headers.get("user-agent"))
            device = bridge.auth.mark_online(session_id)
            response = RedirectResponse(url="/", status_code=302)
            response.set_cookie(
                COOKIE_NAME, session_id, httponly=True, samesite="lax", secure=False, path="/"
            )
            bridge._publish_peers()
            logger.info("Mobile device paired: %s", device.get("device_name") if device else "unknown")
            return response

        @app.get("/")
        async def index():
            try:
                html = INDEX_FILE.read_text(encoding="utf-8")
            except OSError:
                return error_page("Mobile UI files are unavailable.", 500)
            return HTMLResponse(html)

        @app.post("/api/pair")
        async def api_pair(request: Request):
            try:
                body = await request.json()
            except Exception:
                raise HTTPException(status_code=400, detail="Expected JSON body")
            token = body.get("token") if isinstance(body, dict) else None
            if not bridge.auth.validate_token(token):
                raise HTTPException(status_code=403, detail="Invalid pairing token")
            session_id = bridge.auth.issue_session(request.headers.get("user-agent"))
            device = bridge.auth.mark_online(session_id)
            response = JSONResponse({"ok": True, "virtual_peer_id": device["virtual_peer_id"] if device else ""})
            response.set_cookie(
                COOKIE_NAME, session_id, httponly=True, samesite="lax", secure=False, path="/"
            )
            bridge._publish_peers()
            return response

        @app.post("/api/logout")
        async def api_logout(request: Request):
            session_id = bridge._require(request)
            device = bridge.auth.mark_disconnected(session_id)
            bridge.auth.revoke_session(session_id)
            bridge._broadcaster.close_sessions_threadsafe(
                {session_id}, code=1000, reason="Logged out"
            )
            response = JSONResponse({"ok": True})
            response.delete_cookie(COOKIE_NAME, path="/")
            bridge._publish_peers()
            logger.info("Mobile device logged out: %s", device.get("device_name") if device else "unknown")
            return response

        @app.get("/api/me")
        async def api_me(request: Request):
            session_id = bridge._require(request)
            device = bridge.auth.device_for_session(session_id) or {}
            return {
                "username": str(getattr(bridge.cfg, "username", "")),
                "device_name": str(getattr(bridge.cfg, "device_name", "")),
                "device_id": str(getattr(bridge.cfg, "device_id", "")),
                "lan_ip": bridge._lan_ip,
                "tcp_port": int(getattr(bridge.cfg, "tcp_port", 0) or 0),
                "discovery_port": int(getattr(bridge.cfg, "discovery_port", 0) or 0),
                "web_port": bridge._port,
                "bridge_mode": bridge._mode,
                "virtual_peer_id": device.get("virtual_peer_id", ""),
                "my_device_name": device.get("device_name", "Mobile Browser"),
                "my_username": device.get("username", "Phone"),
            }

        @app.post("/api/me/device")
        async def api_me_device(request: Request):
            session_id = bridge._require(request)
            try:
                body = await request.json()
            except Exception:
                raise HTTPException(status_code=400, detail="Expected JSON body")
            if not isinstance(body, dict):
                raise HTTPException(status_code=400, detail="Expected JSON object")
            device_name = sanitize_device_text(
                body.get("device_name"), limit=MAX_DEVICE_NAME, default="Mobile Device"
            )
            username = None
            if "username" in body and body.get("username") is not None:
                username = sanitize_device_text(
                    body.get("username"), limit=MAX_USERNAME, default="Phone"
                )
            record = bridge.auth.update_device(
                session_id, device_name=device_name, username=username
            )
            if record is None:
                raise HTTPException(status_code=401, detail="Unauthorized")
            bridge._publish_peers()
            return {"ok": True, "device": record}

        # ---------------------------------------------------------------- #
        # Peers + discovery
        # ---------------------------------------------------------------- #
        @app.get("/api/peers")
        async def api_peers(request: Request):
            bridge._require(request)
            return peers_payload()

        @app.post("/api/peers/scan")
        async def api_scan(request: Request):
            bridge._require(request)
            trigger = getattr(bridge.discovery, "trigger_scan", None)
            try:
                result = trigger(wait_sec=0.8) if callable(trigger) else {"peers": {}, "scan_triggered": False, "rate_limited": True}
            except Exception:
                logger.exception("Discovery trigger_scan failed")
                result = {"scan_triggered": False, "rate_limited": False, "targets": [], "interfaces": []}
            result = dict(result)
            result.setdefault("interfaces", [])
            result.setdefault("targets", result.get("broadcast_targets", []))
            result.setdefault("last_error", result.get("last_broadcast_error", ""))
            result["peers"] = peers_payload()["peers"]
            result["counts"] = {
                "targets": len(result.get("targets") or []),
                "desktops": sum(1 for p in result["peers"] if p["device_type"] == "desktop"),
                "mobiles": sum(1 for p in result["peers"] if p["device_type"] == "mobile"),
                "online": sum(1 for p in result["peers"] if p["status"] == "online"),
            }
            return result

        @app.post("/api/peers/manual")
        async def api_manual_peer(request: Request):
            bridge._require(request)
            try:
                body = await request.json()
            except Exception:
                raise HTTPException(status_code=400, detail="Expected JSON body")
            if not isinstance(body, dict):
                raise HTTPException(status_code=400, detail="Expected JSON object")
            add = getattr(bridge.discovery, "add_manual_peer", None)
            if not callable(add):
                raise HTTPException(status_code=503, detail="Manual probing is unavailable")
            try:
                result = add(
                    str(body.get("ip") or ""),
                    body.get("tcp_port"),
                    body.get("discovery_port"),
                )
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
            except Exception:
                logger.exception("Manual peer probe failed")
                raise HTTPException(status_code=500, detail="Manual probe failed")
            return {**result, "peers": peers_payload()["peers"]}

        @app.get("/api/discovery/diagnostics")
        async def api_diagnostics(request: Request):
            bridge._require(request)
            getter = getattr(bridge.discovery, "get_diagnostics", None)
            raw = getter() if callable(getter) else {}
            data = sanitized_diagnostics(raw)
            data["connected_devices"] = len(bridge.auth.connected_devices())
            return data

        # ---------------------------------------------------------------- #
        # Bridge chat
        # ---------------------------------------------------------------- #
        @app.get("/api/peers/{peer_id}/messages")
        async def api_messages(peer_id: str, request: Request):
            session_id = bridge._require(request)
            allowed, code = bridge._can_message(peer_id)
            if not allowed:
                detail = "Unknown peer" if code == 404 else "This device is view only"
                raise HTTPException(status_code=code, detail=detail)
            return {
                "peer_id": peer_id,
                "messages": bridge.get_chat_history(peer_id, host_view=False, session_id=session_id),
            }

        @app.post("/api/peers/{peer_id}/messages")
        async def api_send_message(peer_id: str, request: Request):
            session_id = bridge._require(request)
            allowed, code = bridge._can_message(peer_id)
            if not allowed:
                detail = "Unknown peer" if code == 404 else "This device is view only"
                raise HTTPException(status_code=code, detail=detail)
            try:
                body = await request.json()
            except Exception:
                raise HTTPException(status_code=400, detail="Expected JSON body")
            text = str((body.get("text") if isinstance(body, dict) else "") or "").strip()
            if not text:
                raise HTTPException(status_code=400, detail="Message cannot be blank")
            if len(text) > 8000:
                raise HTTPException(status_code=413, detail="Message is too long")

            record = bridge._peer_record(peer_id) or {}
            virtual_id = bridge.auth.virtual_peer_id_for_session(session_id)
            if peer_id == "host":
                # Store under the phone's own virtual peer id so the desktop HUD
                # can render a single conversation thread for that phone.
                peer_id = virtual_id or "host"
                author_role, sender_name = "mobile", (bridge.auth.device_for_session(session_id) or {}).get("device_name", "Phone")
                target_sessions = {session_id} if session_id else set()
                status = "sent"
            elif record.get("source") == "local_bridge" and virtual_id == peer_id:
                author_role, sender_name = "host", str(getattr(bridge.cfg, "username", "Laptop"))
                target_sessions = set(bridge.auth.sessions_for_virtual_peer(peer_id))
                status = "sent" if target_sessions else "pending"
            elif record.get("source") == "local_bridge":
                # Bonus: phone-to-phone routing on the same laptop bridge.
                author_role, sender_name = "mobile", (bridge.auth.device_for_session(session_id) or {}).get("device_name", "Phone")
                target_sessions = set(bridge.auth.sessions_for_virtual_peer(peer_id))
                if session_id:
                    target_sessions.add(session_id)
                status = "sent" if target_sessions else "pending"
            else:
                author_role, sender_name = "mobile", virtual_id or "Phone"
                target_sessions = set()
                status = "pending"

            try:
                return bridge.post_chat(
                    peer_id, text, author_role=author_role, sender_name=sender_name,
                    target_sessions=target_sessions, status=status,
                )
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc

        # ---------------------------------------------------------------- #
        # Transfers + uploads
        # ---------------------------------------------------------------- #
        @app.get("/api/transfers")
        async def api_transfers(request: Request):
            bridge._require(request)
            items: list[dict] = []
            try:
                tasks = bridge.transfer_manager.get_all_tasks().values()
                items.extend(task.to_dict() for task in tasks)
            except Exception:
                logger.exception("Could not list peer transfers")
            with bridge._staged_lock:
                items.extend(dict(t) for t in bridge._host_transfers.values())
            items.sort(key=lambda t: (float(t.get("created_at") or 0),
                                      str(t.get("task_id") or "")), reverse=True)
            return {"transfers": items[:200]}

        @app.post("/api/peers/{peer_id}/files")
        async def api_upload(peer_id: str, request: Request):
            bridge._require(request)
            record = bridge._peer_record(peer_id)
            if record is None or (peer_id != "host" and not record.get("can_send_file")):
                raise HTTPException(status_code=404 if record is None else 403,
                                    detail="Unknown peer" if record is None else "This device is view only")

            try:
                try:
                    form = await request.form(max_files=1, max_fields=8)
                except TypeError:
                    form = await request.form()
            except Exception:
                raise HTTPException(status_code=400, detail="Invalid multipart upload")

            upload = form.get("file")
            if upload is None or not hasattr(upload, "read"):
                for value in form.values():
                    if hasattr(value, "read"):
                        upload = value
                        break
            if upload is None or not hasattr(upload, "read"):
                raise HTTPException(status_code=400, detail="Missing 'file' field")

            raw_name = getattr(upload, "filename", "") or "upload.bin"
            try:
                filename = sanitize_filename(str(raw_name))
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc))

            base = bridge._download_dir if peer_id == "host" else bridge.staging_dir
            base.mkdir(parents=True, exist_ok=True)
            final_path = _dedupe_path(base, filename)
            part_path = final_path.with_name(
                f"{final_path.name}.{uuid.uuid4().hex[:8]}.part"
            )
            written = 0
            try:
                with open(part_path, "wb") as fh:
                    while True:
                        chunk = await upload.read(CHUNK_BYTES)
                        if not chunk:
                            break
                        written += len(chunk)
                        if written > bridge.max_upload_bytes:
                            raise _UploadTooLarge()
                        fh.write(chunk)
                        fh.flush()
                # File is closed before the atomic replace.
                os.replace(part_path, final_path)
            except _UploadTooLarge:
                try:
                    part_path.unlink(missing_ok=True)
                except OSError:
                    pass
                raise HTTPException(status_code=413, detail="Upload exceeds the size limit")
            except OSError as exc:
                try:
                    part_path.unlink(missing_ok=True)
                except OSError:
                    pass
                logger.exception("Mobile upload write failed")
                raise HTTPException(status_code=500, detail=f"Could not save file: {exc}")
            finally:
                try:
                    await upload.close()
                except Exception:
                    pass

            task_id = f"mobile-{uuid.uuid4().hex}"
            created = time.time()
            download_url = "/api/downloads/" + quote(final_path.name, safe="")

            if peer_id == "host":
                device = bridge.auth.device_for_session(request.cookies.get(COOKIE_NAME)) or {}
                task = {
                    "task_id": task_id,
                    "direction": "recv",
                    "peer_id": "host",
                    "peer_name": device.get("device_name") or "Mobile",
                    "file_name": final_path.name,
                    "total_size": written,
                    "bytes_done": written,
                    "percent": 100.0,
                    "speed_bps": 0.0,
                    "eta_sec": 0.0,
                    "status": "completed",
                    "error_message": "",
                    "created_at": created,
                }
                bridge._host_transfers[task_id] = task
                bridge.hub.publish("transfer_update", task, final=True)
                bridge.hub.publish("status", {
                    "message": f"Mobile upload saved: {final_path.name}",
                    "tone": "ok",
                    "from_bridge": True,
                })
                logger.info("Mobile direct laptop drop saved: %s (%d bytes)", final_path.name, written)
                return {
                    "ok": True, "task_id": task_id, "file_name": final_path.name,
                    "size": written, "status": "completed", "download_url": download_url,
                }

            with bridge._staged_lock:
                bridge._staged_paths[final_path.name] = time.monotonic()
            try:
                real_task_id = bridge.transfer_manager.send_file(peer_id, final_path)
            except Exception as exc:
                bridge._cleanup_staged("", final_path)
                logger.exception("Could not queue mobile upload for %s", peer_id)
                raise HTTPException(status_code=502, detail=f"Could not send file: {exc}")
            if not real_task_id:
                bridge._cleanup_staged("", final_path)
                raise HTTPException(status_code=409, detail="Peer is offline or unknown")
            with bridge._staged_lock:
                bridge._staged[real_task_id] = final_path
                bridge._staged_paths[final_path.name] = time.monotonic()
            logger.info("Mobile upload queued for %s: %s (%d bytes)", peer_id, final_path.name, written)
            return {
                "ok": True, "task_id": real_task_id, "file_name": final_path.name,
                "size": written, "status": "queued",
            }

        def _transfer_action(transfer_id: str, action: str) -> dict:
            task = bridge.transfer_manager.get_task(transfer_id)
            if task is None:
                raise HTTPException(status_code=404, detail="Unknown transfer")
            status = getattr(task, "status", "")
            if action == "pause":
                if status != "active":
                    raise HTTPException(status_code=409, detail="Transfer is not active")
                bridge.transfer_manager.pause(transfer_id)
            elif action == "resume":
                if status != "paused":
                    raise HTTPException(status_code=409, detail="Transfer is not paused")
                bridge.transfer_manager.resume(transfer_id)
            elif action == "cancel":
                if status in CLEANUP_TRANSFER_STATES:
                    raise HTTPException(status_code=409, detail="Transfer already finished")
                bridge.transfer_manager.cancel(transfer_id)
            else:  # pragma: no cover - internal misuse only
                raise HTTPException(status_code=400, detail="Unknown action")
            fresh = bridge.transfer_manager.get_task(transfer_id)
            return {"ok": True, "status": getattr(fresh, "status", status)}

        @app.post("/api/transfers/{transfer_id}/pause")
        async def api_pause(transfer_id: str, request: Request):
            bridge._require(request)
            return _transfer_action(transfer_id, "pause")

        @app.post("/api/transfers/{transfer_id}/resume")
        async def api_resume(transfer_id: str, request: Request):
            bridge._require(request)
            return _transfer_action(transfer_id, "resume")

        @app.post("/api/transfers/{transfer_id}/cancel")
        async def api_cancel(transfer_id: str, request: Request):
            bridge._require(request)
            return _transfer_action(transfer_id, "cancel")

        # ---------------------------------------------------------------- #
        # Shared from laptop + downloads
        # ---------------------------------------------------------------- #
        def shared_items() -> list[dict]:
            with bridge._lock:
                records = [dict(item) for item in bridge._shares.values()]
            records.sort(key=lambda item: item.get("created_at", 0), reverse=True)
            return [{
                "share_id": item["share_id"],
                "filename": item["filename"],
                "size": int(item.get("size", 0)),
                "created_at": float(item.get("created_at", 0)),
                "url": "/api/shared/" + quote(item["share_id"], safe=""),
            } for item in records]

        @app.get("/api/shared")
        async def api_shared(request: Request):
            bridge._require(request)
            return {"shared": shared_items()}

        @app.get("/api/shared/{share_id}")
        async def api_shared_file(share_id: str, request: Request):
            bridge._require(request)
            with bridge._lock:
                record = bridge._shares.get(share_id)
            if record is None:
                raise HTTPException(status_code=404, detail="Share not found")
            candidate = Path(str(record["path"])).resolve()
            base = bridge.shared_dir.resolve()
            try:
                contained = candidate.parent == base or candidate.is_relative_to(base)
            except AttributeError:  # pragma: no cover - Python <3.9
                contained = candidate.parent == base
            if not contained or candidate.is_symlink() or not candidate.is_file():
                raise HTTPException(status_code=403, detail="Shared file is unavailable")
            return FileResponse(
                candidate,
                filename=str(record["filename"]),
                media_type="application/octet-stream",
            )

        @app.get("/api/downloads")
        async def api_downloads(request: Request):
            bridge._require(request)
            items = []
            base = bridge._download_dir.resolve()
            try:
                entries = list(base.iterdir())
            except OSError:
                entries = []
            for path in entries:
                try:
                    if not path.is_file() or path.is_symlink() or path.name.endswith(".part"):
                        continue
                    stat = path.stat()
                    items.append({
                        "filename": path.name,
                        "size": stat.st_size,
                        "modified": stat.st_mtime,
                    })
                except OSError:
                    continue
            items.sort(key=lambda item: item["modified"], reverse=True)
            return {"downloads": items[:200]}

        @app.get("/api/downloads/{filename}")
        async def api_download_file(filename: str, request: Request):
            bridge._require(request)
            if (not filename or filename in (".", "..") or "/" in filename or "\\" in filename
                    or "\x00" in filename or Path(filename).name != filename):
                raise HTTPException(status_code=400, detail="Invalid filename")
            base = bridge._download_dir.resolve()
            candidate = (base / filename).resolve()
            try:
                contained = candidate.parent == base or candidate.is_relative_to(base)
            except AttributeError:  # pragma: no cover - Python <3.9
                contained = candidate.parent == base
            if not contained:
                raise HTTPException(status_code=403, detail="Path outside download folder")
            if candidate.is_symlink():
                raise HTTPException(status_code=403, detail="Symlinks are not allowed")
            if not candidate.is_file():
                raise HTTPException(status_code=404, detail="File not found")
            return FileResponse(
                candidate, filename=filename, media_type="application/octet-stream"
            )

        # ---------------------------------------------------------------- #
        # WebSocket
        # ---------------------------------------------------------------- #
        @app.websocket("/ws")
        async def websocket_endpoint(websocket: WebSocket):
            session_id = bridge._ws_session(websocket)
            if session_id is None:
                await bridge._deny_ws(websocket)
                return
            await websocket.accept()
            bridge._broadcaster.add(websocket, session_id)
            device = bridge.auth.mark_online(session_id)
            bridge._notify_state()
            bridge._publish_peers()
            if device is not None:
                logger.info("Mobile device connected: %s", device.get("device_name"))
            try:
                while True:
                    try:
                        message = await asyncio.wait_for(websocket.receive_text(), timeout=20.0)
                    except asyncio.TimeoutError:
                        bridge.auth.touch(session_id)
                        await bridge._broadcaster.send_one(
                            websocket, {"type": "heartbeat", "ts": time.time()}
                        )
                        continue
                    if message == "ping":
                        bridge.auth.touch(session_id)
                        await bridge._broadcaster.send_one(websocket, {"type": "pong"})
            except (WebSocketDisconnect, RuntimeError, OSError):
                pass
            finally:
                bridge._broadcaster.remove(websocket)
                disconnected = bridge.auth.mark_disconnected(session_id)
                bridge._notify_state()
                bridge._publish_peers()
                if disconnected is not None:
                    logger.info("Mobile device disconnected: %s", disconnected.get("device_name"))

        return app
