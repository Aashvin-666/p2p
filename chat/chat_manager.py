"""
chat_manager.py
----------------
Owns all chat connections and business logic:
  * Opens/reuses a persistent TCP connection per peer for real-time
    one-to-one messaging (encrypted with CryptoManager / AES-Fernet).
  * Runs a background reader thread per connection so incoming messages
    and typing indicators are processed as soon as they arrive.
  * Persists every message to disk via HistoryStore so chat history
    survives restarts.
  * Never touches the GUI directly - all events are delivered through
    an `on_event(event_type, payload)` callback, which the GUI layer
    uses to enqueue thread-safe updates (see gui/app.py).
"""

from __future__ import annotations

import logging
import socket
import threading
from typing import Callable, Dict, Optional

from chat.message import ChatMessage
from discovery.peer_discovery import PeerInfo
from encryption.crypto_manager import CryptoManager
from networking import peer_client
from networking.protocol import MsgType, ProtocolError, recv_json, send_json
from utils.logger import HistoryStore

logger = logging.getLogger("ConnectShare.Chat")

OnEvent = Callable[[str, dict], None]
GetPeerInfo = Callable[[str], Optional[PeerInfo]]


class ChatManager:
    def __init__(
        self,
        device_id: str,
        username: str,
        device_name: str,
        crypto: CryptoManager,
        history: HistoryStore,
        get_peer_info: GetPeerInfo,
        on_event: OnEvent,
    ) -> None:
        self._device_id = device_id
        self._username = username
        self._device_name = device_name
        self._crypto = crypto
        self._history = history
        self._get_peer_info = get_peer_info
        self._on_event = on_event

        self._connections: Dict[str, socket.socket] = {}
        self._sock_to_peer: Dict[socket.socket, str] = {}
        self._send_locks: Dict[str, threading.Lock] = {}
        self._lock = threading.RLock()

    # ------------------------------------------------------------------ #
    # Outgoing
    # ------------------------------------------------------------------ #
    def send_message(self, peer_id: str, text: str) -> str:
        """Queue chat sending on a background thread so UI stays responsive.

        Returns a local message_id immediately with status 'pending'. Delivery
        outcome is reported via on_event('chat_status', ...).
        """
        message = ChatMessage.create(peer_id, self._username, text, "outgoing", status="pending")
        self._history.append(peer_id, message.to_dict())
        self._on_event("chat_message", message.to_dict())
        worker = threading.Thread(
            target=self._send_message_worker,
            args=(peer_id, message),
            name=f"ChatSend-{peer_id}",
            daemon=True,
        )
        worker.start()
        return message.message_id

    def _send_message_worker(self, peer_id: str, message: ChatMessage) -> None:
        try:
            sock = self._get_or_open_connection(peer_id)
            if sock is None:
                raise ConnectionError(f"Could not reach peer {peer_id}")

            encrypted = self._crypto.encrypt_text(message.content)
            with self._lock:
                current = self._connections.get(peer_id)
                send_lock = self._send_locks.setdefault(peer_id, threading.Lock())
            if current is not sock:
                raise ConnectionError("Connection changed before send")
            with send_lock:
                # Re-check identity under send lock to avoid interleaving on stale sockets.
                with self._lock:
                    current2 = self._connections.get(peer_id)
                if current2 is not sock:
                    raise ConnectionError("Connection changed before send")
                send_json(sock, {
                    "type": MsgType.CHAT.value,
                    "message_id": message.message_id,
                    "sender_name": self._username,
                    "content": encrypted,
                })
        except (OSError, ProtocolError, ConnectionError, TimeoutError) as exc:
            logger.warning("Failed to send message to %s: %s", peer_id, exc)
            self._drop_connection(peer_id)
            self._mark_message_status(peer_id, message.message_id, "failed", str(exc))
            self._on_event("error", {"message": f"Failed to send message to {peer_id}: {exc}"})
            return
        except Exception as exc:
            logger.exception("Unexpected error sending message to %s", peer_id)
            self._drop_connection(peer_id)
            self._mark_message_status(peer_id, message.message_id, "failed", "unexpected error")
            self._on_event("error", {"message": f"Failed to send message: {exc}"})
            return

        self._mark_message_status(peer_id, message.message_id, "sent")

    def _mark_message_status(self, peer_id: str, message_id: str, status: str, error: str = "") -> None:
        # Update persisted history record in place (best-effort).
        try:
            records = self._history.load(peer_id)
            changed = False
            for rec in records:
                if rec.get("message_id") == message_id:
                    rec["status"] = status
                    if error:
                        rec["error"] = error
                    changed = True
                    break
            if changed:
                self._history.save(peer_id, records)
        except Exception:
            logger.exception("Failed to update chat history status for %s/%s", peer_id, message_id)
        self._on_event("chat_status", {"peer_id": peer_id, "message_id": message_id, "status": status, "error": error})

    def send_typing(self, peer_id: str) -> None:
        with self._lock:
            sock = self._connections.get(peer_id)
        if not sock:
            return  # No open conversation yet - no need to notify.
        try:
            send_json(sock, {"type": MsgType.TYPING.value, "sender_name": self._username})
        except OSError:
            pass  # Typing indicators are best-effort; ignore failures.

    def get_history(self, peer_id: str) -> list:
        return self._history.load(peer_id)

    # ------------------------------------------------------------------ #
    # Connection handling
    # ------------------------------------------------------------------ #
    def _get_or_open_connection(self, peer_id: str) -> Optional[socket.socket]:
        with self._lock:
            existing = self._connections.get(peer_id)
            if existing:
                return existing

            peer = self._get_peer_info(peer_id)
            if peer is None:
                logger.warning("Unknown peer_id %s - cannot open chat connection", peer_id)
                return None

            # Open while holding the lock to avoid duplicate connect races.
            try:
                sock = peer_client.open_connection(
                    ip=peer.ip,
                    port=peer.tcp_port,
                    purpose="chat",
                    device_id=self._device_id,
                    username=self._username,
                    device_name=self._device_name,
                    crypto=self._crypto,
                )
            except (ConnectionError, OSError, ProtocolError, TimeoutError) as exc:
                logger.warning("Could not open chat connection to %s: %s", peer_id, exc)
                return None

            # If another thread won the race, keep the existing one.
            existing = self._connections.get(peer_id)
            if existing:
                try:
                    sock.close()
                except OSError:
                    pass
                return existing
            self._connections[peer_id] = sock
            self._sock_to_peer[sock] = peer_id

        t = threading.Thread(target=self._reader_loop, args=(peer_id, sock), name=f"ChatReader-{peer_id}", daemon=True)
        t.start()
        return sock

    def handle_inbound_connection(self, peer_id: str, username: str, device_name: str, sock: socket.socket) -> None:
        """Called by PeerServer when a remote peer opens a chat connection to us."""
        replaced = None
        with self._lock:
            replaced = self._connections.get(peer_id)
            if replaced is sock:
                return
            self._connections[peer_id] = sock
            self._sock_to_peer[sock] = peer_id
            if replaced is not None:
                self._sock_to_peer.pop(replaced, None)
        if replaced is not None:
            try:
                replaced.close()
            except OSError:
                pass
        t = threading.Thread(target=self._reader_loop, args=(peer_id, sock), name=f"ChatReader-{peer_id}", daemon=True)
        t.start()
        self._on_event("peer_connected", {"peer_id": peer_id, "username": username})

    def _register_connection(self, peer_id: str, sock: socket.socket) -> None:
        # Kept for internal compatibility; callers should prefer inline locked registration.
        with self._lock:
            old = self._connections.get(peer_id)
            self._connections[peer_id] = sock
            self._sock_to_peer[sock] = peer_id
            if old is not None and old is not sock:
                self._sock_to_peer.pop(old, None)
        if old is not None and old is not sock:
            try:
                old.close()
            except OSError:
                pass
        t = threading.Thread(target=self._reader_loop, args=(peer_id, sock), name=f"ChatReader-{peer_id}", daemon=True)
        t.start()

    def _drop_connection(self, peer_id: str, sock: Optional[socket.socket] = None) -> None:
        to_close = None
        with self._lock:
            current = self._connections.get(peer_id)
            if sock is not None and current is not sock:
                # Stale reader/worker; don't tear down a newer connection.
                self._sock_to_peer.pop(sock, None)
                return
            if current is not None:
                to_close = current
                self._connections.pop(peer_id, None)
                self._sock_to_peer.pop(current, None)
                # Keep send lock object (harmless) to avoid recreating races; removal optional.
        if to_close:
            try:
                to_close.close()
            except OSError:
                pass

    def _reader_loop(self, peer_id: str, sock: socket.socket) -> None:
        while True:
            try:
                msg = recv_json(sock)
            except (ProtocolError, OSError):
                break

            msg_type = msg.get("type")
            if msg_type == MsgType.CHAT.value:
                plaintext = self._crypto.decrypt_text(msg.get("content", ""))
                if plaintext is None:
                    logger.warning("Discarding undecryptable message from %s", peer_id)
                    continue
                message = ChatMessage.create(peer_id, msg.get("sender_name", "Peer"), plaintext, "incoming", status="received")
                self._history.append(peer_id, message.to_dict())
                self._on_event("chat_message", message.to_dict())
            elif msg_type == MsgType.TYPING.value:
                self._on_event("typing", {"peer_id": peer_id})

        self._drop_connection(peer_id, sock)
        self._on_event("peer_disconnected", {"peer_id": peer_id})

    def shutdown(self) -> None:
        with self._lock:
            sockets = list(self._connections.values())
            self._connections.clear()
            self._sock_to_peer.clear()
            self._send_locks.clear()
        for sock in sockets:
            try:
                sock.close()
            except OSError:
                pass
