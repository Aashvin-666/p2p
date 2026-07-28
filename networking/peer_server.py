"""
peer_server.py
---------------
Every ConnectShare instance runs a PeerServer, making it act as a
"server" from the point of view of other peers (true P2P - there is no
central coordinating server, only symmetric peers that each listen and
each dial out).

Connection handshake:
    1. Client connects and sends a HELLO JSON message:
       {type: HELLO, purpose: "chat" | "file", peer_id, username,
        device_name, auth_token, [file_meta]}
    2. Server verifies auth_token via CryptoManager (shared network
       password). On failure -> HELLO_REJECT and the socket is closed
       (this is the "prevent unauthorized devices" control).
    3. On success -> HELLO_OK, then the connection is handed off:
         - purpose "chat"  -> ChatManager, kept open for the session.
         - purpose "file"  -> TransferManager, used for exactly one
           file transfer then closed.

PeerServer itself has no knowledge of chat/file business logic; it is
wired up with callback functions (dependency inversion) so networking
stays decoupled from chat/file_transfer modules.
"""

from __future__ import annotations

import logging
import socket
import threading
from typing import Callable, Dict, Any

from encryption.crypto_manager import CryptoManager
from networking.protocol import MsgType, ProtocolError, recv_json, send_json

logger = logging.getLogger("ConnectShare.PeerServer")

# Callback signatures:
#   on_chat_connection(peer_id, username, device_name, sock)
#   on_file_connection(peer_id, username, file_meta, sock)
OnChatConnection = Callable[[str, str, str, socket.socket], None]
OnFileConnection = Callable[[str, str, Dict[str, Any], socket.socket], None]


class PeerServer:
    """Listens for inbound TCP connections from other ConnectShare peers."""

    def __init__(
        self,
        host: str,
        port: int,
        device_id: str,
        crypto: CryptoManager,
        on_chat_connection: OnChatConnection,
        on_file_connection: OnFileConnection,
    ) -> None:
        self._host = host
        self._port = port
        self._device_id = device_id
        self._crypto = crypto
        self._on_chat_connection = on_chat_connection
        self._on_file_connection = on_file_connection

        self._server_sock: socket.socket | None = None
        self._stop_event = threading.Event()
        self._accept_thread: threading.Thread | None = None

    # ------------------------------------------------------------------ #
    def start(self) -> None:
        self._server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._server_sock.bind((self._host, self._port))
        self._server_sock.listen(20)
        self._server_sock.settimeout(1.0)

        self._stop_event.clear()
        self._accept_thread = threading.Thread(target=self._accept_loop, name="PeerServerAccept", daemon=True)
        self._accept_thread.start()
        logger.info("PeerServer listening on %s:%d", self._host, self._port)

    def stop(self) -> None:
        self._stop_event.set()
        if self._server_sock:
            try:
                self._server_sock.close()
            except OSError:
                pass
        if self._accept_thread:
            self._accept_thread.join(timeout=2.0)
        logger.info("PeerServer stopped")

    # ------------------------------------------------------------------ #
    def _accept_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                client_sock, addr = self._server_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break

            t = threading.Thread(
                target=self._handle_connection, args=(client_sock, addr), name=f"Conn-{addr}", daemon=True
            )
            t.start()

    def _handle_connection(self, sock: socket.socket, addr: Any) -> None:
        try:
            hello = recv_json(sock)
        except ProtocolError as exc:
            logger.warning("Malformed HELLO from %s: %s", addr, exc)
            sock.close()
            return

        if hello.get("type") != MsgType.HELLO.value:
            logger.warning("Expected HELLO from %s, got %s", addr, hello.get("type"))
            sock.close()
            return

        auth_token = hello.get("auth_token", "")
        if not self._crypto.verify_auth_token(auth_token):
            logger.warning("Rejected unauthorized peer at %s (bad network password)", addr)
            try:
                send_json(sock, {"type": MsgType.HELLO_REJECT.value, "reason": "auth_failed"})
            finally:
                sock.close()
            return

        send_json(sock, {"type": MsgType.HELLO_OK.value})

        purpose = hello.get("purpose")
        peer_id = hello.get("peer_id", "unknown")
        username = hello.get("username", "Unknown")
        device_name = hello.get("device_name", "Unknown")

        try:
            if purpose == "chat":
                self._on_chat_connection(peer_id, username, device_name, sock)
            elif purpose == "file":
                self._on_file_connection(peer_id, username, hello.get("file_meta", {}), sock)
            else:
                logger.warning("Unknown HELLO purpose '%s' from %s", purpose, addr)
                sock.close()
        except Exception:
            logger.exception("Error handling connection from %s", addr)
            try:
                sock.close()
            except OSError:
                pass