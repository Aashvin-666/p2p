"""
peer_client.py
---------------
Helper for the *outbound* side of a P2P connection - i.e. this device
acting as a client dialing another peer's PeerServer. Used both to open
a long-lived chat connection and to open a fresh connection for each
file transfer.
"""

from __future__ import annotations

import logging
import socket
from typing import Any, Dict, Optional

from encryption.crypto_manager import CryptoManager
from networking.protocol import MsgType, ProtocolError, recv_json, send_json

logger = logging.getLogger("ConnectShare.PeerClient")

CONNECT_TIMEOUT_SEC = 5.0


def open_connection(
    ip: str,
    port: int,
    purpose: str,
    device_id: str,
    username: str,
    device_name: str,
    crypto: CryptoManager,
    file_meta: Optional[Dict[str, Any]] = None,
    timeout: float = CONNECT_TIMEOUT_SEC,
) -> socket.socket:
    """
    Dial a peer, perform the HELLO/auth handshake, and return the
    connected & authenticated socket ready for use.

    Raises ConnectionError / ProtocolError on any failure so callers
    can surface a clean error to the GUI.
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((ip, port))
    except OSError as exc:
        sock.close()
        raise ConnectionError(f"Could not connect to {ip}:{port} - {exc}") from exc

    hello = {
        "type": MsgType.HELLO.value,
        "purpose": purpose,
        "peer_id": device_id,
        "username": username,
        "device_name": device_name,
        "auth_token": crypto.make_auth_token(),
    }
    if file_meta:
        hello["file_meta"] = file_meta

    try:
        send_json(sock, hello)
        response = recv_json(sock)
    except (ProtocolError, OSError, TimeoutError) as exc:
        sock.close()
        raise ConnectionError(f"Handshake failed with {ip}:{port} - {exc}") from exc

    if response.get("type") != MsgType.HELLO_OK.value:
        reason = response.get("reason", "rejected")
        sock.close()
        # Make common auth failure explicit for UI/logs.
        if reason == "auth_failed":
            raise ConnectionError(f"Peer {ip}:{port} rejected connection: wrong network password")
        raise ConnectionError(f"Peer {ip}:{port} rejected connection: {reason}")

    sock.settimeout(None)  # switch to blocking mode for the session
    logger.info("Connected to peer %s:%d for purpose=%s", ip, port, purpose)
    return sock