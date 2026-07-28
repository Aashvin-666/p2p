"""
protocol.py
-----------
Defines the ConnectShare wire protocol used over TCP:

  * A 4-byte big-endian length prefix precedes every JSON control
    message, so recv() calls know exactly how many bytes to read
    regardless of TCP segmentation (there is no message-boundary
    concept in a raw TCP stream otherwise).
  * File chunk *payloads* are sent as raw bytes immediately following
    their JSON header (which itself declares the payload length), using
    the same length-prefix trick so binary data is never accidentally
    parsed as JSON.

Every connection starts with a single HELLO message so the receiving
side knows whether the socket will be used for chat or for a file
transfer, and to authenticate the peer via the shared network password.
"""

from __future__ import annotations

import json
import socket
import struct
from enum import Enum
from typing import Any, Dict


class MsgType(str, Enum):
    HELLO = "HELLO"                 # first message on any connection - purpose + auth
    HELLO_OK = "HELLO_OK"           # ack of HELLO (auth accepted)
    HELLO_REJECT = "HELLO_REJECT"   # auth failed / password mismatch

    CHAT = "CHAT"
    TYPING = "TYPING"

    FILE_OFFER = "FILE_OFFER"
    FILE_OFFER_RESPONSE = "FILE_OFFER_RESPONSE"
    FILE_CHUNK_HEADER = "FILE_CHUNK_HEADER"
    FILE_CHUNK_ACK = "FILE_CHUNK_ACK"
    FILE_CHUNK_NACK = "FILE_CHUNK_NACK"
    FILE_END = "FILE_END"
    FILE_COMPLETE_OK = "FILE_COMPLETE_OK"
    FILE_COMPLETE_FAIL = "FILE_COMPLETE_FAIL"

    TRANSFER_PAUSE = "TRANSFER_PAUSE"
    TRANSFER_RESUME = "TRANSFER_RESUME"
    TRANSFER_CANCEL = "TRANSFER_CANCEL"


class ProtocolError(Exception):
    """Raised when a connection sends malformed or unexpected data."""


_LEN_STRUCT = struct.Struct(">I")  # 4-byte unsigned big-endian length prefix


def send_json(sock: socket.socket, payload: Dict[str, Any]) -> None:
    """Send a JSON-serializable dict with a length prefix."""
    data = json.dumps(payload).encode("utf-8")
    sock.sendall(_LEN_STRUCT.pack(len(data)) + data)


def recv_exact(sock: socket.socket, num_bytes: int) -> bytes:
    """Read exactly num_bytes from sock or raise ProtocolError on EOF."""
    chunks = bytearray()
    remaining = num_bytes
    while remaining > 0:
        chunk = sock.recv(min(65536, remaining))
        if not chunk:
            raise ProtocolError("Connection closed while reading data")
        chunks.extend(chunk)
        remaining -= len(chunk)
    return bytes(chunks)


def recv_json(sock: socket.socket) -> Dict[str, Any]:
    """Read one length-prefixed JSON message."""
    header = recv_exact(sock, _LEN_STRUCT.size)
    (length,) = _LEN_STRUCT.unpack(header)
    raw = recv_exact(sock, length)
    try:
        return json.loads(raw.decode("utf-8"))
    except json.JSONDecodeError as exc:
        raise ProtocolError(f"Invalid JSON payload: {exc}") from exc


def send_raw(sock: socket.socket, data: bytes) -> None:
    """Send a raw byte payload with a length prefix (used for file chunks)."""
    sock.sendall(_LEN_STRUCT.pack(len(data)) + data)


def recv_raw(sock: socket.socket) -> bytes:
    header = recv_exact(sock, _LEN_STRUCT.size)
    (length,) = _LEN_STRUCT.unpack(header)
    return recv_exact(sock, length)