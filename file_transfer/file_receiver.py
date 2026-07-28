from __future__ import annotations

import time
import socket
from pathlib import Path
from typing import Callable

from encryption.crypto_manager import CryptoManager
from file_transfer.transfer_manager import TransferTask
from networking.protocol import MsgType, ProtocolError, recv_json, recv_raw, send_json


def _update_progress(task: TransferTask, start_time: float) -> None:
    elapsed = max(0.001, time.monotonic() - start_time)
    task.speed_bps = task.bytes_done / elapsed
    remaining = task.total_size - task.bytes_done
    task.eta_sec = remaining / task.speed_bps if task.speed_bps > 0 else float("inf")


def receive_file_worker(
    task: TransferTask,
    sock: socket.socket,
    file_meta: dict,
    crypto: CryptoManager,
    on_progress: Callable[[], None],
) -> None:
    start_time = time.monotonic()
    with open(task.local_path, "wb") as fh:
        while True:
            if task.cancel_event.is_set():
                raise RuntimeError("Transfer cancelled")

            header = recv_json(sock)
            msg_type = header.get("type")
            if msg_type == MsgType.FILE_CHUNK_HEADER.value:
                length = int(header.get("length", 0))
                data = recv_raw(sock)
                fh.write(data)
                task.bytes_done += len(data)
                _update_progress(task, start_time)
                send_json(sock, {"type": MsgType.FILE_CHUNK_ACK.value})
                on_progress()
            elif msg_type == MsgType.FILE_END.value:
                send_json(sock, {"type": MsgType.FILE_COMPLETE_OK.value})
                break
            else:
                raise ProtocolError(f"Unexpected message type during receive: {msg_type}")
