from __future__ import annotations

import time
import socket
from typing import Callable

from file_transfer.transfer_manager import TransferTask
from networking.protocol import MsgType, ProtocolError, recv_json, recv_raw, send_json, send_raw


def _update_progress(task: TransferTask, start_time: float) -> None:
    elapsed = max(0.001, time.monotonic() - start_time)
    task.speed_bps = task.bytes_done / elapsed
    remaining = task.total_size - task.bytes_done
    task.eta_sec = remaining / task.speed_bps if task.speed_bps > 0 else float("inf")


def send_file_worker(task: TransferTask, sock: socket.socket, chunk_size: int, on_progress: Callable[[], None]) -> None:
    start_time = time.monotonic()
    with open(task.local_path, "rb") as fh:
        while True:
            if task.cancel_event.is_set():
                raise RuntimeError("Transfer cancelled")
            if not task.pause_event.wait(timeout=0.1):
                continue

            chunk = fh.read(chunk_size)
            if not chunk:
                break

            send_json(sock, {"type": MsgType.FILE_CHUNK_HEADER.value, "length": len(chunk)})
            send_raw(sock, chunk)
            response = recv_json(sock)
            if response.get("type") != MsgType.FILE_CHUNK_ACK.value:
                raise ProtocolError("Failed to receive chunk ACK")

            task.bytes_done += len(chunk)
            _update_progress(task, start_time)
            on_progress()

    send_json(sock, {"type": MsgType.FILE_END.value})
    response = recv_json(sock)
    if response.get("type") != MsgType.FILE_COMPLETE_OK.value:
        raise ProtocolError("Transfer did not complete successfully")
