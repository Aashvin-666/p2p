from __future__ import annotations

import time
import socket
from typing import Callable

from file_transfer.transfer_manager import TransferStatus, TransferTask
from networking.protocol import MsgType, ProtocolError, recv_json, recv_raw, send_json, send_raw


def _update_progress(task: TransferTask, start_time: float) -> None:
    elapsed = max(0.001, time.monotonic() - start_time)
    task.speed_bps = task.bytes_done / elapsed
    remaining = max(0, task.total_size - task.bytes_done)
    task.eta_sec = remaining / task.speed_bps if task.speed_bps > 0 else float("inf")


def send_file_worker(task: TransferTask, sock: socket.socket, chunk_size: int, on_progress: Callable[[], None]) -> None:
    start_time = time.monotonic()
    try:
        with open(task.local_path, "rb") as fh:
            while True:
                if task.cancel_event.is_set():
                    task.status = TransferStatus.CANCELLED
                    task.error_message = "Cancelled by user"
                    try:
                        send_json(sock, {"type": MsgType.TRANSFER_CANCEL.value, "reason": "cancelled"})
                    except Exception:
                        pass
                    return
                if not task.pause_event.is_set():
                    # Pause is cooperative: stop reading/sending until resumed/cancelled.
                    task.status = TransferStatus.PAUSED
                    on_progress()
                    while not task.pause_event.wait(timeout=0.2):
                        if task.cancel_event.is_set():
                            task.status = TransferStatus.CANCELLED
                            task.error_message = "Cancelled by user"
                            try:
                                send_json(sock, {"type": MsgType.TRANSFER_CANCEL.value, "reason": "cancelled"})
                            except Exception:
                                pass
                            return
                    if task.cancel_event.is_set():
                        continue
                    task.status = TransferStatus.ACTIVE
                    on_progress()

                chunk = fh.read(chunk_size)
                if not chunk:
                    break

                send_json(sock, {"type": MsgType.FILE_CHUNK_HEADER.value, "length": len(chunk)})
                send_raw(sock, chunk)
                response = recv_json(sock)
                rtype = response.get("type")
                if rtype == MsgType.TRANSFER_CANCEL.value:
                    task.status = TransferStatus.CANCELLED
                    task.error_message = response.get("reason", "Cancelled by peer")
                    return
                if rtype != MsgType.FILE_CHUNK_ACK.value:
                    raise ProtocolError(f"Unexpected response during send: {rtype}")

                task.bytes_done += len(chunk)
                _update_progress(task, start_time)
                on_progress()

        if task.cancel_event.is_set():
            task.status = TransferStatus.CANCELLED
            task.error_message = "Cancelled by user"
            return

        send_json(sock, {"type": MsgType.FILE_END.value})
        response = recv_json(sock)
        rtype = response.get("type")
        if rtype == MsgType.TRANSFER_CANCEL.value:
            task.status = TransferStatus.CANCELLED
            task.error_message = response.get("reason", "Cancelled by peer")
            return
        if rtype != MsgType.FILE_COMPLETE_OK.value:
            reason = response.get("reason", "unknown")
            raise ProtocolError(f"Transfer did not complete successfully: {reason}")
        task.status = TransferStatus.COMPLETED
        _update_progress(task, start_time)
        on_progress()
    except (OSError, ProtocolError, TimeoutError) as exc:
        if task.cancel_event.is_set():
            task.status = TransferStatus.CANCELLED
            task.error_message = "Cancelled"
        else:
            task.status = TransferStatus.FAILED
            task.error_message = str(exc)
        raise
