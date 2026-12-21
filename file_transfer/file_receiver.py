from __future__ import annotations

import time
import socket
from pathlib import Path
from typing import Callable

from encryption.crypto_manager import CryptoManager
from file_transfer.transfer_manager import TransferStatus, TransferTask
from networking.protocol import MsgType, ProtocolError, recv_json, recv_raw, send_json


def _update_progress(task: TransferTask, start_time: float) -> None:
    elapsed = max(0.001, time.monotonic() - start_time)
    task.speed_bps = task.bytes_done / elapsed
    remaining = max(0, task.total_size - task.bytes_done)
    task.eta_sec = remaining / task.speed_bps if task.speed_bps > 0 else float("inf")


def receive_file_worker(
    task: TransferTask,
    sock: socket.socket,
    file_meta: dict,
    crypto: CryptoManager,
    on_progress: Callable[[], None],
) -> None:
    start_time = time.monotonic()
    expected_size = int(file_meta.get("total_size", task.total_size) or 0)
    if expected_size < 0:
        raise ProtocolError("Invalid file size in metadata")
    task.total_size = expected_size

    # Optional per-file password gate (metadata contains hash only; sender must know password).
    # Current UI does not prompt for a password; reject protected transfers clearly.
    if file_meta.get("protected"):
        expected_hash = str(file_meta.get("password_hash") or "")
        provided = task.password or ""
        if not expected_hash or not CryptoManager.verify_password(provided, expected_hash):
            task.status = TransferStatus.REJECTED
            task.error_message = "File is password-protected; password required or incorrect"
            try:
                send_json(sock, {"type": MsgType.FILE_COMPLETE_FAIL.value, "reason": "password_required"})
            except Exception:
                pass
            on_progress()
            return

    dest = Path(task.local_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + ".part")

    try:
        fh = open(tmp, "wb")
        try:
            while True:
                if task.cancel_event.is_set():
                    task.status = TransferStatus.CANCELLED
                    task.error_message = "Cancelled by user"
                    try:
                        send_json(sock, {"type": MsgType.TRANSFER_CANCEL.value, "reason": "cancelled"})
                    except Exception:
                        pass
                    return

                # Cooperative pause: don't read from socket while paused (backpressure).
                if not task.pause_event.is_set():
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

                header = recv_json(sock)
                msg_type = header.get("type")

                if msg_type == MsgType.FILE_CHUNK_HEADER.value:
                    length = int(header.get("length", 0))
                    if length < 0:
                        raise ProtocolError("Invalid chunk length")
                    # Basic sanity limit: chunk should not be wildly larger than declared total.
                    max_reasonable = max(64 * 1024 * 1024, expected_size + 1024 * 1024)
                    if length > max_reasonable:
                        raise ProtocolError("Chunk length exceeds allowed size")
                    data = recv_raw(sock)
                    if len(data) != length:
                        raise ProtocolError("Chunk length mismatch")
                    fh.write(data)
                    task.bytes_done += len(data)
                    if expected_size and task.bytes_done > expected_size:
                        raise ProtocolError("Received more bytes than declared file size")
                    _update_progress(task, start_time)
                    send_json(sock, {"type": MsgType.FILE_CHUNK_ACK.value})
                    on_progress()

                elif msg_type == MsgType.FILE_END.value:
                    fh.flush()
                    if expected_size and task.bytes_done != expected_size:
                        task.status = TransferStatus.FAILED
                        task.error_message = f"Size mismatch: expected {expected_size}, got {task.bytes_done}"
                        try:
                            send_json(sock, {"type": MsgType.FILE_COMPLETE_FAIL.value, "reason": "size_mismatch"})
                        except Exception:
                            pass
                        on_progress()
                        return
                    # Close file before replace (Windows cannot replace an open file).
                    fh.close()
                    os_replace(tmp, dest)
                    task.status = TransferStatus.COMPLETED
                    _update_progress(task, start_time)
                    send_json(sock, {"type": MsgType.FILE_COMPLETE_OK.value})
                    on_progress()
                    return

                elif msg_type == MsgType.TRANSFER_CANCEL.value:
                    task.status = TransferStatus.CANCELLED
                    task.error_message = header.get("reason", "Cancelled by peer")
                    on_progress()
                    return

                else:
                    raise ProtocolError(f"Unexpected message type during receive: {msg_type}")
        finally:
            try:
                if not fh.closed:
                    fh.close()
            except Exception:
                pass
    except (OSError, ProtocolError, TimeoutError) as exc:
        if task.cancel_event.is_set():
            task.status = TransferStatus.CANCELLED
            task.error_message = "Cancelled"
        elif task.status not in (TransferStatus.FAILED, TransferStatus.REJECTED, TransferStatus.CANCELLED):
            task.status = TransferStatus.FAILED
            task.error_message = str(exc)
        raise
    finally:
        # Clean up partial file on failure/cancel/reject.
        if task.status != TransferStatus.COMPLETED:
            try:
                if tmp.exists():
                    tmp.unlink()
            except OSError:
                pass


def os_replace(src: Path, dst: Path) -> None:
    # os.replace is atomic on same volume; imported locally to keep module small.
    import os
    os.replace(str(src), str(dst))
