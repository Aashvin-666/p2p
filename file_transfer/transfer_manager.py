"""
transfer_manager.py
--------------------
Central coordinator for all file transfers (outgoing and incoming).
Owns the list of TransferTask objects, exposes pause/resume/cancel
controls, enforces a max-concurrency limit via a semaphore, and is the
single place the GUI talks to for anything transfer-related.

The actual byte-pushing/pulling logic lives in file_sender.py and
file_receiver.py; this module wires those functions to sockets opened
via networking.peer_client / networking.peer_server.
"""

from __future__ import annotations

import logging
import socket
import threading
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, Optional

from discovery.peer_discovery import PeerInfo
from encryption.crypto_manager import CryptoManager
from networking import peer_client
from utils.logger import HistoryStore

logger = logging.getLogger("ConnectShare.Transfer")

OnEvent = Callable[[str, dict], None]
GetPeerInfo = Callable[[str], Optional[PeerInfo]]


class TransferStatus:
    QUEUED = "queued"
    ACTIVE = "active"
    PAUSED = "paused"
    COMPLETED = "completed"
    CANCELLED = "cancelled"
    FAILED = "failed"
    REJECTED = "rejected"


@dataclass
class TransferTask:
    """Mutable state for a single file transfer, shared between the
    manager, the GUI, and the sender/receiver worker thread."""

    task_id: str
    direction: str          # "send" | "recv"
    peer_id: str
    peer_name: str
    file_name: str
    local_path: Path        # source file (send) or destination file (recv)
    total_size: int
    relative_path: str = ""
    bytes_done: int = 0
    speed_bps: float = 0.0
    eta_sec: float = 0.0
    status: str = TransferStatus.QUEUED
    error_message: str = ""
    password: Optional[str] = None
    created_at: float = field(default_factory=lambda: __import__("time").time())

    pause_event: threading.Event = field(default_factory=threading.Event)
    cancel_event: threading.Event = field(default_factory=threading.Event)

    def __post_init__(self) -> None:
        self.pause_event.set()  # set == "not paused" (sender/receiver .wait() on this)

    @property
    def percent(self) -> float:
        if self.total_size <= 0:
            return 0.0
        return min(100.0, (self.bytes_done / self.total_size) * 100.0)

    def to_dict(self) -> dict:
        return {
            "task_id": self.task_id,
            "direction": self.direction,
            "peer_id": self.peer_id,
            "peer_name": self.peer_name,
            "file_name": self.file_name,
            "total_size": self.total_size,
            "bytes_done": self.bytes_done,
            "percent": self.percent,
            "speed_bps": self.speed_bps,
            "eta_sec": self.eta_sec,
            "status": self.status,
            "error_message": self.error_message,
            "created_at": self.created_at,
        }


class TransferManager:
    def __init__(
        self,
        device_id: str,
        username: str,
        device_name: str,
        crypto: CryptoManager,
        get_peer_info: GetPeerInfo,
        download_folder: Path,
        chunk_size: int,
        max_concurrent: int,
        history: HistoryStore,
        on_event: OnEvent,
    ) -> None:
        self._device_id = device_id
        self._username = username
        self._device_name = device_name
        self._crypto = crypto
        self._get_peer_info = get_peer_info
        self._download_folder = download_folder
        self._chunk_size = chunk_size
        self._history = history
        self._on_event = on_event

        self._tasks: Dict[str, TransferTask] = {}
        self._lock = threading.RLock()
        self._concurrency = threading.Semaphore(max_concurrent)

    # ------------------------------------------------------------------ #
    # Outgoing transfers
    # ------------------------------------------------------------------ #
    def send_file(self, peer_id: str, file_path: Path, password: Optional[str] = None,
                   relative_path: str = "") -> str:
        peer = self._get_peer_info(peer_id)
        if peer is None:
            self._on_event("error", {"message": "Peer is offline or unknown"})
            return ""

        try:
            size = file_path.stat().st_size
        except OSError as exc:
            self._on_event("error", {"message": f"Cannot read file: {exc}"})
            return ""

        task = TransferTask(
            task_id=str(uuid.uuid4()),
            direction="send",
            peer_id=peer_id,
            peer_name=peer.username,
            file_name=file_path.name,
            local_path=file_path,
            total_size=size,
            relative_path=relative_path or file_path.name,
            password=password,
        )
        self._register(task)

        t = threading.Thread(target=self._run_send, args=(task, peer), name=f"Send-{task.task_id[:8]}", daemon=True)
        t.start()
        return task.task_id

    def send_folder(self, peer_id: str, folder_path: Path, password: Optional[str] = None) -> list:
        """Recursively queue every file within folder_path, preserving structure."""
        task_ids = []
        for path in sorted(folder_path.rglob("*")):
            if path.is_file():
                rel = str(path.relative_to(folder_path.parent))
                task_ids.append(self.send_file(peer_id, path, password=password, relative_path=rel))
        return task_ids

    def _run_send(self, task: TransferTask, peer: PeerInfo) -> None:
        from file_transfer.file_sender import send_file_worker  # local import avoids cycle

        sock = None
        with self._concurrency:
            if task.cancel_event.is_set():
                task.status = TransferStatus.CANCELLED
                task.error_message = "Cancelled before start"
                self._emit(task, final=True)
                return
            task.status = TransferStatus.ACTIVE
            self._emit(task)
            try:
                sock = peer_client.open_connection(
                    ip=peer.ip,
                    port=peer.tcp_port,
                    purpose="file",
                    device_id=self._device_id,
                    username=self._username,
                    device_name=self._device_name,
                    crypto=self._crypto,
                    file_meta=self._build_offer_meta(task),
                )
            except (ConnectionError, OSError, TimeoutError) as exc:
                task.status = TransferStatus.FAILED
                task.error_message = str(exc)
                self._emit(task, final=True)
                return

            try:
                send_file_worker(task, sock, self._chunk_size, on_progress=lambda: self._emit(task))
                if task.status not in (TransferStatus.FAILED, TransferStatus.CANCELLED, TransferStatus.REJECTED):
                    task.status = TransferStatus.COMPLETED
            except Exception as exc:
                logger.exception("Send failed for task %s", task.task_id)
                if task.cancel_event.is_set():
                    task.status = TransferStatus.CANCELLED
                    task.error_message = "Cancelled"
                else:
                    task.status = TransferStatus.FAILED
                    task.error_message = str(exc) or "Unexpected error during send"
            finally:
                if sock is not None:
                    try:
                        sock.close()
                    except OSError:
                        pass
                self._emit(task, final=True)

    def _build_offer_meta(self, task: TransferTask) -> dict:
        meta = {
            "file_name": task.file_name,
            "relative_path": task.relative_path,
            "total_size": task.total_size,
            "chunk_size": self._chunk_size,
            "protected": bool(task.password),
        }
        if task.password:
            # NOTE: per-file password protection is not negotiated in UI yet.
            meta["password_hash"] = CryptoManager.hash_password(task.password)
        return meta

    # ------------------------------------------------------------------ #
    # Incoming transfers (invoked from PeerServer via App wiring)
    # ------------------------------------------------------------------ #
    def _safe_destination(self, relative_path: str, file_name: str) -> Path:
        base = self._download_folder.resolve()
        rel = Path(relative_path or file_name)
        # Normalize and prevent path traversal / absolute paths.
        parts = []
        for part in rel.parts:
            if part in ("", "."):
                continue
            if part == "..":
                continue
            # Drop drive/root markers from weird inputs.
            if ":" in part or part in ("\\", "/"):
                continue
            parts.append(part)
        safe_rel = Path(*parts) if parts else Path(Path(file_name).name or "received_file")
        if rel.is_absolute():
            safe_rel = Path(safe_rel.name)
        dest = (base / safe_rel).resolve()
        try:
            dest.relative_to(base)
        except ValueError:
            dest = (base / safe_rel.name).resolve()
        return dest

    def handle_incoming_offer(self, peer_id: str, username: str, file_meta: dict, sock: socket.socket) -> None:
        from file_transfer.file_receiver import receive_file_worker  # local import avoids cycle

        file_name = str(file_meta.get("file_name") or "unnamed")
        rel_path = str(file_meta.get("relative_path") or file_name)
        try:
            total_size = int(file_meta.get("total_size", 0))
        except (TypeError, ValueError):
            total_size = 0
        if total_size < 0:
            total_size = 0

        dest_path = self._safe_destination(rel_path, file_name)
        try:
            dest_path.parent.mkdir(parents=True, exist_ok=True)
        except OSError:
            dest_path = (self._download_folder / Path(file_name).name).resolve()
            dest_path.parent.mkdir(parents=True, exist_ok=True)

        task = TransferTask(
            task_id=str(uuid.uuid4()),
            direction="recv",
            peer_id=peer_id,
            peer_name=username,
            file_name=file_name,
            local_path=dest_path,
            total_size=total_size,
            relative_path=rel_path,
        )
        self._register(task)
        task.status = TransferStatus.ACTIVE
        self._emit(task)

        try:
            receive_file_worker(task, sock, file_meta, self._crypto,
                                 on_progress=lambda: self._emit(task))
            if task.status not in (TransferStatus.FAILED, TransferStatus.CANCELLED, TransferStatus.REJECTED):
                task.status = TransferStatus.COMPLETED
        except Exception as exc:
            logger.exception("Receive failed for task %s", task.task_id)
            if task.cancel_event.is_set():
                task.status = TransferStatus.CANCELLED
                task.error_message = "Cancelled"
            else:
                task.status = TransferStatus.FAILED
                task.error_message = str(exc) or "Unexpected error during receive"
        finally:
            try:
                sock.close()
            except OSError:
                pass
            self._emit(task, final=True)

    # ------------------------------------------------------------------ #
    # Controls
    # ------------------------------------------------------------------ #
    def pause(self, task_id: str) -> None:
        task = self._tasks.get(task_id)
        if task and task.status == TransferStatus.ACTIVE:
            task.pause_event.clear()
            task.status = TransferStatus.PAUSED
            self._emit(task)

    def resume(self, task_id: str) -> None:
        task = self._tasks.get(task_id)
        if task and task.status == TransferStatus.PAUSED:
            task.status = TransferStatus.ACTIVE
            task.pause_event.set()
            self._emit(task)

    def cancel(self, task_id: str) -> None:
        task = self._tasks.get(task_id)
        if task:
            task.cancel_event.set()
            task.pause_event.set()  # unblock if paused so it can observe cancellation
            self._emit(task)

    def get_task(self, task_id: str) -> Optional[TransferTask]:
        return self._tasks.get(task_id)

    def get_all_tasks(self) -> Dict[str, TransferTask]:
        with self._lock:
            return dict(self._tasks)

    def shutdown(self) -> None:
        # Best-effort cancellation of active tasks.
        with self._lock:
            tasks = list(self._tasks.values())
        for task in tasks:
            if task.status in (TransferStatus.ACTIVE, TransferStatus.PAUSED, TransferStatus.QUEUED):
                task.cancel_event.set()
                task.pause_event.set()

    # ------------------------------------------------------------------ #
    def _register(self, task: TransferTask) -> None:
        with self._lock:
            self._tasks[task.task_id] = task
        self._emit(task)

    def _emit(self, task: TransferTask, final: bool = False) -> None:
        self._on_event("transfer_update", task.to_dict())
        if final and task.status in (TransferStatus.COMPLETED, TransferStatus.FAILED,
                                      TransferStatus.CANCELLED, TransferStatus.REJECTED):
            try:
                self._history.append(f"transfers_{task.peer_id}", {
                    **task.to_dict(),
                    "local_path": str(task.local_path),
                })
            except Exception:
                logger.exception("Failed to persist transfer history for %s", task.task_id)
