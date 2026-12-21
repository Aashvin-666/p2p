from __future__ import annotations

import logging
import queue
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, scrolledtext, ttk

from chat.chat_manager import ChatManager
from discovery.peer_discovery import PeerDiscovery, PeerInfo
from encryption.crypto_manager import CryptoManager
from file_transfer.transfer_manager import TransferManager
from networking.peer_server import PeerServer
from utils.logger import HistoryStore


class ConnectShareApp(tk.Tk):
    def __init__(self, base_dir: Path, config_manager, data_dir: Path | None = None, local_test: bool = False) -> None:
        super().__init__()
        self.base_dir = Path(base_dir)
        self.data_dir = Path(data_dir) if data_dir else self.base_dir
        self.config_manager = config_manager
        self.cfg = config_manager.config
        self.logger = logging.getLogger("ConnectShare.GUI")
        self._local_test = local_test

        self.title(f"ConnectShare - {self.cfg.username}")
        self.geometry("1024x640")
        self.minsize(900, 560)
        self.protocol("WM_DELETE_WINDOW", self.on_close)

        self._event_queue: queue.Queue[tuple[str, dict]] = queue.Queue()
        self._selected_peer_id: str | None = None
        self._peers: dict[str, PeerInfo] = {}
        self._transfer_tasks: dict[str, dict] = {}

        self._setup_ui()

        history_dir = self.data_dir / "history"
        self._history_store = HistoryStore(history_dir)
        self._crypto = CryptoManager(self.cfg.network_password)
        # Stable identity from config so history/selection survive restarts.
        self._device_id = self.cfg.device_id

        self._discovery = PeerDiscovery(
            device_id=self._device_id,
            username=self.cfg.username,
            device_name=self.cfg.device_name,
            tcp_port=self.cfg.tcp_port,
            discovery_port=self.cfg.discovery_port,
            broadcast_interval_sec=self.cfg.broadcast_interval_sec,
            peer_timeout_sec=self.cfg.peer_timeout_sec,
            on_update=self._enqueue_peer_update,
            local_test=self._local_test,
        )

        self._chat_manager = ChatManager(
            device_id=self._device_id,
            username=self.cfg.username,
            device_name=self.cfg.device_name,
            crypto=self._crypto,
            history=self._history_store,
            get_peer_info=self._get_peer_info,
            on_event=self._enqueue_event,
        )

        self._transfer_manager = TransferManager(
            device_id=self._device_id,
            username=self.cfg.username,
            device_name=self.cfg.device_name,
            crypto=self._crypto,
            get_peer_info=self._get_peer_info,
            download_folder=Path(self.cfg.download_folder),
            chunk_size=self.cfg.chunk_size_bytes,
            max_concurrent=self.cfg.max_concurrent_transfers,
            history=self._history_store,
            on_event=self._enqueue_event,
        )

        self._server = PeerServer(
            host="",
            port=self.cfg.tcp_port,
            device_id=self._device_id,
            crypto=self._crypto,
            on_chat_connection=self._chat_manager.handle_inbound_connection,
            on_file_connection=self._transfer_manager.handle_incoming_offer,
            on_auth_error=self._handle_auth_error,
        )

        try:
            self._server.start()
        except OSError as exc:
            self.logger.error("PeerServer failed to start: %s", exc)
            messagebox.showerror("Port error", str(exc))
            self._update_status(f"Server error: {exc}")
            raise

        self._discovery.start()
        self._refresh_peer_list()
        self._update_status(f"Listening on TCP {self.cfg.tcp_port} | Discovery UDP {self.cfg.discovery_port}")
        self.after(100, self._process_event_queue)

    def _setup_ui(self) -> None:
        self.columnconfigure(0, weight=1)
        self.columnconfigure(1, weight=2)
        self.columnconfigure(2, weight=1)
        self.rowconfigure(0, weight=1)

        left_frame = ttk.Frame(self, padding=12)
        left_frame.grid(row=0, column=0, sticky="nsew")
        left_frame.columnconfigure(0, weight=1)

        peer_label = ttk.Label(left_frame, text="Discovered peers")
        peer_label.grid(row=0, column=0, sticky="w")

        self.peer_listbox = tk.Listbox(left_frame, height=20, activestyle="none")
        self.peer_listbox.grid(row=1, column=0, sticky="nsew", pady=(8, 0))
        self.peer_listbox.bind("<<ListboxSelect>>", self._on_peer_selected)

        left_frame.rowconfigure(1, weight=1)

        middle_frame = ttk.Frame(self, padding=12)
        middle_frame.grid(row=0, column=1, sticky="nsew")
        middle_frame.columnconfigure(0, weight=1)
        middle_frame.rowconfigure(1, weight=1)

        chat_title = ttk.Label(middle_frame, text="Chat")
        chat_title.grid(row=0, column=0, sticky="w")

        self.chat_text = scrolledtext.ScrolledText(middle_frame, state="disabled", wrap="word")
        self.chat_text.grid(row=1, column=0, sticky="nsew", pady=(8, 0))

        input_frame = ttk.Frame(middle_frame)
        input_frame.grid(row=2, column=0, sticky="ew", pady=(8, 0))
        input_frame.columnconfigure(0, weight=1)

        self.message_entry = ttk.Entry(input_frame)
        self.message_entry.grid(row=0, column=0, sticky="ew")
        self.message_entry.bind("<Return>", lambda event: self._send_chat())

        send_button = ttk.Button(input_frame, text="Send", command=self._send_chat)
        send_button.grid(row=0, column=1, padx=(8, 0))

        file_button = ttk.Button(input_frame, text="Send File", command=self._send_file)
        file_button.grid(row=0, column=2, padx=(8, 0))

        right_frame = ttk.Frame(self, padding=12)
        right_frame.grid(row=0, column=2, sticky="nsew")
        right_frame.columnconfigure(0, weight=1)
        right_frame.rowconfigure(1, weight=1)

        transfer_label = ttk.Label(right_frame, text="Transfers")
        transfer_label.grid(row=0, column=0, sticky="w")

        self.transfer_text = scrolledtext.ScrolledText(right_frame, state="disabled", wrap="none", height=24)
        self.transfer_text.grid(row=1, column=0, sticky="nsew", pady=(8, 0))

        self.status_var = tk.StringVar(value="Starting...")
        status_bar = ttk.Label(self, textvariable=self.status_var, relief="sunken", anchor="w")
        status_bar.grid(row=1, column=0, columnspan=3, sticky="ew")

    def _enqueue_event(self, event_type: str, payload: dict) -> None:
        self._event_queue.put((event_type, payload))

    def _enqueue_peer_update(self, peers: dict[str, PeerInfo]) -> None:
        self._event_queue.put(("peer_update", {"peers": peers}))

    def _handle_auth_error(self, event_type: str, payload: dict) -> None:
        # Called from networking threads; marshal to Tk thread.
        self._enqueue_event("security_error", {"kind": event_type, **payload})

    def _process_event_queue(self) -> None:
        while True:
            try:
                event_type, payload = self._event_queue.get_nowait()
            except queue.Empty:
                break
            try:
                self._handle_event(event_type, payload)
            except Exception:
                self.logger.exception("Error processing event %s", event_type)
        self.after(100, self._process_event_queue)

    def _handle_event(self, event_type: str, payload: dict) -> None:
        if event_type == "peer_update":
            self._peers = payload.get("peers", {})
            self._refresh_peer_list()
            self._update_status(f"Discovered {len(self._peers)} peer(s)")
            return

        if event_type == "chat_message":
            self._display_chat_message(payload)
            return

        if event_type == "chat_status":
            self._apply_chat_status(payload)
            return

        if event_type == "typing":
            peer_id = payload.get("peer_id")
            if peer_id == self._selected_peer_id:
                self._update_status("Peer is typing...")
            return

        if event_type == "peer_connected":
            self._update_status(f"Peer connected: {payload.get('username')}")
            return

        if event_type == "peer_disconnected":
            self._update_status("Peer disconnected")
            return

        if event_type == "error":
            message = payload.get("message", "Unknown error")
            self._update_status(message)
            return

        if event_type == "security_error":
            reason = payload.get("reason", "Security/auth error")
            ip = payload.get("ip", "?")
            who = payload.get("username") or payload.get("peer_id") or "unknown peer"
            message = f"Connection rejected from {who} ({ip}): {reason}"
            self.logger.warning(message)
            self._update_status(message)
            # Non-modal-ish: show a warning but don't block unrelated UI work badly.
            messagebox.showwarning("Connection rejected", message)
            return

        if event_type == "transfer_update":
            task_data = payload
            self._transfer_tasks[task_data["task_id"]] = task_data
            self._refresh_transfer_view()
            return

    def _refresh_peer_list(self) -> None:
        self.peer_listbox.delete(0, tk.END)
        self._peer_ids = []
        for peer_id, peer in sorted(self._peers.items(), key=lambda item: item[1].username.lower()):
            if peer_id == self._device_id:
                continue
            self._peer_ids.append(peer_id)
            label = f"{peer.username} @ {peer.device_name} [{peer.status}] {peer.ip}:{peer.tcp_port}"
            self.peer_listbox.insert(tk.END, label)

        if self._selected_peer_id and self._selected_peer_id not in self._peer_ids:
            self._selected_peer_id = None
            self._clear_chat()

    def _on_peer_selected(self, event: tk.Event) -> None:
        selection = self.peer_listbox.curselection()
        if not selection:
            return
        index = selection[0]
        peer_id = self._peer_ids[index]
        self._selected_peer_id = peer_id
        self._load_chat_history(peer_id)
        peer = self._peers.get(peer_id)
        if peer:
            self._update_status(f"Selected peer: {peer.username} ({peer.status})")

    def _get_peer_info(self, peer_id: str) -> PeerInfo | None:
        peer = self._peers.get(peer_id)
        if peer and peer.peer_id == self._device_id:
            return None
        return peer

    def _load_chat_history(self, peer_id: str) -> None:
        self.chat_text.configure(state="normal")
        self.chat_text.delete("1.0", tk.END)
        history = self._chat_manager.get_history(peer_id)
        for item in history:
            self._insert_chat_line(item)
        self.chat_text.configure(state="disabled")
        self.chat_text.see(tk.END)

    def _chat_line(self, message: dict) -> str:
        status = message.get("status")
        suffix = ""
        if message.get("direction") == "outgoing" and status:
            suffix = f" [{status}]"
        return f"[{message.get('timestamp')}] {message.get('sender_name')}: {message.get('content')}{suffix}\n"

    def _insert_chat_line(self, message: dict) -> None:
        self.chat_text.insert(tk.END, self._chat_line(message))

    def _display_chat_message(self, message: dict) -> None:
        peer_id = message.get("peer_id")
        if peer_id != self._selected_peer_id:
            return
        self.chat_text.configure(state="normal")
        self._insert_chat_line(message)
        self.chat_text.configure(state="disabled")
        self.chat_text.see(tk.END)

    def _apply_chat_status(self, payload: dict) -> None:
        peer_id = payload.get("peer_id")
        if peer_id != self._selected_peer_id:
            return
        # Simplest safe approach: reload selected conversation from persisted history.
        self._load_chat_history(peer_id)
        status = payload.get("status")
        if status == "failed":
            err = payload.get("error") or "delivery failed"
            self._update_status(f"Message failed: {err}")

    def _clear_chat(self) -> None:
        self.chat_text.configure(state="normal")
        self.chat_text.delete("1.0", tk.END)
        self.chat_text.configure(state="disabled")

    def _send_chat(self) -> None:
        if not self._selected_peer_id:
            messagebox.showwarning("No peer selected", "Please select a peer before sending a message.")
            return
        text = self.message_entry.get().strip()
        if not text:
            return
        self.message_entry.delete(0, tk.END)
        self._chat_manager.send_message(self._selected_peer_id, text)

    def _send_file(self) -> None:
        if not self._selected_peer_id:
            messagebox.showwarning("No peer selected", "Please select a peer before sending a file.")
            return
        path = filedialog.askopenfilename(title="Select file to send")
        if not path:
            return
        self._transfer_manager.send_file(self._selected_peer_id, Path(path))

    def _refresh_transfer_view(self) -> None:
        self.transfer_text.configure(state="normal")
        self.transfer_text.delete("1.0", tk.END)
        for task in sorted(self._transfer_tasks.values(), key=lambda item: item.get("created_at", item["task_id"])):
            line = (
                f"{task['direction']} | {task['peer_name']} | {task['file_name']} | {task['status']} | "
                f"{task['percent']:.1f}% ({task['bytes_done']}/{task['total_size']})\n"
            )
            if task.get("error_message"):
                line = line.rstrip() + f" | {task['error_message']}\n"
            self.transfer_text.insert(tk.END, line)
        self.transfer_text.configure(state="disabled")
        self.transfer_text.see(tk.END)

    def _update_status(self, text: str) -> None:
        self.status_var.set(text)

    def on_close(self) -> None:
        self._update_status("Shutting down...")
        try:
            self._discovery.stop()
        except Exception:
            self.logger.exception("Error stopping discovery")
        try:
            self._server.stop()
        except Exception:
            self.logger.exception("Error stopping server")
        try:
            self._chat_manager.shutdown()
        except Exception:
            self.logger.exception("Error shutting down chat")
        try:
            self._transfer_manager.shutdown()
        except Exception:
            self.logger.exception("Error shutting down transfers")
        self.destroy()
