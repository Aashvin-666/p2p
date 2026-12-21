from __future__ import annotations

import logging
import math
import os
import queue
import subprocess
import sys
import time
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox

import customtkinter as ctk
from PIL import Image, ImageDraw, ImageTk

from chat.chat_manager import ChatManager
from discovery.peer_discovery import PeerDiscovery, PeerInfo
from encryption.crypto_manager import CryptoManager
from file_transfer.transfer_manager import TransferManager, TransferStatus
from gui.components import BridgePill, MessageBubble, PeerCard, Pill, RadarWidget, StatusDot, TransferCard, build_qr_image
from gui.theme import COLORS, ui_font, mono_font
from mobile_bridge.events import EventHub
from networking.peer_server import PeerServer
from utils.helpers import get_local_ip
from utils.logger import HistoryStore

try:
    from tkinterdnd2 import DND_FILES, TkinterDnD  # type: ignore

    _DND_BASE = (ctk.CTk, TkinterDnD.DnDWrapper)
    _DND_IMPORT_OK = True
except Exception:
    DND_FILES = "DND_Files"
    TkinterDnD = None  # type: ignore
    _DND_BASE = (ctk.CTk,)
    _DND_IMPORT_OK = False


def _mono(size=11, weight="normal"):
    return mono_font(size, weight)


def _ui(size=11, weight="normal"):
    return ui_font(size, weight)


class ConnectShareApp(*_DND_BASE):
    def __init__(self, base_dir: Path, config_manager, data_dir: Path | None = None,
                 local_test: bool = False, web_enabled: bool = False, web_port: int = 8080,
                 web_host: str | None = None, web_token: str | None = None) -> None:
        ctk.set_appearance_mode("dark")
        super().__init__()

        self.base_dir = Path(base_dir)
        self.data_dir = Path(data_dir) if data_dir else self.base_dir
        self.config_manager = config_manager
        self.cfg = config_manager.config
        self.logger = logging.getLogger("ConnectShare.GUI")
        self._local_test = local_test
        self._web_enabled = bool(web_enabled)
        self._web_port = int(web_port)
        self._web_host = web_host
        self._web_token = web_token

        self._dnd_ready = False
        if _DND_IMPORT_OK and TkinterDnD is not None:
            try:
                # Required by tkinterdnd2 when mixing into Tk/CTk.
                self.TkdndVersion = TkinterDnD._require(self)
                self._dnd_ready = True
            except Exception:
                self.logger.warning("TkinterDnD unavailable; falling back to click-to-browse", exc_info=True)
                self._dnd_ready = False

        self.title("ConnectShare")
        self._configure_window()
        self._set_app_icon()
        self.configure(fg_color=COLORS["bg"])
        self.protocol("WM_DELETE_WINDOW", self.on_close)

        self._closing = False
        self._event_queue: queue.Queue[tuple[str, dict]] = queue.Queue()
        # The hub fans the exact same events out to the GUI queue and the
        # optional web bridge.  Manager callbacks stay unchanged.
        self._bridge_hub = EventHub()
        self._bridge_hub.set_gui_callback(self._enqueue_event_direct)
        self._bridge: object | None = None
        self._bridge_modal: object | None = None
        self._bridge_modal_after: object | None = None
        self._qr_image: object | None = None
        self._selected_peer_id: str | None = None
        self._peers: dict[str, PeerInfo] = {}
        self._transfer_tasks: dict[str, dict] = {}
        self._transfer_last_ui: dict[str, float] = {}
        self._peer_filter = ""
        self._toast_after_id = None
        self._radar = None
        self._right_panel_visible = True

        self._build_ui()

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
            self._show_startup_error(str(exc))
            self._set_status(f"Server error: {exc}", tone="error")
            raise

        self._discovery.start()
        if self._radar:
            self._radar.start()
        self._refresh_peer_list()
        self._set_status(f"Online • TCP {self.cfg.tcp_port} • UDP {self.cfg.discovery_port}", tone="ok")
        self._safe_after(100, self._process_event_queue)
        if self._web_enabled:
            # Opt-in failure must never take down the desktop app.
            self._safe_after(0, self._start_bridge)

    # ------------------------------------------------------------------
    # Window / icon
    # ------------------------------------------------------------------
    def _configure_window(self):
        sw = max(1024, int(self.winfo_screenwidth()))
        sh = max(700, int(self.winfo_screenheight()))
        w = min(1220, int(sw * 0.9))
        h = min(760, int(sh * 0.88))
        x = max(0, (sw - w) // 2)
        y = max(0, (sh - h) // 2)
        self.geometry(f"{w}x{h}+{x}+{y}")
        self.minsize(960, 600)
        self.grid_rowconfigure(1, weight=1)
        self.grid_columnconfigure(0, weight=1)

    def _set_app_icon(self):
        try:
            img = self._create_logo_image(64)
            self._icon_image = ImageTk.PhotoImage(img)  # keep reference
            self.wm_iconphoto(True, self._icon_image)
        except Exception:
            # Icon is cosmetic; never block startup.
            self._icon_image = None

    def _create_logo_image(self, size: int = 64) -> Image.Image:
        img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
        d = ImageDraw.Draw(img)
        c = size / 2
        r = size * 0.34
        # outer glow rings
        for i, (rad, col, w) in enumerate([
            (r * 1.35, (0, 229, 255, 35), 2),
            (r * 1.15, (0, 229, 255, 70), 2),
        ]):
            bbox = [c - rad, c - rad, c + rad, c + rad]
            d.ellipse(bbox, outline=col, width=w)
        # hexagon
        pts = []
        for k in range(6):
            a = math.radians(60 * k - 30)
            pts.append((c + r * math.cos(a), c + r * math.sin(a)))
        d.polygon(pts, outline=(0, 229, 255, 230), fill=(10, 30, 48, 220))
        d.line(pts + [pts[0]], fill=(56, 236, 255, 255), width=2, joint="curve")
        # inner node links
        inner = []
        for k in range(6):
            a = math.radians(60 * k - 30)
            inner.append((c + r * 0.45 * math.cos(a), c + r * 0.45 * math.sin(a)))
        for p in inner:
            d.line([ (c, c), p ], fill=(124, 92, 255, 180), width=1)
        d.ellipse([c - r * 0.45, c - r * 0.45, c + r * 0.45, c + r * 0.45], outline=(124, 92, 255, 160), width=1)
        # center core
        d.ellipse([c - 4, c - 4, c + 4, c + 4], fill=(0, 229, 255, 255), outline=(220, 255, 255, 255))
        return img

    # ------------------------------------------------------------------
    # UI construction
    # ------------------------------------------------------------------
    def _build_ui(self):
        self._build_top_bar()
        self._build_main()
        self._build_status_bar()

    def _build_top_bar(self):
        bar = ctk.CTkFrame(self, height=58, corner_radius=0, fg_color=COLORS["panel"], border_width=0)
        bar.grid(row=0, column=0, sticky="ew")
        bar.grid_columnconfigure(1, weight=1)
        bar.grid_propagate(False)

        # Left: logo + wordmark
        left = ctk.CTkFrame(bar, fg_color="transparent")
        left.grid(row=0, column=0, sticky="w", padx=16, pady=8)
        try:
            logo = ctk.CTkImage(light_image=self._create_logo_image(40), dark_image=self._create_logo_image(40), size=(34, 34))
            ctk.CTkLabel(left, image=logo, text="").pack(side="left", padx=(0, 10))
            self._logo_img = logo
        except Exception:
            ctk.CTkLabel(left, text="◆", font=_ui(22, "bold"), text_color=COLORS["accent"]).pack(side="left", padx=(0, 10))
        title_box = ctk.CTkFrame(left, fg_color="transparent")
        title_box.pack(side="left")
        ctk.CTkLabel(title_box, text="CONNECTSHARE", font=_ui(18, "bold"), text_color=COLORS["text"]).pack(anchor="w")
        ctk.CTkLabel(title_box, text="P2P MESH // LOCAL COMMAND", font=_mono(9), text_color=COLORS["muted"]).pack(anchor="w")

        # Center: local node pill
        center = ctk.CTkFrame(bar, fg_color="transparent")
        center.grid(row=0, column=1, sticky="n", pady=10)
        local_ip = get_local_ip()
        self._local_node_pill = ctk.CTkFrame(center, fg_color=COLORS["card"], corner_radius=999, border_width=1, border_color=COLORS["border"])
        self._local_node_pill.pack()
        ctk.CTkLabel(self._local_node_pill, text="LOCAL NODE", font=_mono(9, "bold"), text_color=COLORS["accent"]).pack(side="left", padx=(12, 8), pady=6)
        ctk.CTkLabel(self._local_node_pill, text=f"{self.cfg.username} @ {self.cfg.device_name}", font=_ui(11), text_color=COLORS["text"]).pack(side="left", padx=(0, 8), pady=6)
        ctk.CTkLabel(self._local_node_pill, text=f"{local_ip}:{self.cfg.tcp_port}", font=_mono(11), text_color=COLORS["text_secondary"]).pack(side="left", padx=(0, 12), pady=6)

        # Right: encrypted badge + discovery dot + settings
        right = ctk.CTkFrame(bar, fg_color="transparent")
        right.grid(row=0, column=2, sticky="e", padx=16, pady=8)
        self._discovery_dot = StatusDot(right, color=COLORS["online"], size=10)
        self._discovery_dot.pack(side="left", padx=(0, 8), pady=8)
        self._discovery_label = ctk.CTkLabel(right, text="DISCOVERY ACTIVE", font=_mono(9, "bold"), text_color=COLORS["text_secondary"])
        self._discovery_label.pack(side="left", padx=(0, 12))
        enc = ctk.CTkFrame(right, fg_color=COLORS["accent_2_tint"], corner_radius=999, border_width=1, border_color="#3A2D7A")
        enc.pack(side="left", padx=(0, 10))
        ctk.CTkLabel(enc, text="🔒 ENCRYPTED", font=_ui(10, "bold"), text_color="#C9BEFF").pack(padx=10, pady=5)
        self._bridge_pill = BridgePill(right, command=self._open_mobile_link)
        self._bridge_pill.pack(side="left", padx=(0, 10))
        ctk.CTkButton(right, text="Settings", width=78, height=30, font=_ui(11), fg_color=COLORS["card"],
                      hover_color=COLORS["card_hover"], border_width=1, border_color=COLORS["border"], command=self._open_settings).pack(side="left")

        # bottom border line
        border = ctk.CTkFrame(self, height=1, fg_color=COLORS["border"], corner_radius=0)
        border.grid(row=0, column=0, sticky="ews")

    def _build_main(self):
        main = ctk.CTkFrame(self, fg_color="transparent")
        main.grid(row=1, column=0, sticky="nsew", padx=12, pady=12)
        self._main_frame = main
        main.grid_columnconfigure(0, minsize=265, weight=0)
        main.grid_columnconfigure(1, weight=1)
        main.grid_columnconfigure(2, minsize=310, weight=0)
        main.grid_rowconfigure(0, weight=1)

        self._build_left_panel(main)
        self._build_center_panel(main)
        self._build_right_panel(main)

    def _build_left_panel(self, parent):
        panel = ctk.CTkFrame(parent, fg_color=COLORS["panel"], corner_radius=14, border_width=1, border_color=COLORS["border"])
        panel.grid(row=0, column=0, sticky="nsew", padx=(0, 10))
        panel.grid_rowconfigure(4, weight=1)
        panel.grid_columnconfigure(0, weight=1)
        self._left_panel = panel

        header = ctk.CTkFrame(panel, fg_color="transparent")
        header.grid(row=0, column=0, sticky="ew", padx=14, pady=(14, 6))
        header.grid_columnconfigure(1, weight=1)
        ctk.CTkLabel(header, text="NODES", font=_mono(12, "bold"), text_color=COLORS["text"]).grid(row=0, column=0, sticky="w")
        self._peer_count_pill = Pill(header, "0 ONLINE", fg="#10253A", text_color=COLORS["accent"], font=_mono(9, "bold"))
        self._peer_count_pill.grid(row=0, column=2, sticky="e")
        self._scan_btn = ctk.CTkButton(header, text="Scan", width=52, height=24, font=_ui(10),
                                       fg_color=COLORS["card"], hover_color=COLORS["card_hover"], border_width=1,
                                       border_color=COLORS["border"], command=self._refresh_peer_list)
        self._scan_btn.grid(row=0, column=3, sticky="e", padx=(8, 0))

        self._peer_search = ctk.CTkEntry(panel, placeholder_text="Filter nodes...", height=34, font=_ui(12),
                                         fg_color=COLORS["input_bg"], border_color=COLORS["border"], text_color=COLORS["text"])
        self._peer_search.grid(row=1, column=0, sticky="ew", padx=14, pady=(0, 10))
        self._peer_search.bind("<KeyRelease>", lambda _e: self._on_peer_filter_change())

        # Radar
        radar_frame = ctk.CTkFrame(panel, fg_color="#09111D", corner_radius=10, border_width=1, border_color=COLORS["border"])
        radar_frame.grid(row=2, column=0, sticky="ew", padx=14, pady=(0, 10))
        radar_frame.grid_columnconfigure(0, weight=1)
        self._radar = RadarWidget(radar_frame, width=220, height=120, bg="#09111D")
        self._radar.grid(row=0, column=0, sticky="ew", padx=6, pady=6)

        ctk.CTkLabel(panel, text="DISCOVERED PEERS", font=_mono(9, "bold"), text_color=COLORS["muted"]).grid(row=3, column=0, sticky="w", padx=14, pady=(0, 6))

        self._peer_scroll = ctk.CTkScrollableFrame(panel, fg_color="transparent", corner_radius=0)
        self._peer_scroll.grid(row=4, column=0, sticky="nsew", padx=8, pady=(0, 8))
        self._peer_scroll.grid_columnconfigure(0, weight=1)
        self._peer_empty = ctk.CTkFrame(self._peer_scroll, fg_color=COLORS["card"], corner_radius=12, border_width=1, border_color=COLORS["border"])
        self._peer_empty.grid(row=0, column=0, sticky="ew", padx=4, pady=6)
        ctk.CTkLabel(self._peer_empty, text="SCANNING LOCAL SUBNET…", font=_mono(10, "bold"), text_color=COLORS["accent"]).pack(anchor="w", padx=14, pady=(14, 4))
        ctk.CTkLabel(self._peer_empty, text="No peers discovered yet.\nPeers on the same network will appear here automatically.", font=_ui(11), text_color=COLORS["text_secondary"], justify="left").pack(anchor="w", padx=14, pady=(0, 14))

    def _build_center_panel(self, parent):
        panel = ctk.CTkFrame(parent, fg_color=COLORS["panel"], corner_radius=14, border_width=1, border_color=COLORS["border"])
        panel.grid(row=0, column=1, sticky="nsew", padx=(0, 10))
        panel.grid_rowconfigure(1, weight=1)
        panel.grid_columnconfigure(0, weight=1)
        self._center_panel = panel

        header = ctk.CTkFrame(panel, fg_color="transparent")
        header.grid(row=0, column=0, sticky="ew", padx=14, pady=(14, 8))
        header.grid_columnconfigure(1, weight=1)
        ctk.CTkLabel(header, text="ENCRYPTED CHAT CONSOLE", font=_mono(12, "bold"), text_color=COLORS["text"]).grid(row=0, column=0, sticky="w")
        self._chat_peer_label = ctk.CTkLabel(header, text="No node selected", font=_ui(12), text_color=COLORS["text_secondary"])
        self._chat_peer_label.grid(row=0, column=1, sticky="w", padx=(12, 0))
        self._chat_status_dot = StatusDot(header, color=COLORS["muted"], size=9)
        self._chat_status_dot.grid(row=0, column=2, padx=(8, 6))
        self._chat_cipher_badge = ctk.CTkLabel(header, text="AES/Fernet", font=_mono(9), text_color=COLORS["muted"])
        self._chat_cipher_badge.grid(row=0, column=3, padx=(0, 10))
        ctk.CTkButton(header, text="Clear View", width=78, height=26, font=_ui(10), fg_color=COLORS["card"], hover_color=COLORS["card_hover"],
                      border_width=1, border_color=COLORS["border"], command=self._clear_chat_view).grid(row=0, column=4, sticky="e")

        self._chat_scroll = ctk.CTkScrollableFrame(panel, fg_color=COLORS["panel_alt"], corner_radius=10, border_width=1, border_color=COLORS["border"])
        self._chat_scroll.grid(row=1, column=0, sticky="nsew", padx=14, pady=(0, 10))
        self._chat_scroll.grid_columnconfigure(0, weight=1)
        self._chat_empty = ctk.CTkFrame(self._chat_scroll, fg_color="transparent")
        self._chat_empty.grid(row=0, column=0, sticky="n", pady=60)
        ctk.CTkLabel(self._chat_empty, text="⬡", font=_ui(34), text_color=COLORS["accent"]).pack()
        ctk.CTkLabel(self._chat_empty, text="Secure channel ready", font=_ui(16, "bold"), text_color=COLORS["text"]).pack(pady=(8, 4))
        ctk.CTkLabel(self._chat_empty, text="Select a peer node to load history and send encrypted messages.", font=_ui(12), text_color=COLORS["text_secondary"]).pack()
        self._chat_row = 1

        composer = ctk.CTkFrame(panel, fg_color=COLORS["panel"], corner_radius=0)
        composer.grid(row=2, column=0, sticky="ew", padx=14, pady=(0, 14))
        composer.grid_columnconfigure(1, weight=1)
        self._attach_btn = ctk.CTkButton(composer, text="+", width=42, height=42, font=_ui(18, "bold"), fg_color=COLORS["card"],
                                         hover_color=COLORS["card_hover"], border_width=1, border_color=COLORS["border"],
                                         command=self._send_file)
        self._attach_btn.grid(row=0, column=0, padx=(0, 8))
        self._message_entry = ctk.CTkEntry(composer, placeholder_text="Type an encrypted message...", height=42, font=_ui(13),
                                           fg_color=COLORS["input_bg"], border_color=COLORS["border"], text_color=COLORS["text"])
        self._message_entry.grid(row=0, column=1, sticky="ew")
        self._message_entry.bind("<Return>", lambda _e: self._send_chat())
        self._send_btn = ctk.CTkButton(composer, text="Send  ➤", width=110, height=42, font=_ui(13, "bold"),
                                       fg_color=COLORS["accent"], hover_color=COLORS["accent_hover"], text_color="#04242B",
                                       command=self._send_chat)
        self._send_btn.grid(row=0, column=2, padx=(8, 0))

    def _build_right_panel(self, parent):
        panel = ctk.CTkFrame(parent, fg_color=COLORS["panel"], corner_radius=14, border_width=1, border_color=COLORS["border"])
        panel.grid(row=0, column=2, sticky="nsew")
        panel.grid_rowconfigure(3, weight=1)
        panel.grid_columnconfigure(0, weight=1)
        self._right_panel = panel

        header = ctk.CTkFrame(panel, fg_color="transparent")
        header.grid(row=0, column=0, sticky="ew", padx=14, pady=(14, 8))
        header.grid_columnconfigure(1, weight=1)
        ctk.CTkLabel(header, text="TRANSFER VAULT", font=_mono(12, "bold"), text_color=COLORS["text"]).grid(row=0, column=0, sticky="w")
        self._transfer_count = ctk.CTkLabel(header, text="0", font=_mono(10), text_color=COLORS["muted"])
        self._transfer_count.grid(row=0, column=1, sticky="e", padx=(0, 8))
        self._toggle_right_btn = ctk.CTkButton(header, text="Hide", width=52, height=24, font=_ui(10), fg_color=COLORS["card"],
                                               hover_color=COLORS["card_hover"], border_width=1, border_color=COLORS["border"],
                                               command=self._toggle_right_panel)
        self._toggle_right_btn.grid(row=0, column=2, sticky="e")

        self._drop_zone = ctk.CTkFrame(panel, fg_color="#0B1322", corner_radius=12, border_width=1, border_color=COLORS["accent"])
        self._drop_zone.grid(row=1, column=0, sticky="ew", padx=14, pady=(0, 10))
        self._drop_zone.grid_columnconfigure(0, weight=1)
        self._drop_title = ctk.CTkLabel(self._drop_zone, text="DROP FILE TO SEND", font=_mono(11, "bold"), text_color=COLORS["accent"])
        self._drop_title.grid(row=0, column=0, pady=(16, 2))
        dnd_hint = "Drag & drop enabled" if self._dnd_ready else "Click to browse (drag & drop unavailable)"
        self._drop_hint = ctk.CTkLabel(self._drop_zone, text=dnd_hint + "\nFiles are sent to the selected peer.", font=_ui(10), text_color=COLORS["text_secondary"], justify="center")
        self._drop_hint.grid(row=1, column=0, pady=(0, 14))
        for w in (self._drop_zone, self._drop_title, self._drop_hint):
            w.bind("<Button-1>", lambda _e: self._send_file())
            w.bind("<Enter>", lambda _e: self._drop_zone.configure(border_color=COLORS["accent_hover"], fg_color="#0D1D2E"))
            w.bind("<Leave>", lambda _e: self._drop_zone.configure(border_color=COLORS["accent"], fg_color="#0B1322"))

        if self._dnd_ready:
            try:
                self._drop_zone.drop_target_register(DND_FILES)
                self._drop_zone.dnd_bind("<<Drop>>", self._on_drop_files)
                self._drop_zone.dnd_bind("<<DragEnter>>", lambda _e: self._drop_zone.configure(border_color=COLORS["accent_hover"], fg_color="#10253A"))
                self._drop_zone.dnd_bind("<<DragLeave>>", lambda _e: self._drop_zone.configure(border_color=COLORS["accent"], fg_color="#0B1322"))
            except Exception:
                self.logger.warning("Failed to register DnD drop target", exc_info=True)
                self._dnd_ready = False
                self._drop_hint.configure(text="Click to browse (drag & drop unavailable)\nFiles are sent to the selected peer.")

        ctk.CTkLabel(panel, text="ACTIVE / RECENT TRANSFERS", font=_mono(9, "bold"), text_color=COLORS["muted"]).grid(row=2, column=0, sticky="w", padx=14, pady=(0, 6))
        self._transfer_scroll = ctk.CTkScrollableFrame(panel, fg_color="transparent")
        self._transfer_scroll.grid(row=3, column=0, sticky="nsew", padx=8, pady=(0, 8))
        self._transfer_scroll.grid_columnconfigure(0, weight=1)
        self._transfer_empty = ctk.CTkLabel(self._transfer_scroll, text="No transfers yet.\nSend a file or drop one here.", font=_ui(11), text_color=COLORS["text_secondary"], justify="center")
        self._transfer_empty.grid(row=0, column=0, pady=30)

    def _build_status_bar(self):
        bar = ctk.CTkFrame(self, height=28, corner_radius=0, fg_color="#060A12", border_width=0)
        bar.grid(row=2, column=0, sticky="ew")
        bar.grid_columnconfigure(1, weight=1)
        bar.grid_propagate(False)
        top = ctk.CTkFrame(self, height=1, fg_color=COLORS["border"], corner_radius=0)
        top.place(in_=bar, relx=0, rely=0, relwidth=1)

        self._status_left = ctk.CTkLabel(bar, text="● READY", font=_mono(9), text_color=COLORS["online"])
        self._status_left.grid(row=0, column=0, sticky="w", padx=12, pady=4)
        self._status_msg = ctk.CTkLabel(bar, text="Secure local mesh initialized.", font=_mono(9), text_color=COLORS["text_secondary"], anchor="w")
        self._status_msg.grid(row=0, column=1, sticky="ew", padx=8, pady=4)
        ports = f"TCP {self.cfg.tcp_port}  •  UDP {self.cfg.discovery_port}"
        ctk.CTkLabel(bar, text=ports, font=_mono(9), text_color=COLORS["muted"]).grid(row=0, column=2, sticky="e", padx=12, pady=4)

    def _is_alive(self) -> bool:
        if self._closing:
            return False
        try:
            return bool(self.winfo_exists())
        except Exception:
            return False

    def _safe_after(self, ms: int, func, *args):
        if not self._is_alive():
            return None
        try:
            return self.after(ms, func, *args)
        except Exception:
            return None

    def _enqueue_event(self, event_type: str, payload: dict) -> None:
        """Single event entry point used by all manager callbacks.

        Existing GUI delivery is unchanged (queue -> Tk thread); the hub
        additionally fans the event out to the web bridge subscribers.
        """
        if self._closing:
            return
        self._bridge_hub.publish(event_type, payload)

    def _enqueue_event_direct(self, event_type: str, payload: dict) -> None:
        """Hub callback: thread-safe queue write, never touches Tk widgets."""
        if self._closing:
            return
        try:
            self._event_queue.put_nowait((event_type, payload))
        except Exception:
            return

    def _enqueue_peer_update(self, peers: dict[str, PeerInfo]) -> None:
        self._enqueue_event("peer_update", {"peers": peers})

    def _handle_auth_error(self, event_type: str, payload: dict) -> None:
        self._enqueue_event("security_error", {"kind": event_type, **payload})

    def _process_event_queue(self) -> None:
        if not self._is_alive():
            return
        try:
            for _ in range(200):
                try:
                    event_type, payload = self._event_queue.get_nowait()
                except queue.Empty:
                    break
                self._handle_event(event_type, payload)
        except tk.TclError:
            return
        except Exception:
            self.logger.exception("Error draining UI event queue")
        finally:
            if self._is_alive():
                self._safe_after(80, self._process_event_queue)

    def _handle_event(self, event_type: str, payload: dict) -> None:
        if event_type == "bridge_state":
            self._refresh_mobile_ui()
            return
        if event_type == "status":
            # Web-bridge status notices appear in the HUD.  Do not call
            # _set_status with publishing enabled here (would loop).
            if payload.get("from_bridge"):
                self._set_status(str(payload.get("message", "")),
                                 str(payload.get("tone", "info")), _publish=False)
            return
        if event_type == "auth_error":
            reason = payload.get("reason") or payload.get("message") or "Security notice"
            self._set_status(str(reason), tone="warn", auto_clear_ms=5000, _publish=False)
            return
        if event_type == "peer_update":
            self._peers = payload.get("peers", {})
            self._refresh_peer_list()
            count = len([p for p in self._peers.values() if p.peer_id != self._device_id])
            self._set_status(f"Discovered {count} peer(s) on local network", tone="ok")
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
                self._set_status("Peer is typing...", tone="info", auto_clear_ms=2000)
            return
        if event_type == "peer_connected":
            name = payload.get("username") or payload.get("peer_id") or "peer"
            self._set_status(f"Peer connected: {name}", tone="ok")
            return
        if event_type == "peer_disconnected":
            self._set_status("Peer disconnected", tone="warn")
            return
        if event_type == "error":
            message = payload.get("message", "Unknown error")
            self._set_status(message, tone="error")
            return
        if event_type == "security_error":
            reason = payload.get("reason", "Security/auth error")
            ip = payload.get("ip", "?")
            who = payload.get("username") or payload.get("peer_id") or "unknown peer"
            message = f"Connection rejected from {who} ({ip}): {reason}"
            self.logger.warning(message)
            self._set_status(message, tone="error", auto_clear_ms=8000)
            try:
                messagebox.showwarning("Connection rejected", message, parent=self)
            except Exception:
                pass
            return
        if event_type == "transfer_update":
            self._handle_transfer_update(payload)
            return

    def _on_peer_filter_change(self):
        try:
            self._peer_filter = (self._peer_search.get() or "").strip().lower()
        except Exception:
            self._peer_filter = ""
        self._refresh_peer_list()

    def _refresh_peer_list(self):
        if not self._is_alive():
            return
        for child in list(self._peer_scroll.winfo_children()):
            try:
                child.destroy()
            except Exception:
                pass
        peers = []
        for peer_id, peer in self._peers.items():
            if peer_id == self._device_id:
                continue
            hay = f"{peer.username} {peer.device_name} {peer.ip} {peer.tcp_port} {peer.status}".lower()
            if self._peer_filter and self._peer_filter not in hay:
                continue
            peers.append((peer_id, peer))
        peers.sort(key=lambda item: (0 if item[1].status == "online" else 1, item[1].username.lower()))

        online_count = len([p for p in peers if p[1].status == "online"])
        if hasattr(self, "_peer_count_pill"):
            self._peer_count_pill.set_text(f"{online_count} ONLINE")
        if self._radar:
            try:
                self._radar.set_peer_count(online_count)
            except Exception:
                pass

        if not peers:
            empty = ctk.CTkFrame(self._peer_scroll, fg_color=COLORS["card"], corner_radius=12, border_width=1, border_color=COLORS["border"])
            empty.grid(row=0, column=0, sticky="ew", padx=4, pady=6)
            title = "NO MATCHING NODES" if self._peer_filter else "SCANNING LOCAL SUBNET…"
            body = "No peers match the current filter." if self._peer_filter else "No peers discovered yet.\nPeers on the same network will appear here automatically."
            ctk.CTkLabel(empty, text=title, font=_mono(10, "bold"), text_color=COLORS["accent"]).pack(anchor="w", padx=14, pady=(14, 4))
            ctk.CTkLabel(empty, text=body, font=_ui(11), text_color=COLORS["text_secondary"], justify="left").pack(anchor="w", padx=14, pady=(0, 14))
        else:
            for row, (peer_id, peer) in enumerate(peers):
                card = PeerCard(self._peer_scroll, peer_id=peer_id, name=peer.username, device_name=peer.device_name,
                                ip=peer.ip, port=peer.tcp_port, status=peer.status,
                                selected=(peer_id == self._selected_peer_id), on_click=self._select_peer)
                card.grid(row=row, column=0, sticky="ew", padx=4, pady=5)

        if self._selected_peer_id and self._selected_peer_id not in self._peers:
            self._selected_peer_id = None
            self._clear_chat_view()
            self._update_chat_header()

    def _select_peer(self, peer_id: str):
        peer = self._peers.get(peer_id)
        if peer is None:
            return
        self._selected_peer_id = peer_id
        self._refresh_peer_list()
        self._load_chat_history(peer_id)
        self._update_chat_header(peer)
        self._set_status(f"Selected peer: {peer.username} ({peer.status})", tone="ok")

    def _update_chat_header(self, peer: PeerInfo | None = None):
        if peer is None and self._selected_peer_id:
            peer = self._peers.get(self._selected_peer_id)
        if peer is None:
            self._chat_peer_label.configure(text="No node selected")
            self._chat_status_dot.set_color(COLORS["muted"])
            self._chat_cipher_badge.configure(text="AES/Fernet", text_color=COLORS["muted"])
            return
        status = peer.status
        self._chat_peer_label.configure(text=f"{peer.username}  |  {peer.ip}:{peer.tcp_port}  |  {status.upper()}")
        self._chat_status_dot.set_color(COLORS["online"] if status == "online" else COLORS["error"])
        self._chat_cipher_badge.configure(text="E2E SESSION KEYED", text_color=COLORS["accent_2"])

    def _get_peer_info(self, peer_id: str) -> PeerInfo | None:
        peer = self._peers.get(peer_id)
        if peer and peer.peer_id == self._device_id:
            return None
        return peer

    def _load_chat_history(self, peer_id: str) -> None:
        self._clear_chat_view()
        history = self._chat_manager.get_history(peer_id)
        if not history:
            self._chat_empty.grid(row=0, column=0, sticky="n", pady=60)
            return
        if self._chat_empty.winfo_manager():
            self._chat_empty.grid_forget()
        for item in history:
            self._append_chat_bubble(item)
        self._scroll_chat_to_end()

    def _clear_chat_view(self):
        for child in list(self._chat_scroll.winfo_children()):
            if child is self._chat_empty:
                continue
            try:
                child.destroy()
            except Exception:
                pass
        self._chat_row = 1
        if not self._chat_empty.winfo_manager():
            self._chat_empty.grid(row=0, column=0, sticky="n", pady=60)

    def _append_chat_bubble(self, message: dict):
        if self._chat_empty.winfo_manager():
            self._chat_empty.grid_forget()
        bubble = MessageBubble(self._chat_scroll, text=message.get("content", ""), timestamp=message.get("timestamp", ""),
                               sender=message.get("sender_name", "Peer"), direction=message.get("direction", "incoming"),
                               status=message.get("status", ""))
        bubble.grid(row=self._chat_row, column=0, sticky="ew", padx=6, pady=2)
        self._chat_row += 1

    def _scroll_chat_to_end(self):
        try:
            self._chat_scroll.update_idletasks()
            canvas = getattr(self._chat_scroll, "_parent_canvas", None)
            if canvas is not None:
                canvas.yview_moveto(1.0)
        except Exception:
            pass

    def _display_chat_message(self, message: dict) -> None:
        peer_id = message.get("peer_id")
        if peer_id != self._selected_peer_id:
            self._set_status(f"New message from {message.get('sender_name', 'peer')}", tone="info", auto_clear_ms=2500)
            return
        self._append_chat_bubble(message)
        self._scroll_chat_to_end()

    def _apply_chat_status(self, payload: dict) -> None:
        peer_id = payload.get("peer_id")
        if peer_id != self._selected_peer_id:
            return
        selected = self._selected_peer_id
        if selected:
            self._load_chat_history(selected)
        status = payload.get("status")
        if status == "failed":
            err = payload.get("error") or "delivery failed"
            self._set_status(f"Message failed: {err}", tone="error")

    def _send_chat(self) -> None:
        if not self._selected_peer_id:
            self._set_status("Select a peer before sending a message.", tone="warn", auto_clear_ms=3000)
            return
        text = self._message_entry.get().strip()
        if not text:
            return
        self._message_entry.delete(0, "end")
        self._chat_manager.send_message(self._selected_peer_id, text)

    def _send_file(self) -> None:
        if not self._selected_peer_id:
            self._set_status("Select a peer before sending a file.", tone="warn", auto_clear_ms=3000)
            return
        path = filedialog.askopenfilename(title="Select file to send")
        if not path:
            return
        self._start_transfer_for_path(Path(path))

    def _start_transfer_for_path(self, path: Path) -> None:
        if not self._selected_peer_id:
            self._set_status("Select a peer before sending a file.", tone="warn", auto_clear_ms=3000)
            return
        if not path.exists() or not path.is_file():
            self._set_status(f"File not found: {path}", tone="error")
            return
        task_id = self._transfer_manager.send_file(self._selected_peer_id, path)
        if task_id:
            self._set_status(f"Queued transfer: {path.name}", tone="ok")

    def _on_drop_files(self, event):
        if not self._is_alive():
            return
        raw = getattr(event, "data", "") or ""
        try:
            paths = list(self.tk.splitlist(raw))
        except Exception:
            paths = [raw.strip()] if raw.strip() else []
        if not paths:
            return
        if not self._selected_peer_id:
            self._set_status("Select a peer before dropping files to send.", tone="warn", auto_clear_ms=3000)
            return
        for p in paths:
            try:
                path = Path(p)
                if path.is_dir():
                    self._transfer_manager.send_folder(self._selected_peer_id, path)
                    self._set_status(f"Queued folder: {path.name}", tone="ok")
                else:
                    self._start_transfer_for_path(path)
            except Exception as exc:
                self._set_status(f"Could not queue dropped item: {exc}", tone="error")
        try:
            self._drop_zone.configure(border_color=COLORS["accent"], fg_color="#0B1322")
        except Exception:
            pass

    def _handle_transfer_update(self, task_data: dict) -> None:
        task_id = task_data.get("task_id")
        if not task_id:
            return
        now = time.monotonic()
        status = task_data.get("status")
        last = self._transfer_last_ui.get(task_id, 0.0)
        important = status in (TransferStatus.COMPLETED, TransferStatus.FAILED, TransferStatus.CANCELLED,
                               TransferStatus.REJECTED, TransferStatus.PAUSED, TransferStatus.QUEUED)
        if not important and (now - last) < 0.08 and task_id in self._transfer_tasks:
            self._transfer_tasks[task_id] = task_data
            return
        self._transfer_last_ui[task_id] = now
        self._transfer_tasks[task_id] = task_data
        self._refresh_transfer_view()

    def _refresh_transfer_view(self):
        if not self._is_alive():
            return
        for child in list(self._transfer_scroll.winfo_children()):
            try:
                child.destroy()
            except Exception:
                pass
        tasks = sorted(self._transfer_tasks.values(), key=lambda t: (t.get("created_at", 0), t.get("task_id", "")), reverse=True)
        self._transfer_count.configure(text=str(len(tasks)))
        if not tasks:
            ctk.CTkLabel(self._transfer_scroll, text="No transfers yet.\nSend a file or drop one here.", font=_ui(11), text_color=COLORS["text_secondary"], justify="center").grid(row=0, column=0, pady=30)
            return
        for i, task in enumerate(tasks):
            card = TransferCard(self._transfer_scroll, task, on_pause=self._pause_transfer,
                                on_resume=self._resume_transfer, on_cancel=self._cancel_transfer,
                                on_open_folder=self._open_transfer_folder)
            card.grid(row=i, column=0, sticky="ew", padx=4, pady=6)

    def _pause_transfer(self, task_id: str):
        try:
            self._transfer_manager.pause(task_id)
        except Exception:
            self.logger.exception("Pause transfer failed")

    def _resume_transfer(self, task_id: str):
        try:
            self._transfer_manager.resume(task_id)
        except Exception:
            self.logger.exception("Resume transfer failed")

    def _cancel_transfer(self, task_id: str):
        try:
            self._transfer_manager.cancel(task_id)
        except Exception:
            self.logger.exception("Cancel transfer failed")

    def _open_transfer_folder(self, task_id: str):
        path = Path(self.cfg.download_folder)
        try:
            if path.exists():
                if sys.platform == "win32":
                    os.startfile(str(path))  # type: ignore[attr-defined]
                elif sys.platform == "darwin":
                    subprocess.Popen(["open", str(path)])
                else:
                    subprocess.Popen(["xdg-open", str(path)])
        except Exception:
            self._set_status(f"Could not open folder: {path}", tone="error")

    def _set_status(self, message: str, tone: str = "info", auto_clear_ms: int | None = None,
                    _publish: bool = True):
        if not self._is_alive():
            return
        color = {
            "ok": COLORS["online"],
            "info": COLORS["accent"],
            "warn": COLORS["pending"],
            "error": COLORS["error"],
        }.get(tone, COLORS["text_secondary"])
        prefix = {"ok": "●", "info": "◆", "warn": "▲", "error": "■"}.get(tone, "●")
        try:
            self._status_left.configure(text=f"{prefix} {tone.upper()}", text_color=color)
            self._status_msg.configure(text=message, text_color=COLORS["text_secondary"] if tone != "error" else "#FCA5A5")
        except Exception:
            return

        if self._toast_after_id is not None:
            try:
                self.after_cancel(self._toast_after_id)
            except Exception:
                pass
            self._toast_after_id = None
        if auto_clear_ms:
            self._toast_after_id = self._safe_after(auto_clear_ms, lambda: self._set_status(
                f"Online • TCP {self.cfg.tcp_port} • UDP {self.cfg.discovery_port}", "ok"))
        if _publish:
            self._bridge_hub.publish("status", {"message": message, "tone": tone})

    def _toggle_right_panel(self):
        if not self._is_alive():
            return
        if self._right_panel_visible:
            self._right_panel.grid_remove()
            self._right_panel_visible = False
            self._toggle_right_btn.configure(text="Show")
            self._main_frame.grid_columnconfigure(2, minsize=0, weight=0)
            self._set_status("Transfer vault hidden.", tone="info", auto_clear_ms=1500)
        else:
            self._main_frame.grid_columnconfigure(2, minsize=310, weight=0)
            self._right_panel.grid()
            self._right_panel_visible = True
            self._toggle_right_btn.configure(text="Hide")
            self._set_status("Transfer vault restored.", tone="info", auto_clear_ms=1500)

    # ------------------------------------------------------------------
    # Mobile Bridge / Mobile Link HUD
    # ------------------------------------------------------------------
    def _ensure_bridge(self):
        if self._bridge is not None:
            return self._bridge
        from mobile_bridge.server import MobileBridge  # lazy: optional extra

        host = self._web_host or ("127.0.0.1" if self._local_test else "0.0.0.0")
        bridge = MobileBridge(
            cfg=self.cfg,
            discovery=self._discovery,
            chat_manager=self._chat_manager,
            transfer_manager=self._transfer_manager,
            data_dir=self.data_dir,
            hub=self._bridge_hub,
            host=host,
            port=self._web_port,
            local_test=self._local_test,
            token=self._web_token,
        )
        # State changes originate on HTTP/background threads; marshal through
        # the GUI queue like every other backend event.
        bridge.set_state_listener(lambda: self._bridge_hub.publish("bridge_state", {}))
        self._bridge = bridge
        return bridge

    def _refresh_mobile_ui(self):
        if not self._is_alive():
            return
        bridge = self._bridge
        active = bool(bridge is not None and bridge.is_running)
        clients = bridge.connected_clients() if active else 0
        try:
            self._bridge_pill.set_state(active, clients)
        except (tk.TclError, Exception):
            return
        if self._bridge_modal is not None:
            self._safe_after(0, self._refresh_mobile_modal)

    def _start_bridge(self):
        try:
            bridge = self._ensure_bridge()
            bridge.start()
            self._set_status(f"Mobile Link active: {bridge.web_url}", tone="ok", auto_clear_ms=6000)
        except Exception as exc:
            message = str(exc)
            self._set_status(f"Mobile Link could not start: {message}", tone="error", auto_clear_ms=9000)
            self.logger.warning("Mobile bridge start failed: %s", message)
            if self._bridge_modal is not None:
                self._safe_after(0, lambda: self._set_modal_error(message))
        self._safe_after(0, self._refresh_mobile_ui)

    def _stop_bridge(self):
        bridge = self._bridge
        if bridge is None:
            return
        try:
            bridge.stop()
            self._set_status("Mobile Link stopped.", tone="warn", auto_clear_ms=4000)
        except Exception as exc:
            self.logger.exception("Mobile bridge stop failed")
            self._set_status(f"Mobile Link stop failed: {exc}", tone="error", auto_clear_ms=7000)
        self._safe_after(0, self._refresh_mobile_ui)

    def _set_modal_error(self, message: str):
        if self._bridge_modal is None:
            return
        label = getattr(self, "_wl_error", None)
        if label is None:
            return
        try:
            label.configure(text=message or "")
        except (tk.TclError, Exception):
            pass

    def _open_mobile_link(self):
        if not self._is_alive():
            return
        win = self._bridge_modal
        if win is not None:
            try:
                if win.winfo_exists():
                    win.lift()
                    win.focus_force()
                    self._refresh_mobile_modal()
                    return
            except (tk.TclError, Exception):
                self._bridge_modal = None

        win = ctk.CTkToplevel(self)
        win.title("Mobile Link")
        win.geometry("520x660")
        win.minsize(460, 560)
        win.configure(fg_color=COLORS["panel"])
        win.transient(self)
        win.grab_set()
        self._bridge_modal = win
        self._wl_token_revealed = False
        try:
            win.protocol("WM_DELETE_WINDOW", self._close_mobile_modal)
        except (tk.TclError, Exception):
            pass

        header = ctk.CTkFrame(win, fg_color="transparent")
        header.pack(fill="x", padx=20, pady=(18, 4))
        ctk.CTkLabel(header, text="MOBILE LINK", font=_ui(20, "bold"), text_color=COLORS["text"]).pack(anchor="w")
        ctk.CTkLabel(header, text="Phone companion over this Wi-Fi • no app install needed",
                     font=_ui(11), text_color=COLORS["text_secondary"]).pack(anchor="w", pady=(2, 0))

        self._wl_error = ctk.CTkLabel(win, text="", font=_ui(10), text_color="#FCA5A5", wraplength=460, justify="left")
        self._wl_error.pack(fill="x", padx=20, pady=(6, 0))

        controls = ctk.CTkFrame(win, fg_color=COLORS["card"], corner_radius=12)
        controls.pack(fill="x", padx=20, pady=10)
        self._wl_toggle = ctk.CTkButton(
            controls, text="Start bridge", width=130, height=36, font=_ui(12, "bold"),
            fg_color=COLORS["accent"], hover_color=COLORS["accent_hover"], text_color="#04242B",
            command=lambda: self._safe_after(0, self._start_bridge if not self._bridge_running() else self._stop_bridge),
        )
        self._wl_toggle.pack(side="left", padx=12, pady=12)
        self._wl_clients = ctk.CTkLabel(controls, text="Connected phones: 0", font=_mono(10), text_color=COLORS["text_secondary"])
        self._wl_clients.pack(side="left", padx=6)
        ctk.CTkLabel(controls, text="Windows Firewall: allow inbound TCP %d on Private networks" % self._web_port,
                     font=_ui(9), text_color=COLORS["muted"], wraplength=270, justify="left").pack(side="left", padx=(6, 12), pady=12)

        self._wl_url = ctk.CTkLabel(win, text="", font=_mono(11), text_color=COLORS["accent"], wraplength=470)
        self._wl_url.pack(fill="x", padx=20, pady=(0, 4))
        self._wl_warn = ctk.CTkLabel(win, text="", font=_ui(10, "bold"), text_color=COLORS["pending"],
                                    wraplength=470, justify="left")
        self._wl_warn.pack(fill="x", padx=20, pady=(0, 8))

        qr_box = ctk.CTkFrame(win, fg_color="white", corner_radius=12)
        qr_box.pack(padx=20, pady=(0, 10))
        self._wl_qr_label = ctk.CTkLabel(qr_box, text="QR appears when the bridge is running",
                                        font=_ui(11), text_color="#0B1220", image=None)
        self._wl_qr_label.pack(padx=10, pady=10)

        token_box = ctk.CTkFrame(win, fg_color=COLORS["card"], corner_radius=12)
        token_box.pack(fill="x", padx=20, pady=(0, 10))
        ctk.CTkLabel(token_box, text="PAIRING TOKEN", font=_mono(9, "bold"), text_color=COLORS["muted"]).pack(anchor="w", padx=12, pady=(10, 2))
        token_row = ctk.CTkFrame(token_box, fg_color="transparent")
        token_row.pack(fill="x", padx=8, pady=(0, 8))
        self._wl_token_label = ctk.CTkLabel(token_row, text="—", font=_mono(13, "bold"), text_color=COLORS["text"])
        self._wl_token_label.pack(side="left", padx=6, fill="x", expand=True)
        self._wl_reveal = ctk.CTkButton(token_row, text="Reveal", width=66, height=30, font=_ui(10),
                                       fg_color=COLORS["card_hover"], command=lambda: self._safe_after(0, self._toggle_token_reveal))
        self._wl_reveal.pack(side="left", padx=4)
        btns = ctk.CTkFrame(token_box, fg_color="transparent")
        btns.pack(fill="x", padx=8, pady=(0, 10))
        ctk.CTkButton(btns, text="Copy Link", height=34, font=_ui(11), fg_color=COLORS["accent_tint"],
                      text_color=COLORS["accent"], command=lambda: self._safe_after(0, self._copy_web_link)).pack(side="left", padx=4, fill="x", expand=True)
        ctk.CTkButton(btns, text="Regenerate Token", height=34, font=_ui(11), fg_color="#3A1E24",
                      text_color="#FCA5A5", command=lambda: self._safe_after(0, self._regenerate_web_token)).pack(side="left", padx=4, fill="x", expand=True)

        note = ctk.CTkLabel(win, text="Scan the QR with Android Chrome / Samsung Internet on the same Wi-Fi. "
                                     "Pairing closes automatically after use; the network password is never shared.",
                            font=_ui(10), text_color=COLORS["muted"], wraplength=470, justify="left")
        note.pack(fill="x", padx=20, pady=(0, 12))

        self._refresh_mobile_modal()
        self._schedule_modal_tick()

    def _bridge_running(self) -> bool:
        return bool(self._bridge is not None and self._bridge.is_running)

    def _schedule_modal_tick(self):
        if self._bridge_modal_after is not None:
            try:
                self.after_cancel(self._bridge_modal_after)
            except (tk.TclError, Exception):
                pass
        self._bridge_modal_after = self._safe_after(1000, self._tick_mobile_modal)

    def _tick_mobile_modal(self):
        self._bridge_modal_after = None
        if self._bridge_modal is None:
            return
        self._refresh_mobile_modal()
        self._schedule_modal_tick()

    def _close_mobile_modal(self):
        win = self._bridge_modal
        self._bridge_modal = None
        if self._bridge_modal_after is not None:
            try:
                self.after_cancel(self._bridge_modal_after)
            except (tk.TclError, Exception):
                pass
            self._bridge_modal_after = None
        if win is not None:
            try:
                win.grab_release()
            except (tk.TclError, Exception):
                pass
            try:
                win.destroy()
            except (tk.TclError, Exception):
                pass
        self._qr_image = None

    def _refresh_mobile_modal(self):
        win = self._bridge_modal
        if win is None:
            return
        try:
            if not win.winfo_exists():
                self._bridge_modal = None
                return
        except (tk.TclError, Exception):
            self._bridge_modal = None
            return

        bridge = self._bridge
        active = self._bridge_running()
        try:
            if active and bridge is not None:
                self._wl_url.configure(text=bridge.web_url + ("  · LOOPBACK ONLY" if bridge.mode == "local-test" else ""))
                self._wl_warn.configure(text=(
                    "Warning: only 127.0.0.1 was detected — a phone on Wi-Fi cannot reach "
                    "this address. Start with --web-host 0.0.0.0 on a LAN."
                    if bridge.lan_ip == "127.0.0.1" else ""
                ))
                self._wl_clients.configure(text=f"Connected phones: {bridge.connected_clients()}")
                self._wl_toggle.configure(text="Stop bridge", fg_color=COLORS["error"],
                                          hover_color="#B91C1C", text_color="#FFFFFF")
                try:
                    image = build_qr_image(bridge.pair_url)
                    photo = ctk.CTkImage(light_image=image, dark_image=image, size=(240, 240))
                    self._qr_image = photo  # keep a strong reference
                    self._wl_qr_label.configure(image=photo, text="")
                except Exception as exc:
                    self._wl_qr_label.configure(image=None, text="QR unavailable: %s" % exc)
                    self._set_modal_error("QR generation failed: %s" % exc)
                token = bridge.token
            else:
                self._wl_url.configure(text="Bridge is OFF — press Start bridge, then pair your phone")
                self._wl_warn.configure(text="")
                self._wl_clients.configure(text="Connected phones: 0")
                self._wl_toggle.configure(text="Start bridge", fg_color=COLORS["accent"],
                                          hover_color=COLORS["accent_hover"], text_color="#04242B")
                self._wl_qr_label.configure(image=None, text="QR appears when the bridge is running")
                self._qr_image = None
                token = ""
            self._wl_token_label.configure(text=self._display_token(token))
            self._wl_reveal.configure(text="Hide" if getattr(self, "_wl_token_revealed", False) else "Reveal")
        except (tk.TclError, Exception):
            return

    def _display_token(self, token: str) -> str:
        if not token:
            return "—"
        if getattr(self, "_wl_token_revealed", False):
            return token
        if len(token) <= 10:
            return "••••••••"
        return f"{token[:4]}••••••••{token[-4:]}"

    def _toggle_token_reveal(self):
        self._wl_token_revealed = not getattr(self, "_wl_token_revealed", False)
        self._refresh_mobile_modal()

    def _copy_web_link(self):
        if not self._bridge_running():
            self._set_modal_error("Start the bridge before copying a pairing link.")
            return
        link = self._bridge.pair_url
        try:
            self.clipboard_clear()
            self.clipboard_append(link)
            self._set_modal_error("")
            self._set_status("Mobile pairing link copied to clipboard.", tone="ok", auto_clear_ms=3500)
        except (tk.TclError, Exception) as exc:
            self._set_modal_error(f"Could not copy: {exc}")

    def _regenerate_web_token(self):
        bridge = self._bridge
        if bridge is None:
            bridge = self._ensure_bridge()
        try:
            bridge.regenerate_token()
            self._set_modal_error("")
            self._set_status("Pairing token regenerated; old phone sessions were closed.",
                             tone="warn", auto_clear_ms=6000)
        except Exception as exc:
            self._set_modal_error(f"Could not regenerate token: {exc}")
        self._refresh_mobile_ui()

    def _open_settings(self):
        if not self._is_alive():
            return
        win = ctk.CTkToplevel(self)
        win.title("Settings")
        win.geometry("460x430")
        win.configure(fg_color=COLORS["panel"])
        win.transient(self)
        win.grab_set()
        win.grid_columnconfigure(1, weight=1)

        ctk.CTkLabel(win, text="Node Settings", font=_ui(18, "bold"), text_color=COLORS["text"]).grid(row=0, column=0, columnspan=2, sticky="w", padx=18, pady=(18, 6))
        ctk.CTkLabel(win, text="Changes to ports/password apply after restart. Password is never logged.", font=_ui(11), text_color=COLORS["text_secondary"]).grid(row=1, column=0, columnspan=2, sticky="w", padx=18, pady=(0, 12))

        def add_row(r, label, value, show=None):
            ctk.CTkLabel(win, text=label, font=_ui(12), text_color=COLORS["text"]).grid(row=r, column=0, sticky="w", padx=18, pady=8)
            e = ctk.CTkEntry(win, height=34, fg_color=COLORS["input_bg"], border_color=COLORS["border"], text_color=COLORS["text"], show=show)
            e.grid(row=r, column=1, sticky="ew", padx=(0, 18), pady=8)
            e.insert(0, str(value))
            return e

        username_e = add_row(2, "Username", self.cfg.username)
        devname_e = add_row(3, "Device name", self.cfg.device_name)
        tcp_e = add_row(4, "TCP port", self.cfg.tcp_port)
        udp_e = add_row(5, "UDP discovery port", self.cfg.discovery_port)
        pw_e = add_row(6, "Network password", self.cfg.network_password, show="•")
        dl_e = add_row(7, "Download folder", self.cfg.download_folder)

        status_lbl = ctk.CTkLabel(win, text="", font=_ui(10), text_color=COLORS["muted"])
        status_lbl.grid(row=8, column=0, columnspan=2, sticky="w", padx=18, pady=(6, 0))

        def save():
            try:
                username = username_e.get().strip() or self.cfg.username
                device_name = devname_e.get().strip() or self.cfg.device_name
                tcp_port = int(tcp_e.get().strip())
                udp_port = int(udp_e.get().strip())
                password = pw_e.get()
                download_folder = dl_e.get().strip() or self.cfg.download_folder
                if not (1 <= tcp_port <= 65535 and 1 <= udp_port <= 65535):
                    raise ValueError("Ports must be between 1 and 65535")
                if not password:
                    raise ValueError("Network password cannot be empty")
                self.config_manager.update(
                    username=username,
                    device_name=device_name,
                    tcp_port=tcp_port,
                    discovery_port=udp_port,
                    network_password=password,
                    download_folder=download_folder,
                )
                self.cfg = self.config_manager.config
                self._set_status("Settings saved. Restart app to apply network/identity changes.", tone="ok", auto_clear_ms=5000)
                win.destroy()
            except Exception as exc:
                status_lbl.configure(text=f"Error: {exc}", text_color=COLORS["error"])

        btns = ctk.CTkFrame(win, fg_color="transparent")
        btns.grid(row=9, column=0, columnspan=2, sticky="e", padx=18, pady=18)
        ctk.CTkButton(btns, text="Cancel", width=90, fg_color=COLORS["card"], hover_color=COLORS["card_hover"], border_width=1, border_color=COLORS["border"], command=win.destroy).pack(side="left", padx=(0, 8))
        ctk.CTkButton(btns, text="Save", width=90, fg_color=COLORS["accent"], hover_color=COLORS["accent_hover"], text_color="#04242B", command=save).pack(side="left")

    def _update_status(self, text: str) -> None:
        tone = "error" if "error" in text.lower() or "failed" in text.lower() or "rejected" in text.lower() else "ok"
        self._set_status(text, tone=tone)

    def _show_startup_error(self, message: str) -> None:
        try:
            messagebox.showerror("ConnectShare startup error", message, parent=self)
        except Exception:
            pass

    def on_close(self) -> None:
        if self._closing:
            return
        self._closing = True
        try:
            self._set_status("Shutting down...", tone="warn")
        except Exception:
            pass
        try:
            if self._toast_after_id is not None:
                try:
                    self.after_cancel(self._toast_after_id)
                except Exception:
                    pass
                self._toast_after_id = None
        except Exception:
            pass
        try:
            self._close_mobile_modal()
        except Exception:
            pass
        try:
            if self._bridge is not None:
                self._bridge.stop()
        except Exception:
            try:
                self.logger.exception("Error stopping mobile bridge")
            except Exception:
                pass
        try:
            if self._radar:
                self._radar.stop()
        except Exception:
            pass
        for name, fn in (
            ("discovery", lambda: self._discovery.stop()),
            ("server", lambda: self._server.stop()),
            ("chat", lambda: self._chat_manager.shutdown()),
            ("transfers", lambda: self._transfer_manager.shutdown()),
        ):
            try:
                fn()
            except Exception:
                try:
                    self.logger.exception("Error stopping %s", name)
                except Exception:
                    pass
        try:
            self.destroy()
        except Exception:
            pass
