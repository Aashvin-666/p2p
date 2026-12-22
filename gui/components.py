from __future__ import annotations

import math
import tkinter as tk
from typing import Callable, Optional

import customtkinter as ctk

from gui.theme import COLORS, ui_font, mono_font


class Pill(ctk.CTkFrame):
    def __init__(self, master, text: str, fg: str, text_color: str, font=None, padx=10, pady=4, **kwargs):
        super().__init__(master, fg_color=fg, corner_radius=999, **kwargs)
        self.label = ctk.CTkLabel(self, text=text, text_color=text_color, font=font or ui_font(11, "bold"))
        self.label.pack(padx=padx, pady=pady)

    def set_text(self, text: str):
        self.label.configure(text=text)

    def set_colors(self, fg: str = None, text_color: str = None):
        if fg is not None:
            self.configure(fg_color=fg)
        if text_color is not None:
            self.label.configure(text_color=text_color)


class StatusDot(ctk.CTkFrame):
    def __init__(self, master, color: str = COLORS["muted"], size: int = 10, **kwargs):
        super().__init__(master, width=size, height=size, corner_radius=size // 2, fg_color=color, **kwargs)
        self.pack_propagate(False)

    def set_color(self, color: str):
        self.configure(fg_color=color)


class RadarWidget(tk.Canvas):
    """Lightweight animated radar sweep. Uses tk.Canvas for simple custom drawing."""

    def __init__(self, master, width=220, height=140, bg=COLORS["panel"], **kwargs):
        super().__init__(master, width=width, height=height, bg=bg, highlightthickness=0, bd=0, **kwargs)
        self._angle = 0
        self._after_id = None
        self._running = False
        self._dots: list[tuple[float, float, float]] = []  # x,y,alpha
        self.bind("<Configure>", lambda e: self._draw())

    def start(self):
        if self._running:
            return
        self._running = True
        self._tick()

    def stop(self):
        self._running = False
        if self._after_id is not None:
            try:
                self.after_cancel(self._after_id)
            except Exception:
                pass
            self._after_id = None

    def set_peer_count(self, n: int):
        # Place deterministic decorative blips; purely visual.
        self._dots = []
        cx, cy, r = self._geom()
        for i in range(min(n, 6)):
            a = (i * 57) % 360
            dist = r * (0.35 + 0.1 * ((i % 4)))
            x = cx + dist * math.cos(math.radians(a))
            y = cy + dist * math.sin(math.radians(a)) * 0.55
            self._dots.append((x, y, 1.0))
        self._draw()

    def _geom(self):
        w = max(50, int(self.winfo_width() or 220))
        h = max(50, int(self.winfo_height() or 140))
        cx, cy = w // 2, int(h * 0.58)
        r = min(w * 0.42, h * 0.62)
        return cx, cy, r

    def _tick(self):
        if not self._running:
            return
        self._angle = (self._angle + 8) % 360
        self._draw()
        self._after_id = self.after(90, self._tick)

    def _draw(self):
        self.delete("all")
        cx, cy, r = self._geom()
        # rings
        for i, frac in enumerate((0.33, 0.66, 1.0)):
            rr = r * frac
            color = "#16314A" if i < 2 else "#1E4460"
            self.create_oval(cx - rr, cy - rr * 0.55, cx + rr, cy + rr * 0.55, outline=color, width=1)
        # cross lines
        self.create_line(cx - r, cy, cx + r, cy, fill="#13263A")
        self.create_line(cx, cy - r * 0.55, cx, cy + r * 0.55, fill="#13263A")
        # sweep
        a = math.radians(self._angle)
        x2 = cx + r * math.cos(a)
        y2 = cy + r * 0.55 * math.sin(a)
        self.create_line(cx, cy, x2, y2, fill=COLORS["accent"], width=2)
        # sweep glow trail
        for t, alpha in ((10, "#0B6A7A"), (20, "#0A4E5C"), (30, "#083C48")):
            aa = math.radians((self._angle - t) % 360)
            x = cx + r * math.cos(aa)
            y = cy + r * 0.55 * math.sin(aa)
            self.create_line(cx, cy, x, y, fill=alpha, width=1)
        # center node
        self.create_oval(cx - 4, cy - 4, cx + 4, cy + 4, fill=COLORS["accent"], outline="")
        # peer blips
        for x, y, _ in self._dots:
            self.create_oval(x - 3, y - 3, x + 3, y + 3, fill=COLORS["online"], outline="#7CF7D4")
        # label
        self.create_text(10, 10, anchor="nw", text="LOCAL RADAR", fill=COLORS["muted"], font=("Cascadia Mono", 8))


class PeerCard(ctk.CTkFrame):
    def __init__(self, master, peer_id: str, name: str, device_name: str, ip: str, port: int, status: str,
                 selected: bool = False, unread: bool = False, on_click: Optional[Callable[[str], None]] = None,
                 device_type: str = "desktop", source: str = "lan", via_text: str = "",
                 last_seen_age: str = ""):
        super().__init__(master, corner_radius=12, border_width=1,
                         fg_color=COLORS["card"], border_color=COLORS["accent"] if selected else COLORS["border"])
        self.peer_id = peer_id
        self._on_click = on_click
        self._selected = selected

        self.grid_columnconfigure(1, weight=1)
        initials = (name[:1] + (device_name[:1] if device_name else "")).upper() or "?"
        avatar = ctk.CTkFrame(self, width=38, height=38, corner_radius=19,
                              fg_color=COLORS["accent_tint"], border_width=1, border_color=COLORS["accent"] if selected else COLORS["border_soft"])
        avatar.grid(row=0, column=0, rowspan=2, padx=(10, 10), pady=10, sticky="n")
        avatar.grid_propagate(False)
        ctk.CTkLabel(avatar, text=initials[:2], font=ui_font(12, "bold"), text_color=COLORS["accent"]).place(relx=0.5, rely=0.5, anchor="center")

        top = ctk.CTkFrame(self, fg_color="transparent")
        top.grid(row=0, column=1, sticky="ew", padx=(0, 10), pady=(10, 0))
        top.grid_columnconfigure(0, weight=1)
        name_lbl = ctk.CTkLabel(top, text=name, font=ui_font(13, "bold"), text_color=COLORS["text"],
                                anchor="w", wraplength=180, justify="left")
        name_lbl.grid(row=0, column=0, sticky="w")
        if device_type == "mobile":
            badge_text, badge_fg, badge_color = "MOBILE", COLORS["accent_2_tint"], "#C9BEFF"
        elif source == "self_host":
            badge_text, badge_fg, badge_color = "HOST", COLORS["accent_tint"], COLORS["accent"]
        else:
            badge_text, badge_fg, badge_color = "DESKTOP", "#10253A", "#9FF6FF"
        type_lbl = ctk.CTkLabel(top, text=badge_text, font=mono_font(8, "bold"),
                                fg_color=badge_fg, text_color=badge_color, corner_radius=999)
        type_lbl.grid(row=0, column=1, padx=(6, 0))
        dot_color = COLORS["online"] if status == "online" else (
            COLORS["pending"] if status == "stale" else COLORS["error"]
        )
        dot = StatusDot(top, color=dot_color, size=9)
        dot.grid(row=0, column=2, padx=(6, 0), sticky="e")
        if unread and not selected:
            unread_dot = StatusDot(top, color=COLORS["accent"], size=8)
            unread_dot.grid(row=0, column=3, padx=(6, 0), sticky="e")

        if source == "self_host":
            detail = device_name or "This laptop"
        elif source == "local_bridge":
            detail = via_text or "via this laptop"
        elif via_text:
            detail = via_text
        else:
            detail = f"{ip}:{port}" if ip else "relay only"
        detail_line = f"{detail}   •   {status.upper()}"
        if last_seen_age:
            detail_line += f"   •   {last_seen_age}"
        sub = ctk.CTkLabel(self, text=detail_line, font=mono_font(9),
                           text_color=COLORS["text_secondary"], anchor="w",
                           wraplength=205, justify="left")
        sub.grid(row=1, column=1, sticky="ew", padx=(0, 10), pady=(2, 10))

        for w in (self, top, name_lbl, type_lbl, sub, avatar):
            w.bind("<Button-1>", self._handle_click)
            try:
                for child in w.winfo_children():
                    child.bind("<Button-1>", self._handle_click)
            except Exception:
                pass
        self.bind("<Enter>", self._on_enter)
        self.bind("<Leave>", self._on_leave)

    def _handle_click(self, _event=None):
        if self._on_click:
            self._on_click(self.peer_id)

    def _on_enter(self, _event=None):
        if not self._selected:
            self.configure(fg_color=COLORS["card_hover"])

    def _on_leave(self, _event=None):
        if not self._selected:
            self.configure(fg_color=COLORS["card"])


class MessageBubble(ctk.CTkFrame):
    def __init__(self, master, text: str, timestamp: str, sender: str, direction: str, status: str = ""):
        is_out = direction == "outgoing"
        fg = COLORS["bubble_out"] if is_out else COLORS["bubble_in"]
        border = COLORS["accent"] if is_out else COLORS["border"]
        super().__init__(master, fg_color="transparent")
        self.grid_columnconfigure(0, weight=1)

        row = ctk.CTkFrame(self, fg_color="transparent")
        row.grid(row=0, column=0, sticky="e" if is_out else "w")
        if is_out:
            row.grid_columnconfigure(0, weight=1)

        bubble = ctk.CTkFrame(row, corner_radius=14, border_width=1, fg_color=fg, border_color=border)
        bubble.grid(row=0, column=1 if is_out else 0, sticky="e" if is_out else "w", padx=6, pady=4)

        if not is_out:
            ctk.CTkLabel(bubble, text=sender, font=ui_font(10, "bold"), text_color=COLORS["accent"]).pack(anchor="w", padx=12, pady=(8, 0))
        msg = ctk.CTkLabel(bubble, text=text, font=ui_font(13), text_color=COLORS["text"],
                           justify="left", anchor="w", wraplength=520)
        msg.pack(anchor="w", padx=12, pady=(6 if is_out else 2, 4))

        meta_parts = [timestamp]
        if is_out and status:
            meta_parts.append(status.upper())
        meta = "  •  ".join(meta_parts)
        meta_color = COLORS["muted"]
        if status == "failed":
            meta_color = COLORS["error"]
        elif status == "pending":
            meta_color = COLORS["pending"]
        elif status == "sent":
            meta_color = COLORS["text_secondary"]
        ctk.CTkLabel(bubble, text=meta, font=mono_font(9), text_color=meta_color).pack(anchor="e" if is_out else "w", padx=12, pady=(0, 8))


class TransferCard(ctk.CTkFrame):
    def __init__(self, master, task: dict, on_pause: Callable[[str], None], on_resume: Callable[[str], None],
                 on_cancel: Callable[[str], None], on_open_folder: Callable[[str], None]):
        super().__init__(master, corner_radius=12, border_width=1, fg_color=COLORS["card"], border_color=COLORS["border"])
        self.task_id = task["task_id"]
        self.grid_columnconfigure(0, weight=1)

        direction = "↑" if task.get("direction") == "send" else "↓"
        name = task.get("file_name", "file")
        peer = task.get("peer_name", "peer")
        status = task.get("status", "queued")
        pct = float(task.get("percent", 0.0) or 0.0)
        bytes_done = int(task.get("bytes_done", 0) or 0)
        total = int(task.get("total_size", 0) or 0)

        top = ctk.CTkFrame(self, fg_color="transparent")
        top.grid(row=0, column=0, sticky="ew", padx=10, pady=(10, 4))
        top.grid_columnconfigure(1, weight=1)
        ctk.CTkLabel(top, text=direction, font=ui_font(16, "bold"),
                     text_color=COLORS["accent"] if direction == "↑" else COLORS["accent_2"]).grid(row=0, column=0, padx=(0, 8))
        name_lbl = ctk.CTkLabel(top, text=self._truncate(name, 28), font=ui_font(12, "bold"), text_color=COLORS["text"], anchor="w")
        name_lbl.grid(row=0, column=1, sticky="w")
        badge_color = self._status_color(status)
        self.badge = ctk.CTkLabel(top, text=status.upper(), font=mono_font(9, "bold"), text_color=badge_color)
        self.badge.grid(row=0, column=2, sticky="e")

        meta = f"{peer}  •  {self._fmt_size(bytes_done)} / {self._fmt_size(total)}"
        ctk.CTkLabel(self, text=meta, font=mono_font(10), text_color=COLORS["text_secondary"], anchor="w").grid(row=1, column=0, sticky="ew", padx=10)

        self.progress = ctk.CTkProgressBar(self, height=8, corner_radius=999, fg_color="#0A1220",
                                           progress_color=self._status_color(status))
        self.progress.grid(row=2, column=0, sticky="ew", padx=10, pady=(8, 4))
        self.progress.set(max(0.0, min(1.0, pct / 100.0)))

        bottom = ctk.CTkFrame(self, fg_color="transparent")
        bottom.grid(row=3, column=0, sticky="ew", padx=10, pady=(0, 10))
        bottom.grid_columnconfigure(0, weight=1)
        err = task.get("error_message") or ""
        detail = err if err and status in ("failed", "rejected", "cancelled") else f"{pct:.1f}%"
        ctk.CTkLabel(bottom, text=self._truncate(detail, 40), font=mono_font(9), text_color=COLORS["muted"] if not err else COLORS["error"], anchor="w").grid(row=0, column=0, sticky="w")

        btns = ctk.CTkFrame(bottom, fg_color="transparent")
        btns.grid(row=0, column=1, sticky="e")
        if status == "active":
            ctk.CTkButton(btns, text="Pause", width=54, height=24, font=ui_font(10), fg_color="#22314F", hover_color="#2B3D61",
                          command=lambda: on_pause(self.task_id)).pack(side="left", padx=(0, 4))
            ctk.CTkButton(btns, text="Cancel", width=54, height=24, font=ui_font(10), fg_color="#3A1E24", hover_color="#5A2832",
                          command=lambda: on_cancel(self.task_id)).pack(side="left")
        elif status == "paused":
            ctk.CTkButton(btns, text="Resume", width=58, height=24, font=ui_font(10), fg_color=COLORS["accent_tint"], hover_color="#12465A",
                          text_color=COLORS["accent"], command=lambda: on_resume(self.task_id)).pack(side="left", padx=(0, 4))
            ctk.CTkButton(btns, text="Cancel", width=54, height=24, font=ui_font(10), fg_color="#3A1E24", hover_color="#5A2832",
                          command=lambda: on_cancel(self.task_id)).pack(side="left")
        elif status == "completed" and task.get("direction") == "recv":
            ctk.CTkButton(btns, text="Open Folder", width=84, height=24, font=ui_font(10), fg_color="#16283A", hover_color="#203A55",
                          command=lambda: on_open_folder(self.task_id)).pack(side="left")

    @staticmethod
    def _status_color(status: str) -> str:
        return {
            "completed": COLORS["online"],
            "active": COLORS["accent"],
            "queued": COLORS["text_secondary"],
            "paused": COLORS["pending"],
            "failed": COLORS["error"],
            "cancelled": COLORS["error"],
            "rejected": COLORS["error"],
        }.get(status, COLORS["muted"])

    @staticmethod
    def _truncate(s: str, n: int) -> str:
        return s if len(s) <= n else s[: n - 1] + "…"

    @staticmethod
    def _fmt_size(n: int) -> str:
        size = float(max(0, n))
        for unit in ("B", "KB", "MB", "GB", "TB"):
            if size < 1024 or unit == "TB":
                if unit == "B":
                    return f"{int(size)} {unit}"
                return f"{size:.1f} {unit}"
            size /= 1024
        return f"{size:.1f} PB"


class BridgePill(ctk.CTkFrame):
    """Compact top-bar pill: status dot + clickable Mobile Link label."""

    def __init__(self, master, command: Optional[Callable[[], None]] = None, **kwargs):
        super().__init__(
            master, fg_color=COLORS["card"], corner_radius=999,
            border_width=1, border_color=COLORS["border"], **kwargs
        )
        self._dot = StatusDot(self, color=COLORS["muted"], size=9)
        self._dot.pack(side="left", padx=(10, 4), pady=6)
        self._button = ctk.CTkButton(
            self, text="MOBILE LINK", width=104, height=28, font=mono_font(9, "bold"),
            fg_color=COLORS["card"], hover_color=COLORS["card_hover"],
            border_width=0, command=command,
        )
        self._button.pack(side="left", pady=2)
        self._count = ctk.CTkLabel(self, text="", font=mono_font(9, "bold"), text_color=COLORS["online"])
        self._count.pack(side="left", padx=(0, 10))

    def set_state(self, active: bool, clients: int = 0) -> None:
        self._dot.set_color(COLORS["online"] if active else COLORS["muted"])
        self._count.configure(text=(str(clients) if active else ""))


def build_qr_image(url: str):
    """Build a high-contrast QR image (Tk-free; safe to call in tests).

    Uses a white quiet zone so phone cameras can scan it reliably.  The
    ``qrcode`` dependency is imported lazily so importing the GUI never
    fails just because the optional web companion extras are missing.
    """
    from PIL import Image  # local import keeps module import light
    import qrcode

    qr = qrcode.QRCode(
        version=None,
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=6,
        border=3,
    )
    qr.add_data(url)
    qr.make(fit=True)
    image = qr.make_image(fill_color="black", back_color="white")
    return image.convert("RGB")
