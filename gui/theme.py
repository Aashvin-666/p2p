from __future__ import annotations

# Centralized Obsidian HUD Command Center palette.
COLORS = {
    "bg": "#070B14",
    "panel": "#0E1626",
    "panel_alt": "#0B1220",
    "card": "#131E33",
    "card_hover": "#1A2842",
    "border": "#1B2942",
    "border_soft": "#22314F",
    "accent": "#00E5FF",
    "accent_hover": "#38ECFF",
    "accent_tint": "#0A2E3A",
    "accent_2": "#7C5CFF",
    "accent_2_tint": "#1B1738",
    "online": "#10B981",
    "pending": "#F59E0B",
    "error": "#EF4444",
    "offline": "#EF4444",
    "text": "#E6EDF7",
    "text_secondary": "#8FA3BF",
    "muted": "#5B6F8E",
    "input_bg": "#0F182A",
    "bubble_in": "#131E33",
    "bubble_out": "#0A2E3A",
    "selection": "#12324A",
    "desktop_badge": "#9FF6FF",
    "mobile_badge": "#C9BEFF",
    "view_only": "#8B7FD4",
}

FONT_UI = "Segoe UI"
FONT_MONO_CANDIDATES = ("Cascadia Mono", "Consolas", "Courier New")

def mono_font(size: int = 11, weight: str = "normal") -> tuple:
    # Tk will fall back gracefully if the family is missing on some systems.
    return (FONT_MONO_CANDIDATES[0], size, weight)

def ui_font(size: int = 11, weight: str = "normal") -> tuple:
    return (FONT_UI, size, weight)

APP_TITLE = "CONNECTSHARE"
APP_SUBTITLE = "P2P MESH"
