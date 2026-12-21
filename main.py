"""
main.py
-------
ConnectShare - Peer-to-Peer LAN File & Messaging Application
==============================================================

Entry point. Responsibilities:
  1. Resolve the project's base directory so config/logs/downloads
     paths work regardless of the current working directory.
  2. Initialize logging.
  3. Load (or create) the JSON configuration.
  4. Launch the CustomTkinter GUI, which wires up networking,
     discovery, chat, and file-transfer subsystems internally.

Run with:
    python main.py

Every device that runs this script becomes both a client and a server:
  - PeerServer listens for inbound TCP connections from other peers.
  - PeerDiscovery broadcasts/listens for UDP announcements so peers
    find each other automatically.
There is no central coordinating server anywhere in this architecture.
"""

from __future__ import annotations

import argparse
import os
import sys
import traceback
from pathlib import Path


def _configure_tcl_tk() -> str | None:
    """Locate Tcl/Tk under sys.base_prefix and set env vars only when safe.

    This avoids init.tcl version mismatches on Windows installs where Python
    can see an incompatible system/global Tcl installation.
    """
    base = Path(getattr(sys, "base_prefix", sys.prefix))
    tcl_root = base / "tcl"
    if not tcl_root.is_dir():
        return None

    def _pick(pattern: str, required_file: str) -> Path | None:
        candidates = sorted(tcl_root.glob(pattern), reverse=True)
        for candidate in candidates:
            if candidate.is_dir() and (candidate / required_file).exists():
                return candidate
        return None

    tcl_dir = _pick("tcl8*", "init.tcl") or _pick("tcl*", "init.tcl")
    tk_dir = _pick("tk8*", "tk.tcl") or _pick("tk*", "tk.tcl")
    if not tcl_dir or not tk_dir:
        return None

    # Only set when unset and valid.
    os.environ.setdefault("TCL_LIBRARY", str(tcl_dir))
    os.environ.setdefault("TK_LIBRARY", str(tk_dir))
    return f"TCL_LIBRARY={os.environ.get('TCL_LIBRARY')} TK_LIBRARY={os.environ.get('TK_LIBRARY')}"


def _parse_args(base_dir: Path) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="ConnectShare LAN peer")
    parser.add_argument("--config", default=str(base_dir / "config" / "settings.json"),
                        help="Path to settings JSON file")
    parser.add_argument("--username", help="Override configured username")
    parser.add_argument("--device-id", help="Override configured device_id (for isolated local testing)")
    parser.add_argument("--device-name", help="Override configured device name")
    parser.add_argument("--tcp-port", type=int, help="Override TCP listen port")
    parser.add_argument("--discovery-port", type=int, help="Override UDP discovery port")
    parser.add_argument("--local-test", action="store_true",
                        help="Enable localhost loopback discovery announcements for same-machine testing")
    parser.add_argument("--enable-web", action="store_true",
                        help="Start the optional FastAPI Mobile Bridge on launch (off by default)")
    parser.add_argument("--web-port", type=int, default=8080,
                        help="Mobile Bridge HTTP port (default: 8080)")
    parser.add_argument("--web-host", help="Override Mobile Bridge bind host "
                                           "(default: 127.0.0.1 with --local-test, else 0.0.0.0)")
    parser.add_argument("--web-token", help="Override the ephemeral Mobile Bridge pairing token")
    parser.add_argument("--data-dir", help="Directory for logs/history (isolates instances on one machine)")
    parser.add_argument("--download-dir", help="Override download folder")
    return parser.parse_args()


def _show_startup_error(message: str) -> None:
    # Best-effort GUI error dialog; falls back to stderr.
    try:
        import tkinter as tk
        from tkinter import messagebox

        root = tk.Tk()
        root.withdraw()
        messagebox.showerror("ConnectShare startup error", message)
        root.destroy()
    except Exception:
        print(message, file=sys.stderr)


def main() -> None:
    base_dir = Path(__file__).resolve().parent
    if str(base_dir) not in sys.path:
        sys.path.insert(0, str(base_dir))

    args = _parse_args(base_dir)
    config_path = Path(args.config).expanduser()
    if not config_path.is_absolute():
        config_path = (base_dir / config_path).resolve()

    data_dir = Path(args.data_dir).expanduser() if args.data_dir else base_dir
    if not data_dir.is_absolute():
        data_dir = (base_dir / data_dir).resolve()
    logs_dir = data_dir / "logs"

    tcl_note = _configure_tcl_tk()

    from utils.logger import setup_logger
    from utils.config_manager import ConfigManager

    logger = setup_logger(logs_dir)
    logger.info("Starting ConnectShare")
    logger.info("Config path: %s", config_path)
    logger.info("Data dir: %s", data_dir)
    if tcl_note:
        logger.info("Tcl/Tk configured: %s", tcl_note)
    else:
        logger.info("Tcl/Tk env not overridden (using Python defaults or existing env)")

    config_manager = ConfigManager(config_path)
    overrides = {}
    if args.username:
        overrides["username"] = args.username
    if args.device_id:
        overrides["device_id"] = args.device_id
    if args.device_name:
        overrides["device_name"] = args.device_name
    if args.tcp_port is not None:
        overrides["tcp_port"] = args.tcp_port
    if args.discovery_port is not None:
        overrides["discovery_port"] = args.discovery_port
    if args.download_dir:
        download_dir = Path(args.download_dir).expanduser()
        if not download_dir.is_absolute():
            download_dir = (base_dir / download_dir).resolve()
        overrides["download_folder"] = str(download_dir)
    if overrides:
        # Apply CLI overrides in-memory only so default config/settings.json is not mutated
        # when launching isolated test instances.
        config_manager.apply_overrides(**overrides)

    web_host = args.web_host or ("127.0.0.1" if args.local_test else "0.0.0.0")
    try:
        from gui.app import ConnectShareApp
        app = ConnectShareApp(
            base_dir=base_dir,
            config_manager=config_manager,
            data_dir=data_dir,
            local_test=args.local_test,
            web_enabled=args.enable_web,
            web_port=args.web_port,
            web_host=web_host,
            web_token=args.web_token,
        )
        app.mainloop()
    except Exception as exc:
        logger.exception("Fatal error in ConnectShare GUI")
        traceback.print_exc()
        _show_startup_error(f"ConnectShare failed to start:\n\n{exc}\n\nSee log: {logs_dir / 'connectshare.log'}")
        raise SystemExit(1)
    finally:
        logger.info("ConnectShare shut down")


if __name__ == "__main__":
    main()
