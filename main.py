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

import sys
import traceback
from pathlib import Path


def main() -> None:
    base_dir = Path(__file__).resolve().parent
    if str(base_dir) not in sys.path:
        sys.path.insert(0, str(base_dir))

    from utils.logger import setup_logger
    from utils.config_manager import ConfigManager

    logger = setup_logger(base_dir / "logs")
    logger.info("Starting ConnectShare")

    config_manager = ConfigManager(base_dir / "config" / "settings.json")

    try:
        from gui.app import ConnectShareApp
        app = ConnectShareApp(base_dir=base_dir, config_manager=config_manager)
        app.mainloop()
    except Exception:
        logger.exception("Fatal error in ConnectShare GUI")
        traceback.print_exc()
        raise
    finally:
        logger.info("ConnectShare shut down")


if __name__ == "__main__":
    main()