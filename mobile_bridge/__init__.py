"""mobile_bridge - optional FastAPI LAN Web Companion for ConnectShare.

Importing this package has no side effects: no servers are started, no
network ports are opened and no configuration files are written.  The
desktop application opts in explicitly via ``--enable-web`` or the
"Mobile Link" HUD control.
"""

from __future__ import annotations

__all__ = ["__version__"]

__version__ = "1.0.0"
