"""
peer_discovery.py
------------------
Implements automatic LAN peer discovery using periodic UDP broadcast
announcements - no central server involved. Every device:

  1. Periodically broadcasts a small JSON "ANNOUNCE" datagram containing
     its id, username, device name, IP, and TCP port.
  2. Listens for other devices' announcements and maintains a live table
     of known peers with online/offline status based on last-seen time.
  3. Periodically sweeps the table, flipping peers to OFFLINE once they
     go quiet for longer than `peer_timeout_sec`.

All shared state (the peer table) lives on the PeerDiscovery instance
behind a lock - there are no module-level globals.
"""

from __future__ import annotations

import json
import logging
import socket
import threading
import time
from dataclasses import dataclass, field
from typing import Callable, Dict, Optional

from utils.helpers import get_broadcast_targets, get_local_ip

logger = logging.getLogger("ConnectShare.Discovery")


@dataclass
class PeerInfo:
    peer_id: str
    username: str
    device_name: str
    ip: str
    tcp_port: int
    last_seen: float = field(default_factory=time.time)
    status: str = "online"  # "online" | "offline"


PeerUpdateCallback = Callable[[Dict[str, PeerInfo]], None]


class PeerDiscovery:
    """Manages UDP broadcast/listen threads and the live peer table."""

    def __init__(
        self,
        device_id: str,
        username: str,
        device_name: str,
        tcp_port: int,
        discovery_port: int,
        broadcast_interval_sec: float = 3.0,
        peer_timeout_sec: float = 10.0,
        on_update: Optional[PeerUpdateCallback] = None,
        local_test: bool = False,
    ) -> None:
        self._device_id = device_id
        self._username = username
        self._device_name = device_name
        self._tcp_port = tcp_port
        self._discovery_port = discovery_port
        self._broadcast_interval = broadcast_interval_sec
        self._peer_timeout = peer_timeout_sec
        self._on_update = on_update
        self._local_test = local_test

        self._local_ip = get_local_ip()
        self._broadcast_targets = get_broadcast_targets(self._local_ip, include_loopback=local_test)
        self._broadcast_addr = ", ".join(self._broadcast_targets) if self._broadcast_targets else "<none>"

        self._peers: Dict[str, PeerInfo] = {}
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._last_bcast_error: dict[str, float] = {}

        self._broadcast_sock: Optional[socket.socket] = None
        self._listen_sock: Optional[socket.socket] = None
        self._threads: list[threading.Thread] = []

    # ------------------------------------------------------------------ #
    # Lifecycle
    # ------------------------------------------------------------------ #
    def start(self) -> None:
        self._stop_event.clear()

        self._broadcast_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._broadcast_sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)

        self._listen_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._listen_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._listen_sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        self._listen_sock.bind(("", self._discovery_port))
        self._listen_sock.settimeout(1.0)

        t_bcast = threading.Thread(target=self._broadcast_loop, name="DiscoveryBroadcast", daemon=True)
        t_listen = threading.Thread(target=self._listen_loop, name="DiscoveryListen", daemon=True)
        t_sweep = threading.Thread(target=self._sweep_loop, name="DiscoverySweep", daemon=True)

        self._threads = [t_bcast, t_listen, t_sweep]
        for t in self._threads:
            t.start()

        logger.info("Discovery started on %s (broadcast %s), port %d, local_test=%s",
                    self._local_ip, self._broadcast_addr, self._discovery_port, self._local_test)

    def stop(self) -> None:
        self._stop_event.set()
        for sock in (self._broadcast_sock, self._listen_sock):
            if sock:
                try:
                    sock.close()
                except OSError:
                    pass
        for t in self._threads:
            t.join(timeout=2.0)
        logger.info("Discovery stopped")

    # ------------------------------------------------------------------ #
    # Public accessors
    # ------------------------------------------------------------------ #
    def get_peers(self) -> Dict[str, PeerInfo]:
        with self._lock:
            return dict(self._peers)

    @property
    def local_ip(self) -> str:
        return self._local_ip

    # ------------------------------------------------------------------ #
    # Worker loops
    # ------------------------------------------------------------------ #
    def _broadcast_loop(self) -> None:
        payload = {
            "type": "ANNOUNCE",
            "id": self._device_id,
            "username": self._username,
            "device_name": self._device_name,
            "tcp_port": self._tcp_port,
        }
        while not self._stop_event.is_set():
            targets = list(self._broadcast_targets)
            # Refresh targets occasionally? keep simple: compute once at start; local-test uses explicit loopback.
            if not targets:
                # Nothing to broadcast to (e.g., only loopback and not in local-test). Sleep quietly.
                self._stop_event.wait(self._broadcast_interval)
                continue
            try:
                message = json.dumps(payload).encode("utf-8")
            except Exception:
                logger.exception("Failed to encode discovery announcement")
                self._stop_event.wait(self._broadcast_interval)
                continue

            for target in targets:
                try:
                    self._broadcast_sock.sendto(message, (target, self._discovery_port))
                except OSError as exc:
                    self._log_broadcast_error(target, exc)
            self._stop_event.wait(self._broadcast_interval)

    def _log_broadcast_error(self, target: str, exc: OSError) -> None:
        # Rate-limit repeated errors per target to avoid log flooding when offline/VPN/down.
        now = time.monotonic()
        key = f"{target}:{getattr(exc, 'winerror', None) or getattr(exc, 'errno', None) or type(exc).__name__}"
        last = self._last_bcast_error.get(key, 0.0)
        if now - last >= 30.0:
            self._last_bcast_error[key] = now
            logger.warning("Discovery broadcast to %s failed: %s", target, exc)
        else:
            logger.debug("Discovery broadcast to %s failed (suppressed): %s", target, exc)

    def _listen_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                data, addr = self._listen_sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break

            try:
                msg = json.loads(data.decode("utf-8"))
            except (json.JSONDecodeError, UnicodeDecodeError):
                continue

            if msg.get("type") != "ANNOUNCE":
                continue
            peer_id = msg.get("id")
            if not peer_id or peer_id == self._device_id:
                continue  # ignore our own broadcast

            peer_ip = addr[0]
            try:
                peer_tcp_port = int(msg.get("tcp_port", 0))
            except (TypeError, ValueError):
                continue
            if not (1 <= peer_tcp_port <= 65535):
                continue

            peer = PeerInfo(
                peer_id=peer_id,
                username=str(msg.get("username", "Unknown")),
                device_name=str(msg.get("device_name", "Unknown")),
                ip=peer_ip,
                tcp_port=peer_tcp_port,
                last_seen=time.time(),
                status="online",
            )
            with self._lock:
                self._peers[peer_id] = peer
            self._notify()

    def _sweep_loop(self) -> None:
        while not self._stop_event.is_set():
            self._stop_event.wait(2.0)
            changed = False
            now = time.time()
            with self._lock:
                for peer in self._peers.values():
                    is_stale = (now - peer.last_seen) > self._peer_timeout
                    new_status = "offline" if is_stale else "online"
                    if peer.status != new_status:
                        peer.status = new_status
                        changed = True
            if changed:
                self._notify()

    def _notify(self) -> None:
        if self._on_update:
            self._on_update(self.get_peers())