"""
peer_discovery.py
------------------
Implements active LAN discovery using UDP probes and announcements:

  1. Periodically sends an ``ANNOUNCE`` datagram on every directed broadcast
     target, and answers peer ``DISCOVER`` packets with a direct unicast
     ``ANNOUNCE`` reply.
  2. ``trigger_scan()`` sends an immediate ``DISCOVER`` probe across active
     interfaces plus any manually added peer IPs.
  3. Maintains a live peer table with online/stale/offline state and stores
     remote-bridge mobile entries advertised by other ConnectShare hosts.

No network password, pairing token, session cookie, or QR secret is ever
placed in a discovery packet, diagnostic, or log message.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import platform
import socket
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Optional

from utils.helpers import get_local_ip, list_local_ipv4_interfaces

logger = logging.getLogger("ConnectShare.Discovery")

MAX_RELAYED_DEVICES = 8
MAX_DISCOVERY_FIELD = 64
MAX_ANNOUNCE_BYTES = 1200
SCAN_COOLDOWN_SEC = 1.5
REPLY_COOLDOWN_SEC = 1.0
NETWORK_REFRESH_SEC = 4.0


def _short_text(value: Any, limit: int = MAX_DISCOVERY_FIELD) -> str:
    text = "".join(ch for ch in str(value or "") if ord(ch) >= 32 and ord(ch) != 127)
    return text.strip()[:limit]


def _safe_port(value: Any) -> int | None:
    try:
        port = int(value)
    except (TypeError, ValueError):
        return None
    return port if 1 <= port <= 65535 else None


def _public_platform() -> str:
    system = platform.system() or "Unknown"
    return {"Windows": "Windows", "Darwin": "macOS", "Linux": "Linux"}.get(system, system[:16])


@dataclass
class PeerInfo:
    peer_id: str
    username: str
    device_name: str
    ip: str
    tcp_port: int
    last_seen: float = field(default_factory=time.time)
    status: str = "online"  # "online" | "stale" | "offline"
    discovery_port: int = 0
    device_type: str = "desktop"
    platform: str = ""
    bridge_enabled: bool = False
    source: str = "lan"
    via_host_id: str = ""
    via_host_name: str = ""
    reachable: bool = True
    relay_only: bool = False
    verified: bool = True

    def to_dict(self) -> dict:
        return {
            "peer_id": self.peer_id,
            "username": self.username,
            "device_name": self.device_name,
            "ip": self.ip,
            "tcp_port": self.tcp_port,
            "last_seen": self.last_seen,
            "status": self.status,
            "discovery_port": self.discovery_port,
            "device_type": self.device_type,
            "platform": self.platform,
            "bridge_enabled": self.bridge_enabled,
            "source": self.source,
            "via_host_id": self.via_host_id,
            "via_host_name": self.via_host_name,
            "reachable": self.reachable,
            "relay_only": self.relay_only,
            "verified": self.verified,
        }


PeerUpdateCallback = Callable[[Dict[str, PeerInfo]], None]
ConnectedDevicesProvider = Callable[[], list[dict]]


class PeerDiscovery:
    """Manages active UDP discovery, the peer table, and interface changes."""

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
        connected_devices_provider: Optional[ConnectedDevicesProvider] = None,
    ) -> None:
        self._device_id = str(device_id)
        self._username = str(username)
        self._device_name = str(device_name)
        self._tcp_port = int(tcp_port)
        self._discovery_port = int(discovery_port)
        self._broadcast_interval = float(broadcast_interval_sec)
        self._peer_timeout = float(peer_timeout_sec)
        self._on_update = on_update
        self._local_test = bool(local_test)
        self._connected_devices_provider = connected_devices_provider

        self._interfaces = list_local_ipv4_interfaces()
        self._local_ip = get_local_ip() if not self._interfaces else self._interfaces[0]["ip"]
        self._broadcast_targets = self._derive_broadcast_targets()
        self._broadcast_addr = ", ".join(self._broadcast_targets) if self._broadcast_targets else "<none>"

        self._peers: Dict[str, PeerInfo] = {}
        self._manual_peers: Dict[str, dict] = {}
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._last_bcast_error: dict[str, float] = {}
        self._last_broadcast_error = ""
        self._last_network_refresh = 0.0
        self._last_scan_at: float | None = None
        self._last_scan_attempt = 0.0
        self._last_reply_at: dict[str, float] = {}

        self._broadcast_sock: Optional[socket.socket] = None
        self._listen_sock: Optional[socket.socket] = None
        self._threads: list[threading.Thread] = []

    # ------------------------------------------------------------------ #
    # Lifecycle
    # ------------------------------------------------------------------ #
    def start(self) -> None:
        with self._lock:
            if self._threads:
                return
            self._stop_event.clear()

            broadcast_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            broadcast_sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            self._broadcast_sock = broadcast_sock

            listen_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            listen_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            reuse_port = getattr(socket, "SO_REUSEPORT", None)
            if reuse_port is not None:
                try:
                    listen_sock.setsockopt(socket.SOL_SOCKET, reuse_port, 1)
                except OSError:
                    pass
            listen_sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            try:
                listen_sock.bind(("", self._discovery_port))
            except OSError:
                broadcast_sock.close()
                self._broadcast_sock = None
                listen_sock.close()
                raise
            listen_sock.settimeout(1.0)
            self._listen_sock = listen_sock

            self._refresh_network_locked()

            threads = [
                threading.Thread(target=self._broadcast_loop, name="DiscoveryBroadcast", daemon=True),
                threading.Thread(target=self._listen_loop, name="DiscoveryListen", daemon=True),
                threading.Thread(target=self._sweep_loop, name="DiscoverySweep", daemon=True),
            ]
            self._threads = threads

        for thread in threads:
            thread.start()
        logger.info(
            "Discovery started on %s (broadcast %s), port %d, local_test=%s",
            self._local_ip, self._broadcast_addr, self._discovery_port, self._local_test,
        )

    def stop(self) -> None:
        self._stop_event.set()
        with self._lock:
            sockets = (self._broadcast_sock, self._listen_sock)
            threads = list(self._threads)
        for sock in sockets:
            if sock:
                try:
                    sock.close()
                except OSError:
                    pass
        for thread in threads:
            thread.join(timeout=2.0)
        with self._lock:
            self._broadcast_sock = None
            self._listen_sock = None
            self._threads = []
        logger.info("Discovery stopped")

    # ------------------------------------------------------------------ #
    # Public accessors
    # ------------------------------------------------------------------ #
    def get_peers(self) -> Dict[str, PeerInfo]:
        with self._lock:
            return dict(self._peers)

    @property
    def local_ip(self) -> str:
        with self._lock:
            return self._local_ip

    def set_connected_devices_provider(self, provider: Optional[ConnectedDevicesProvider]) -> None:
        with self._lock:
            self._connected_devices_provider = provider

    # ------------------------------------------------------------------ #
    # Active discovery API
    # ------------------------------------------------------------------ #
    def refresh(self) -> dict:
        """Re-evaluate local interfaces and broadcast targets immediately."""
        with self._lock:
            return self._refresh_network_locked()

    def trigger_scan(self, wait_sec: float = 0.0) -> dict:
        """Send immediate DISCOVER probes and return the current snapshot."""
        now_mono = time.monotonic()
        with self._lock:
            if now_mono - self._last_scan_attempt < SCAN_COOLDOWN_SEC:
                return {
                    **self._snapshot_locked(),
                    "peers": {pid: p.to_dict() for pid, p in self._peers.items()},
                    "scan_triggered": False,
                    "rate_limited": True,
                    "scanned_at": self._last_scan_at,
                    "targets": list(self._broadcast_targets),
                    "interfaces": [dict(item) for item in self._interfaces],
                    "last_error": self._last_broadcast_error,
                }
            self._last_scan_attempt = now_mono
            self._refresh_network_locked()
            packet = self._packet_locked("DISCOVER")
            targets = list(self._broadcast_targets)
            manual = list(self._manual_peers.values())
            interfaces = [dict(item) for item in self._interfaces]
            local_ip = self._local_ip
            sock = self._broadcast_sock

        self._send_to_targets(packet, targets, sock=sock)
        for item in manual:
            self._send_probe(packet, item["ip"], item["discovery_port"], sock=sock)

        scanned_at = time.time()
        with self._lock:
            self._last_scan_at = scanned_at

        if wait_sec > 0:
            deadline = time.monotonic() + min(1.5, float(wait_sec))
            while time.monotonic() < deadline:
                time.sleep(0.05)

        with self._lock:
            return {
                **self._snapshot_locked(),
                "peers": {pid: p.to_dict() for pid, p in self._peers.items()},
                "scan_triggered": True,
                "rate_limited": False,
                "scanned_at": scanned_at,
                "targets": list(self._broadcast_targets),
                "interfaces": [dict(item) for item in self._interfaces],
                "last_error": self._last_broadcast_error,
            }

    def add_manual_peer(self, ip: str, tcp_port: int | None = None,
                        discovery_port: int | None = None) -> dict:
        """Validate and probe a manually entered IPv4 peer address."""
        try:
            ip_obj = ipaddress.IPv4Address(str(ip or "").strip())
        except ValueError:
            raise ValueError("Enter a valid IPv4 address")
        clean_ip = str(ip_obj)
        clean_tcp = _safe_port(tcp_port) if tcp_port is not None else None
        clean_discovery = _safe_port(discovery_port) if discovery_port is not None else self._discovery_port
        if tcp_port is not None and clean_tcp is None:
            raise ValueError("TCP port must be between 1 and 65535")
        if discovery_port is not None and clean_discovery is None:
            raise ValueError("Discovery port must be between 1 and 65535")

        peer_key = f"manual:{clean_ip}"
        with self._lock:
            now = time.time()
            existing = self._peers.get(peer_key)
            peer = existing or PeerInfo(
                peer_id=peer_key,
                username="Manual probe",
                device_name=clean_ip,
                ip=clean_ip,
                tcp_port=clean_tcp or self._tcp_port,
                last_seen=now,
                status="stale",
                discovery_port=int(clean_discovery),
                device_type="desktop",
                source="lan",
                verified=False,
            )
            self._peers[peer_key] = peer
            self._manual_peers[peer_key] = {
                "ip": clean_ip,
                "tcp_port": clean_tcp,
                "discovery_port": int(clean_discovery),
                "added_at": now,
            }
            packet = self._packet_locked("DISCOVER")
            sock = self._broadcast_sock
            self._last_scan_at = now

        self._send_probe(packet, clean_ip, int(clean_discovery), sock=sock)
        return {"ok": True, "ip": clean_ip, "peer_id": peer_key, "verified": False}

    def get_diagnostics(self) -> dict:
        with self._lock:
            online = sum(1 for peer in self._peers.values() if peer.status == "online")
            stale = sum(1 for peer in self._peers.values() if peer.status == "stale")
            offline = sum(1 for peer in self._peers.values() if peer.status == "offline")
            return {
                "local_ip": self._local_ip,
                "interfaces": [dict(item) for item in self._interfaces],
                "broadcast_targets": list(self._broadcast_targets),
                "tcp_port": self._tcp_port,
                "discovery_port": self._discovery_port,
                "local_test": self._local_test,
                "last_scan_at": self._last_scan_at,
                "last_broadcast_error": self._last_broadcast_error,
                "manual_targets": [
                    {"ip": item["ip"], "discovery_port": item["discovery_port"]}
                    for item in self._manual_peers.values()
                ],
                "peer_counts": {
                    "total": len(self._peers),
                    "online": online,
                    "stale": stale,
                    "offline": offline,
                    "remote_bridge": sum(1 for p in self._peers.values() if p.source == "remote_bridge"),
                    "manual_unverified": sum(1 for p in self._peers.values() if not p.verified),
                },
            }

    # ------------------------------------------------------------------ #
    # Packet construction / sending
    # ------------------------------------------------------------------ #
    def _connected_devices_locked(self) -> list[dict]:
        provider = self._connected_devices_provider
        if provider is None:
            return []
        try:
            devices = provider() or []
        except Exception:
            logger.exception("Connected-device provider failed")
            return []
        result: list[dict] = []
        for device in devices[:MAX_RELAYED_DEVICES]:
            if not isinstance(device, dict):
                continue
            peer_id = _short_text(device.get("virtual_peer_id") or device.get("peer_id"), 40)
            if not peer_id:
                continue
            device_type = _short_text(device.get("device_type"), 20) or "mobile"
            if device_type != "mobile":
                device_type = "mobile"
            result.append({
                "peer_id": peer_id,
                "username": _short_text(device.get("username") or "Unknown", 32),
                "device_name": _short_text(device.get("device_name") or "Mobile", 32),
                "device_type": device_type,
                "platform": _short_text(device.get("platform"), 24),
                "status": _short_text(device.get("status") or "online", 16),
                "last_seen": _short_text(device.get("last_seen") or "just now", 24),
            })
        return result

    def _packet_locked(self, packet_type: str) -> dict:
        packet = {
            "type": packet_type,
            "id": self._device_id,
            "username": _short_text(self._username, 32),
            "device_name": _short_text(self._device_name, 48),
            "tcp_port": self._tcp_port,
            "discovery_port": self._discovery_port,
            "device_type": "desktop",
            "platform": _public_platform(),
            "bridge_enabled": bool(self._connected_devices_provider is not None),
            "connected_devices": self._connected_devices_locked(),
            "ts": time.time(),
        }
        raw = json.dumps(packet, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        if len(raw) > MAX_ANNOUNCE_BYTES:
            packet["connected_devices"] = packet["connected_devices"][:4]
            raw = json.dumps(packet, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        if len(raw) > MAX_ANNOUNCE_BYTES:
            packet["connected_devices"] = []
        return packet

    def _send_to_targets(self, packet: dict, targets: list[str],
                         sock: Optional[socket.socket] = None) -> None:
        try:
            raw = json.dumps(packet, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        except Exception:
            logger.exception("Failed to encode discovery announcement")
            return
        if len(raw) > MAX_ANNOUNCE_BYTES:
            logger.warning("Discovery packet too large (%d bytes); dropping", len(raw))
            return
        sender = sock if sock is not None and not sock._closed else self._broadcast_sock  # type: ignore[attr-defined]
        if sender is None:
            return
        for target in targets:
            try:
                sender.sendto(raw, (target, self._discovery_port))
            except OSError as exc:
                self._log_broadcast_error(target, exc)

    def _send_probe(self, packet: dict, ip: str, discovery_port: int,
                    sock: Optional[socket.socket] = None) -> None:
        try:
            raw = json.dumps(packet, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        except Exception:
            return
        sender = sock if sock is not None and not sock._closed else self._broadcast_sock  # type: ignore[attr-defined]
        if sender is None:
            return
        try:
            sender.sendto(raw, (ip, discovery_port))
        except OSError as exc:
            self._log_broadcast_error(ip, exc)

    def _send_announce_reply(self, addr: tuple[str, int], packet: dict) -> None:
        try:
            raw = json.dumps(packet, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        except Exception:
            return
        sock = self._broadcast_sock
        if sock is None:
            return
        try:
            sock.sendto(raw, addr)
        except OSError as exc:
            self._log_broadcast_error(addr[0], exc)

    def _refresh_network_locked(self) -> dict:
        now = time.monotonic()
        if self._interfaces and (now - self._last_network_refresh) < NETWORK_REFRESH_SEC:
            return {
                "interfaces": [dict(item) for item in self._interfaces],
                "local_ip": self._local_ip,
                "broadcast_targets": list(self._broadcast_targets),
            }
        interfaces = list_local_ipv4_interfaces()
        local_ip = interfaces[0]["ip"] if interfaces else get_local_ip()
        changed = (
            [(item["ip"], item["broadcast_addr"]) for item in interfaces]
            != [(item["ip"], item["broadcast_addr"]) for item in self._interfaces]
            or local_ip != self._local_ip
        )
        self._interfaces = interfaces
        self._local_ip = local_ip
        self._broadcast_targets = self._derive_broadcast_targets()
        self._broadcast_addr = ", ".join(self._broadcast_targets) if self._broadcast_targets else "<none>"
        self._last_network_refresh = now
        if changed:
            logger.info("Discovery network changed: local=%s targets=%s", local_ip, self._broadcast_targets)
        return {
            "interfaces": [dict(item) for item in interfaces],
            "local_ip": local_ip,
            "broadcast_targets": list(self._broadcast_targets),
        }

    def _derive_broadcast_targets(self) -> list[str]:
        targets: list[str] = []
        seen: set[str] = set()
        for entry in self._interfaces:
            target = entry["broadcast_addr"]
            if target and target not in seen:
                seen.add(target)
                targets.append(target)
        if not targets:
            derived = self._local_ip
            try:
                import ipaddress as _ipaddress

                parsed = _ipaddress.IPv4Address(derived)
                if not (parsed.is_loopback or parsed.is_link_local or parsed.is_unspecified):
                    targets.append("255.255.255.255")
            except ValueError:
                pass
        if self._local_test and "127.0.0.1" not in targets:
            targets.append("127.0.0.1")
        return targets

    def _log_broadcast_error(self, target: str, exc: OSError) -> None:
        now = time.monotonic()
        key = f"{target}:{getattr(exc, 'winerror', None) or getattr(exc, 'errno', None) or type(exc).__name__}"
        last = self._last_bcast_error.get(key, 0.0)
        if now - last >= 30.0:
            self._last_bcast_error[key] = now
            self._last_broadcast_error = str(exc)[:200]
            logger.warning("Discovery broadcast to %s failed: %s", target, exc)
        else:
            logger.debug("Discovery broadcast to %s failed (suppressed): %s", target, exc)

    # ------------------------------------------------------------------ #
    # Worker loops
    # ------------------------------------------------------------------ #
    def _broadcast_loop(self) -> None:
        while not self._stop_event.is_set():
            with self._lock:
                self._refresh_network_locked()
                packet = self._packet_locked("ANNOUNCE")
                targets = list(self._broadcast_targets)
            self._send_to_targets(packet, targets)
            self._stop_event.wait(self._broadcast_interval)

    def _listen_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                data, addr = self._listen_sock.recvfrom(4096) if self._listen_sock else (b"", ("", 0))
            except socket.timeout:
                continue
            except OSError:
                break
            if not data:
                continue
            try:
                msg = json.loads(data.decode("utf-8"))
            except (json.JSONDecodeError, UnicodeDecodeError):
                continue
            if not isinstance(msg, dict):
                continue
            packet_type = msg.get("type")
            if packet_type not in ("ANNOUNCE", "DISCOVER"):
                continue
            self._handle_packet(msg, addr, packet_type)

    def _handle_packet(self, msg: dict, addr: tuple[str, int], packet_type: str) -> None:
        peer_id = _short_text(msg.get("id"), 80)
        if not peer_id or peer_id == self._device_id:
            return  # preserve self-filter
        peer_ip = _short_text(addr[0], 64)
        if not peer_ip:
            return
        sender_discovery_port = _safe_port(msg.get("discovery_port")) or self._discovery_port
        peer_tcp_port = _safe_port(msg.get("tcp_port"))
        if peer_tcp_port is None:
            return

        with self._lock:
            now = time.time()
            peer = PeerInfo(
                peer_id=peer_id,
                username=_short_text(msg.get("username") or "Unknown", 32),
                device_name=_short_text(msg.get("device_name") or "Unknown", 48),
                ip=peer_ip,
                tcp_port=peer_tcp_port,
                last_seen=now,
                status="online",
                discovery_port=sender_discovery_port,
                device_type=_short_text(msg.get("device_type") or "desktop", 20) or "desktop",
                platform=_short_text(msg.get("platform"), 24),
                bridge_enabled=bool(msg.get("bridge_enabled", False)),
                source="lan",
                verified=True,
            )
            self._peers[peer_id] = peer
            self._update_relayed_mobiles_locked(peer_id, peer, msg.get("connected_devices"))

            reply_allowed = True
            if packet_type == "DISCOVER":
                last_reply = self._last_reply_at.get(peer_id, 0.0)
                reply_allowed = (now - last_reply) >= REPLY_COOLDOWN_SEC
                if reply_allowed:
                    self._last_reply_at[peer_id] = now
            reply_packet = self._packet_locked("ANNOUNCE") if reply_allowed else None

        if reply_packet is not None:
            self._send_announce_reply((peer_ip, sender_discovery_port), reply_packet)
        self._notify()

    def _update_relayed_mobiles_locked(self, host_id: str, host_peer: PeerInfo, devices: Any) -> None:
        advertised: dict[str, dict] = {}
        if isinstance(devices, list):
            for item in devices[:MAX_RELAYED_DEVICES]:
                if not isinstance(item, dict):
                    continue
                virtual_id = _short_text(item.get("peer_id"), 40)
                if not virtual_id or not virtual_id.startswith("mobile:"):
                    continue
                advertised[virtual_id] = item
                now = time.time()
                existing = self._peers.get(virtual_id)
                username = _short_text(item.get("username") or "Unknown", 32)
                device_name = _short_text(item.get("device_name") or "Mobile", 32)
                if existing is None:
                    existing = PeerInfo(
                        peer_id=virtual_id,
                        username=username,
                        device_name=device_name,
                        ip="",
                        tcp_port=0,
                        last_seen=now,
                        status="online",
                        device_type="mobile",
                        platform=_short_text(item.get("platform"), 24) or "Mobile Browser",
                        source="remote_bridge",
                        via_host_id=host_id,
                        via_host_name=host_peer.device_name or host_peer.username,
                        reachable=False,
                        relay_only=True,
                        verified=True,
                    )
                    self._peers[virtual_id] = existing
                else:
                    existing.username = username
                    existing.device_name = device_name
                    existing.status = "online" if _short_text(item.get("status"), 16) == "online" else "stale"
                    existing.platform = _short_text(item.get("platform"), 24) or existing.platform
                    existing.device_type = "mobile"
                    existing.source = "remote_bridge"
                    existing.via_host_id = host_id
                    existing.via_host_name = host_peer.device_name or host_peer.username
                    existing.reachable = False
                    existing.relay_only = True
                    existing.verified = True

        now_epoch = time.time()
        timeout = max(self._peer_timeout * 2.0, 20.0)
        for peer_id, peer in list(self._peers.items()):
            if peer.source != "remote_bridge" or peer.via_host_id != host_id:
                continue
            if peer_id in advertised:
                peer.last_seen = now_epoch
                continue
            if (now_epoch - peer.last_seen) >= timeout:
                self._peers.pop(peer_id, None)

    def _sweep_loop(self) -> None:
        while not self._stop_event.is_set():
            self._stop_event.wait(2.0)
            changed = False
            now = time.time()
            with self._lock:
                for peer in self._peers.values():
                    if peer.relay_only and peer.status != "online":
                        new_status = "stale" if (now - peer.last_seen) <= 20.0 else "offline"
                    elif peer.verified is False:
                        new_status = "stale"
                    else:
                        age = now - peer.last_seen
                        if age <= self._peer_timeout:
                            new_status = "online"
                        elif age <= self._peer_timeout * 2.0:
                            new_status = "stale"
                        else:
                            new_status = "offline"
                    if peer.status != new_status:
                        peer.status = new_status
                        changed = True
            if changed:
                self._notify()

    def _snapshot_locked(self) -> dict:
        return dict(self.get_diagnostics_locked())

    def get_diagnostics_locked(self) -> dict:
        online = sum(1 for peer in self._peers.values() if peer.status == "online")
        stale = sum(1 for peer in self._peers.values() if peer.status == "stale")
        offline = sum(1 for peer in self._peers.values() if peer.status == "offline")
        return {
            "local_ip": self._local_ip,
            "interfaces": [dict(item) for item in self._interfaces],
            "broadcast_targets": list(self._broadcast_targets),
            "tcp_port": self._tcp_port,
            "discovery_port": self._discovery_port,
            "local_test": self._local_test,
            "last_scan_at": self._last_scan_at,
            "last_broadcast_error": self._last_broadcast_error,
            "manual_targets": [
                {"ip": item["ip"], "discovery_port": item["discovery_port"]}
                for item in self._manual_peers.values()
            ],
            "peer_counts": {
                "total": len(self._peers),
                "online": online,
                "stale": stale,
                "offline": offline,
                "remote_bridge": sum(1 for p in self._peers.values() if p.source == "remote_bridge"),
                "manual_unverified": sum(1 for p in self._peers.values() if not p.verified),
            },
        }

    def _notify(self) -> None:
        if self._on_update:
            try:
                self._on_update(self.get_peers())
            except Exception:
                logger.exception("Discovery update callback failed")
