"""
helpers.py
----------
Stateless utility functions shared across modules: networking helpers,
hashing, human-readable formatting for sizes/speed/ETA, and timestamps.
Kept free of any class state so it can be imported anywhere without
creating circular dependencies.
"""

from __future__ import annotations

import hashlib
import sys
import ipaddress
import socket
import time
from datetime import datetime
from pathlib import Path


def get_local_ip() -> str:
    """
    Determine the LAN IP address of this machine by opening a UDP socket
    to a public address (no packets are actually sent for UDP connect).
    Falls back to localhost if the network is unreachable.
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("8.8.8.8", 80))
        return sock.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        sock.close()


def _windows_interface_ipv4s() -> list[tuple[str, int]]:
    """Return (ip, prefix_len) for active-ish IPv4 unicast addresses on Windows."""
    results: list[tuple[str, int]] = []
    if sys.platform != "win32":
        return results
    try:
        import ctypes
        from ctypes import wintypes

        class SOCKADDR_INET(ctypes.Structure):
            _fields_ = [("si_family", wintypes.USHORT), ("sa_data", ctypes.c_byte * 14)]

        class SOCKET_ADDRESS(ctypes.Structure):
            _fields_ = [("lpSockaddr", ctypes.POINTER(SOCKADDR_INET)), ("iSockaddrLength", wintypes.INT)]

        class IP_ADAPTER_UNICAST_ADDRESS(ctypes.Structure):
            pass

        IP_ADAPTER_UNICAST_ADDRESS._fields_ = [
            ("Length", wintypes.ULONG),
            ("Flags", wintypes.DWORD),
            ("Next", ctypes.POINTER(IP_ADAPTER_UNICAST_ADDRESS)),
            ("Address", SOCKET_ADDRESS),
            ("PrefixOrigin", ctypes.c_int),
            ("SuffixOrigin", ctypes.c_int),
            ("DadState", ctypes.c_int),
            ("ValidLifetime", wintypes.ULONG),
            ("PreferredLifetime", wintypes.ULONG),
            ("LeaseLifetime", wintypes.ULONG),
            ("OnLinkPrefixLength", ctypes.c_ubyte),
        ]

        class IP_ADAPTER_ADDRESSES(ctypes.Structure):
            pass

        IP_ADAPTER_ADDRESSES._fields_ = [
            ("Length", wintypes.ULONG),
            ("IfIndex", wintypes.DWORD),
            ("Next", ctypes.POINTER(IP_ADAPTER_ADDRESSES)),
            ("AdapterName", ctypes.c_char_p),
            ("FirstUnicastAddress", ctypes.POINTER(IP_ADAPTER_UNICAST_ADDRESS)),
        ]

        GetAdaptersAddresses = ctypes.windll.iphlpapi.GetAdaptersAddresses
        GetAdaptersAddresses.restype = wintypes.ULONG
        AF_INET = 2
        flags = 0x2 | 0x4 | 0x8  # skip anycast/multicast/dns
        size = wintypes.ULONG(15000)
        buf = ctypes.create_string_buffer(size.value)
        ret = GetAdaptersAddresses(AF_INET, flags, None,
                                   ctypes.cast(buf, ctypes.POINTER(IP_ADAPTER_ADDRESSES)),
                                   ctypes.byref(size))
        if ret != 0:
            return results
        addr = ctypes.cast(buf, ctypes.POINTER(IP_ADAPTER_ADDRESSES))
        while addr:
            a = addr.contents
            ua = a.FirstUnicastAddress
            while ua:
                u = ua.contents
                sa_ptr = u.Address.lpSockaddr
                if sa_ptr:
                    sa = sa_ptr.contents
                    if sa.si_family == AF_INET:
                        raw = bytes(bytearray(sa.sa_data))
                        ip = socket.inet_ntoa(raw[2:6])
                        prefix = int(u.OnLinkPrefixLength)
                        if 0 <= prefix <= 32:
                            results.append((ip, prefix))
                ua = u.Next
            if not a.Next:
                break
            addr = a.Next
    except Exception:
        return results
    return results


def get_broadcast_targets(local_ip: str | None = None, *, include_loopback: bool = False) -> list[str]:
    """Return broadcast addresses to announce on.

    Prefers directed subnet broadcasts for active non-loopback IPv4 interfaces.
    Falls back to 255.255.255.255 only when no directed broadcast can be derived.
    Loopback is opt-in (used for isolated local testing).
    """
    targets: list[str] = []
    seen: set[str] = set()

    def add(addr: str | None) -> None:
        if not addr or addr in seen:
            return
        seen.add(addr)
        targets.append(addr)

    local_ip = local_ip or get_local_ip()
    for ip, prefix in _windows_interface_ipv4s():
        try:
            iface = ipaddress.IPv4Interface(f"{ip}/{prefix}")
            ip_obj = iface.ip
        except ValueError:
            continue
        if ip_obj.is_loopback:
            if include_loopback:
                add("127.0.0.1")
            continue
        if ip_obj.is_link_local:
            # Link-local broadcast exists but is rarely useful for LAN discovery; skip by default.
            continue
        add(str(iface.network.broadcast_address))

    # Fallback: derive from the selected local IP.
    if not targets:
        derived = get_broadcast_address(local_ip)
        if derived == "255.255.255.255":
            # Only use global broadcast when we have a non-loopback, non-link-local IP.
            try:
                ip_obj = ipaddress.IPv4Address(local_ip)
                if not (ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_unspecified):
                    add("255.255.255.255")
            except ValueError:
                pass
        else:
            add(derived)

    if include_loopback:
        add("127.0.0.1")

    # If we only have loopback and loopback not requested, return empty list (no LAN broadcast).
    return targets


def get_broadcast_address(local_ip: str) -> str:
    """Best-effort broadcast address derived from the local IP.

    Avoids returning global broadcast for loopback/link-local when possible.
    """
    if not local_ip:
        return "255.255.255.255"
    try:
        ip_obj = ipaddress.IPv4Address(local_ip)
    except ValueError:
        return "255.255.255.255"
    if ip_obj.is_loopback or ip_obj.is_link_local:
        return "255.255.255.255"

    # Prefer actual interface prefix when available (Windows).
    for ip, prefix in _windows_interface_ipv4s():
        if ip == local_ip:
            try:
                return str(ipaddress.IPv4Interface(f"{ip}/{prefix}").network.broadcast_address)
            except ValueError:
                break

    parts = local_ip.split(".")
    if len(parts) == 4:
        return ".".join(parts[:3] + ["255"])
    return "255.255.255.255"


def sha256_of_file(path: Path, chunk_size: int = 1024 * 1024) -> str:
    """Compute the SHA256 hex digest of an entire file, streamed in chunks."""
    hasher = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            block = fh.read(chunk_size)
            if not block:
                break
            hasher.update(block)
    return hasher.hexdigest()


def sha256_of_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def format_size(num_bytes: float) -> str:
    """Human readable byte size, e.g. 3.4 MB, 2.1 GB."""
    step = 1024.0
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if num_bytes < step:
            return f"{num_bytes:.1f} {unit}"
        num_bytes /= step
    return f"{num_bytes:.1f} PB"


def format_speed(bytes_per_sec: float) -> str:
    return f"{format_size(bytes_per_sec)}/s" if bytes_per_sec > 0 else "--/s"


def format_eta(seconds: float) -> str:
    if seconds <= 0 or seconds == float("inf"):
        return "--:--"
    seconds = int(seconds)
    h, rem = divmod(seconds, 3600)
    m, s = divmod(rem, 60)
    if h:
        return f"{h:d}:{m:02d}:{s:02d}"
    return f"{m:02d}:{s:02d}"


def now_timestamp() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def monotonic() -> float:
    return time.monotonic()
