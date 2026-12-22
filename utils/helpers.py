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


def _windows_interface_entries() -> list[dict]:
    """Return Windows IPv4 unicast entries with adapter/prefix metadata."""
    results: list[dict] = []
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
            ("FriendlyName", wintypes.LPWSTR),
        ]

        GetAdaptersAddresses = ctypes.windll.iphlpapi.GetAdaptersAddresses
        GetAdaptersAddresses.argtypes = [
            wintypes.ULONG, wintypes.ULONG, ctypes.c_void_p,
            ctypes.POINTER(IP_ADAPTER_ADDRESSES), ctypes.POINTER(wintypes.ULONG),
        ]
        GetAdaptersAddresses.restype = wintypes.ULONG
        AF_INET = 2
        flags = 0x2 | 0x4 | 0x8  # skip anycast/multicast/dns
        size = wintypes.ULONG(15000)
        buf = ctypes.create_string_buffer(size.value)
        ret = GetAdaptersAddresses(
            AF_INET, flags, None,
            ctypes.cast(buf, ctypes.POINTER(IP_ADAPTER_ADDRESSES)),
            ctypes.byref(size),
        )
        if ret == 111:  # ERROR_BUFFER_OVERFLOW - retry with the returned size.
            buf = ctypes.create_string_buffer(size.value)
            ret = GetAdaptersAddresses(
                AF_INET, flags, None,
                ctypes.cast(buf, ctypes.POINTER(IP_ADAPTER_ADDRESSES)),
                ctypes.byref(size),
            )
        if ret != 0:
            return results

        addr = ctypes.cast(buf, ctypes.POINTER(IP_ADAPTER_ADDRESSES))
        while addr:
            a = addr.contents
            raw_name = a.AdapterName or b""
            try:
                adapter_name = raw_name.decode("utf-8", "replace")
            except Exception:
                adapter_name = str(raw_name)
            friendly = str(a.FriendlyName or "") if a.FriendlyName else ""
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
                        results.append({
                            "ip": ip,
                            "prefix": prefix if 0 <= prefix <= 32 else 24,
                            "name": friendly or adapter_name,
                        })
                ua = u.Next
            if not a.Next:
                break
            addr = a.Next
    except Exception:
        return results
    return results


def _windows_interface_ipv4s() -> list[tuple[str, int]]:
    """Backward-compatible ``(ip, prefix)`` view of Windows IPv4 interfaces."""
    return [(entry["ip"], entry["prefix"]) for entry in _windows_interface_entries()]


def _fallback_interface_entries() -> list[dict]:
    """Portable interface discovery without third-party dependencies."""
    results: list[dict] = []
    seen: set[str] = set()
    # The UDP connect trick selects the interface the OS would use for LAN egress.
    selected = get_local_ip()
    try:
        host = socket.gethostname()
        infos = socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_DGRAM)
    except OSError:
        infos = []
    for info in infos:
        ip = str(info[4][0]) if info and info[4] else ""
        try:
            ipaddress.IPv4Address(ip)
        except ValueError:
            continue
        if ip in seen or ip == "127.0.0.1":
            continue
        seen.add(ip)
        results.append({"ip": ip, "prefix": 24, "name": "Network adapter"})
    if selected and selected != "127.0.0.1" and selected not in seen:
        results.append({"ip": selected, "prefix": 24, "name": "Primary adapter"})
    return results


def list_local_ipv4_interfaces() -> list[dict]:
    """Return active, non-loopback IPv4 interfaces for LAN discovery.

    Each entry is ``{ip, prefix, netmask, broadcast_addr, name}``.  On Windows
    ``name`` is the friendly adapter name when GetAdaptersAddresses exposes it;
    other platforms use a neutral label.  The result is sanitized and safe to
    include in diagnostics (no credentials or tokens).
    """
    entries = _windows_interface_entries() if sys.platform == "win32" else []
    if not entries:
        entries = _fallback_interface_entries()

    result: list[dict] = []
    seen: set[str] = set()
    for entry in entries:
        ip = str(entry.get("ip") or "")
        prefix = int(entry.get("prefix", 24))
        try:
            iface = ipaddress.IPv4Interface(f"{ip}/{prefix}")
        except ValueError:
            continue
        ip_obj = iface.ip
        if ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_unspecified:
            continue
        if str(ip_obj) in seen:
            continue
        seen.add(str(ip_obj))
        result.append({
            "ip": str(ip_obj),
            "prefix": prefix,
            "netmask": str(iface.netmask),
            "broadcast_addr": str(iface.network.broadcast_address),
            "name": str(entry.get("name") or "Network adapter")[:80],
        })
    if not result:
        selected = get_local_ip()
        try:
            ip_obj = ipaddress.IPv4Address(selected)
        except ValueError:
            return result
        if not (ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_unspecified):
            result.append({
                "ip": str(ip_obj),
                "prefix": 24,
                "netmask": "255.255.255.0",
                "broadcast_addr": str(ipaddress.IPv4Network(f"{ip_obj}/24", strict=False).broadcast_address),
                "name": "Primary adapter",
            })
    return result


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
    for entry in list_local_ipv4_interfaces():
        add(entry["broadcast_addr"])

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

    # Prefer actual interface prefix when available.
    for entry in list_local_ipv4_interfaces():
        if entry["ip"] == local_ip:
            return entry["broadcast_addr"]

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
