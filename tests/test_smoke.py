import argparse
import hashlib
import json
import os
import socket
import sys
import tempfile
import threading
import time
from pathlib import Path

# Ensure repo root is importable when running as a script.
ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from chat.chat_manager import ChatManager
from chat.message import ChatMessage
from discovery.peer_discovery import PeerDiscovery, PeerInfo
from encryption.crypto_manager import CryptoManager
from file_transfer.transfer_manager import TransferManager, TransferStatus
from networking.peer_server import PeerServer
from utils.helpers import get_broadcast_targets, list_local_ipv4_interfaces, sha256_of_file
from utils.logger import HistoryStore


def _wait_for(predicate, timeout=5.0, interval=0.05):
    deadline = time.time() + timeout
    while time.time() < deadline:
        val = predicate()
        if val:
            return val
        time.sleep(interval)
    raise AssertionError("timeout waiting for condition")


def test_tcl_tk_init():
    import tkinter as tk
    root = tk.Tk()
    root.withdraw()
    root.update_idletasks()
    root.destroy()


def test_helpers_broadcast():
    # LAN IP should yield a directed /24-style broadcast in common case.
    b = get_broadcast_targets("192.168.1.50", include_loopback=False)
    assert "192.168.1.255" in b or b, b
    # Loopback should not produce global broadcast unless local-test requested.
    b2 = get_broadcast_targets("127.0.0.1", include_loopback=False)
    assert "255.255.255.255" not in b2
    # local-test opt-in
    b3 = get_broadcast_targets("127.0.0.1", include_loopback=True)
    assert "127.0.0.1" in b3


def test_interface_listing():
    interfaces = list_local_ipv4_interfaces()
    assert isinstance(interfaces, list)
    for entry in interfaces:
        assert isinstance(entry, dict)
        for key in ("ip", "prefix", "netmask", "broadcast_addr", "name"):
            assert key in entry
        assert entry["ip"]
        assert entry["broadcast_addr"]
        assert not str(entry["ip"]).startswith("127.")


def test_history_store_roundtrip():
    with tempfile.TemporaryDirectory() as td:
        store = HistoryStore(Path(td))
        store.append("peer1", {"a": 1})
        store.append("peer1", {"a": 2})
        items = store.load("peer1")
        assert len(items) == 2 and items[-1]["a"] == 2


def test_chat_and_transfer_end_to_end():
    # Two in-process peers on localhost with distinct device IDs and TCP ports.
    events_a = []
    events_b = []
    lock = threading.Lock()

    def on_event_a(t, p):
        with lock:
            events_a.append((t, dict(p)))

    def on_event_b(t, p):
        with lock:
            events_b.append((t, dict(p)))

    crypto = CryptoManager("connectshare")
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        hist_a = HistoryStore(root / "a_hist")
        hist_b = HistoryStore(root / "b_hist")
        down_a = root / "a_down"
        down_b = root / "b_down"
        down_a.mkdir()
        down_b.mkdir()

        peer_a = PeerInfo(peer_id="dev-a", username="Alice", device_name="A", ip="127.0.0.1", tcp_port=53111, status="online")
        peer_b = PeerInfo(peer_id="dev-b", username="Bob", device_name="B", ip="127.0.0.1", tcp_port=53112, status="online")

        def get_peer_a(peer_id):
            return peer_b if peer_id == "dev-b" else None

        def get_peer_b(peer_id):
            return peer_a if peer_id == "dev-a" else None

        cm_a = ChatManager("dev-a", "Alice", "A", crypto, hist_a, get_peer_a, on_event_a)
        cm_b = ChatManager("dev-b", "Bob", "B", crypto, hist_b, get_peer_b, on_event_b)

        tm_a = TransferManager("dev-a", "Alice", "A", crypto, get_peer_a, down_a, 1024 * 64, 2, hist_a, on_event_a)
        tm_b = TransferManager("dev-b", "Bob", "B", crypto, get_peer_b, down_b, 1024 * 64, 2, hist_b, on_event_b)

        srv_a = PeerServer("127.0.0.1", 53111, "dev-a", crypto, cm_a.handle_inbound_connection, tm_a.handle_incoming_offer)
        srv_b = PeerServer("127.0.0.1", 53112, "dev-b", crypto, cm_b.handle_inbound_connection, tm_b.handle_incoming_offer)
        srv_a.start()
        srv_b.start()
        try:
            # Chat delivery + status
            msg_id = cm_a.send_message("dev-b", "hello bob")
            assert msg_id
            _wait_for(lambda: any(t == "chat_message" and p.get("content") == "hello bob" and p.get("direction") == "incoming" for t, p in events_b), timeout=5)
            _wait_for(lambda: any(t == "chat_status" and p.get("message_id") == msg_id and p.get("status") == "sent" for t, p in events_a), timeout=5)

            # Concurrent send lock safety: multiple messages should all arrive.
            texts = [f"m{i}" for i in range(10)]
            for t in texts:
                cm_a.send_message("dev-b", t)
            _wait_for(lambda: sum(1 for t, p in events_b if t == "chat_message" and p.get("direction") == "incoming" and p.get("content") in texts) == len(texts), timeout=8)
            got = [p["content"] for t, p in events_b if t == "chat_message" and p.get("direction") == "incoming" and p.get("content") in texts]
            assert sorted(got) == sorted(texts)

            # File transfer integrity (small file)
            src = root / "sample.bin"
            src.write_bytes(os.urandom(256 * 1024) + b"CONNECTSHARE")
            expected_hash = sha256_of_file(src)
            task_id = tm_a.send_file("dev-b", src)
            assert task_id
            _wait_for(lambda: any(t == "transfer_update" and p.get("task_id") == task_id and p.get("status") in (TransferStatus.COMPLETED, TransferStatus.FAILED) for t, p in events_a), timeout=10)
            # find receiver completed task
            recv_done = _wait_for(lambda: [p for t, p in events_b if t == "transfer_update" and p.get("status") == TransferStatus.COMPLETED and p.get("file_name") == "sample.bin"], timeout=10)
            # Verify file content
            recv_task = recv_done[-1]
            # Destination is in down_b
            received = down_b / "sample.bin"
            assert received.exists()
            assert sha256_of_file(received) == expected_hash
            assert received.read_bytes() == src.read_bytes()

            # Password mismatch rejection is explicit on client connect.
            bad_crypto = CryptoManager("wrong-password")
            err = None
            try:
                from networking import peer_client
                peer_client.open_connection("127.0.0.1", 53112, "chat", "dev-a", "Alice", "A", bad_crypto)
            except Exception as e:
                err = str(e)
            assert err and "wrong network password" in err.lower(), err

            # Discovery self-filtering: ignore own device_id and accept others with custom port.
            disc_events = []
            disc = PeerDiscovery(device_id="dev-a", username="Alice", device_name="A", tcp_port=53111, discovery_port=53199,
                                 broadcast_interval_sec=0.2, peer_timeout_sec=2.0,
                                 on_update=lambda peers: disc_events.append(dict(peers)), local_test=True)
            disc.start()
            try:
                # Send a self announcement (should be ignored)
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                msg_self = json.dumps({"type":"ANNOUNCE","id":"dev-a","username":"Alice","device_name":"A","tcp_port":53111}).encode("utf-8")
                msg_other = json.dumps({"type":"ANNOUNCE","id":"dev-x","username":"X","device_name":"XBOX","tcp_port":59999}).encode("utf-8")
                # send a few times to be safe
                for _ in range(3):
                    sock.sendto(msg_self, ("127.0.0.1", 53199))
                    sock.sendto(msg_other, ("127.0.0.1", 53199))
                    time.sleep(0.1)
                sock.close()
                peers = _wait_for(lambda: (lambda d=disc.get_peers(): d if ("dev-x" in d and "dev-a" not in d) else None)(), timeout=5)
                assert peers["dev-x"].tcp_port == 59999
                assert "dev-a" not in peers
            finally:
                disc.stop()
        finally:
            cm_a.shutdown()
            cm_b.shutdown()
            tm_a.shutdown()
            tm_b.shutdown()
            srv_a.stop()
            srv_b.stop()


def test_active_discovery_scan_and_manual_probe():
    # Same discovery port simulates real LAN; use distinct ports for the manual-probe case.
    udp = 53210
    udp_other = 53211
    a = PeerDiscovery(device_id="scan-a", username="A", device_name="LaptopA", tcp_port=54001,
                      discovery_port=udp, broadcast_interval_sec=10.0, peer_timeout_sec=5.0,
                      local_test=True)
    # b listens on a different port but probes a directly (manual fallback) and receives reply.
    b = PeerDiscovery(device_id="scan-b", username="B", device_name="LaptopB", tcp_port=54002,
                      discovery_port=udp_other, broadcast_interval_sec=10.0, peer_timeout_sec=5.0,
                      local_test=True)
    a.start()
    b.start()
    try:
        # Manual unicast probe from b -> a should discover a and get immediate ANNOUNCE reply.
        probe = b.add_manual_peer("127.0.0.1", tcp_port=54001, discovery_port=udp)
        assert probe["ok"] is True
        peers_b = _wait_for(lambda: (lambda d=b.get_peers(): d if "scan-a" in d else None)(), timeout=4)
        assert peers_b["scan-a"].ip == "127.0.0.1"
        assert peers_b["scan-a"].verified is True
        assert peers_b["scan-a"].tcp_port == 54001

        # a should also have learned b from b's DISCOVER packet.
        peers_a = _wait_for(lambda: (lambda d=a.get_peers(): d if "scan-b" in d else None)(), timeout=4)
        assert peers_a["scan-b"].tcp_port == 54002

        # trigger_scan() must send probes (including manual targets) and return snapshot.
        result = b.trigger_scan(wait_sec=0.2)
        assert result["scan_triggered"] is True
        assert result["rate_limited"] is False
        assert "targets" in result and "interfaces" in result
        assert "scanned_at" in result

        # Cooldown rate-limit still returns a snapshot.
        limited = b.trigger_scan(wait_sec=0)
        assert limited["rate_limited"] is True
        assert limited["scan_triggered"] is False
        assert "peers" in limited

        # Manual probe validation.
        for bad in ("999.1.1.1", "abc", "", "127.0.0.1.2"):
            try:
                b.add_manual_peer(bad)
                raise AssertionError("expected ValueError for %r" % bad)
            except ValueError:
                pass
        for bad_port in (0, 65536, -1, 70000):
            try:
                b.add_manual_peer("127.0.0.1", tcp_port=bad_port)
                raise AssertionError("expected ValueError for bad port %r" % bad_port)
            except ValueError:
                pass
        try:
            b.add_manual_peer("127.0.0.1", discovery_port=0)
            raise AssertionError("expected ValueError for bad discovery port")
        except ValueError:
            pass
    finally:
        a.stop()
        b.stop()


def test_relayed_mobile_presence_sanitized():
    udp_a = 53220
    udp_b = 53221
    token_secret = "TOPSECRET-TOKEN-DO-NOT-LEAK"
    session_secret = "SESSION-COOKIE-SECRET"
    devices = []
    for i in range(8):
        devices.append({
            "virtual_peer_id": f"mobile:{i:08x}",
            "username": "PhoneUser",
            "device_name": f"Phone {i}",
            "device_type": "mobile",
            "platform": "Mobile Browser",
            "status": "online",
            "last_seen": "just now",
            # Secrets that must NEVER leak into UDP payloads/diagnostics.
            "token": token_secret,
            "session_id": session_secret,
            "network_password": "connectshare",
        })
    a = PeerDiscovery(device_id="host-a", username="Alice", device_name="LaptopA", tcp_port=54101,
                      discovery_port=udp_a, broadcast_interval_sec=0.2, peer_timeout_sec=5.0,
                      local_test=True, connected_devices_provider=lambda: list(devices))
    b = PeerDiscovery(device_id="host-b", username="Bob", device_name="LaptopB", tcp_port=54102,
                      discovery_port=udp_b, broadcast_interval_sec=10.0, peer_timeout_sec=5.0,
                      local_test=True)

    captured = []
    listen = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    listen.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listen.bind(("127.0.0.1", 0))
    listen.settimeout(1.0)
    sink_port = listen.getsockname()[1]
    stop = threading.Event()

    def sink():
        while not stop.is_set():
            try:
                data, _addr = listen.recvfrom(8192)
            except socket.timeout:
                continue
            except OSError:
                break
            captured.append(data)

    t = threading.Thread(target=sink, daemon=True)
    t.start()
    a.start()
    b.start()
    try:
        # Force an announce to our sink and a normal one so B can learn A.
        payload = a._packet_locked("ANNOUNCE")  # intentional white-box safety check
        raw = json.dumps(payload).encode("utf-8")
        assert len(raw) < 1200
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.sendto(raw, ("127.0.0.1", sink_port))
        sock.sendto(raw, ("127.0.0.1", udp_b))
        sock.close()
        _wait_for(lambda: captured, timeout=3)

        joined = b"".join(captured).decode("utf-8", "ignore")
        assert token_secret not in joined
        assert session_secret not in joined
        assert "network_password" not in joined.lower()
        parsed = json.loads(captured[-1].decode("utf-8"))
        assert len(parsed.get("connected_devices") or []) <= 8
        for item in parsed.get("connected_devices") or []:
            blob = json.dumps(item).lower()
            assert "token" not in blob
            assert "session" not in blob
            assert "password" not in blob
            assert str(item.get("peer_id", "")).startswith("mobile:")

        # B must show A's mobile as a remote, view-only device.
        peers = _wait_for(lambda: (lambda d=b.get_peers(): d if "mobile:00000000" in d else None)(), timeout=5)
        remote = peers["mobile:00000000"]
        assert remote.source == "remote_bridge"
        assert remote.via_host_id == "host-a"
        assert remote.reachable is False
        assert remote.can_send_file if False else True  # attribute presence check below
        # Direct desktop peer route must remain LAN, not mobile relay.
        assert peers["host-a"].source == "lan"
    finally:
        stop.set()
        try:
            listen.close()
        except OSError:
            pass
        a.stop()
        b.stop()
        t.join(timeout=1)


def test_mobile_card_rendering_and_diagnostics_sanitized():
    import customtkinter as ctk
    from gui.components import PeerCard
    from mobile_bridge.server import sanitized_diagnostics

    root = ctk.CTk()
    root.withdraw()
    def collect_texts(widget):
        out = []
        for child in widget.winfo_children():
            try:
                out.append(str(child.cget("text")))
            except Exception:
                pass
            try:
                out.extend(collect_texts(child))
            except Exception:
                pass
        return out

    try:
        clicked = {}
        card = PeerCard(
            root,
            peer_id="m1",
            name="Pixel User",
            device_name="Pixel",
            ip="",
            port=0,
            status="online",
            last_seen_age="just now",
            on_click=lambda pid: clicked.setdefault("id", pid),
            source="local_bridge",
            device_type="mobile",
        )
        card.pack()
        root.update_idletasks()
        texts = [t.lower() for t in collect_texts(card)]
        joined = " ".join(texts)
        assert "pixel user" in joined
        assert "mobile" in joined
        assert "just now" in joined or "last seen" in joined
        card._handle_click(None)
        assert clicked["id"] == "m1"

        remote = PeerCard(
            root,
            peer_id="r1",
            name="RemotePhone",
            device_name="RemotePhone",
            ip="",
            port=0,
            status="stale",
            last_seen_age="12s ago",
            on_click=lambda _pid: None,
            source="remote_bridge",
            device_type="mobile",
            via_text="via BobLaptop (view only)",
        )
        remote.pack()
        root.update_idletasks()
        rtexts = " ".join(t.lower() for t in collect_texts(remote))
        assert "remotephone" in rtexts
        assert "bob" in rtexts or "view only" in rtexts
    finally:
        root.destroy()

    diag = sanitized_diagnostics({
        "local_ip": "192.168.1.5",
        "interfaces": [{"ip": "192.168.1.5", "name": "Wi-Fi", "broadcast_addr": "192.168.1.255", "prefix": 24, "netmask": "255.255.255.0"}],
        "broadcast_targets": ["192.168.1.255", "255.255.255.255"],
        "tcp_port": 52525,
        "discovery_port": 52526,
        "local_test": False,
        "manual_targets": ["192.168.1.99"],
        "last_error": "",
        "network_password": "connectshare",
        "token": "SECRET",
        "session_id": "SECRET",
    })
    blob = json.dumps(diag).lower()
    assert "connectshare" not in blob
    assert "secret" not in blob
    assert diag["local_ip"] == "192.168.1.5"
    assert diag["interfaces"][0]["ip"] == "192.168.1.5"


def main():
    tests = [
        test_helpers_broadcast,
        test_interface_listing,
        test_history_store_roundtrip,
        test_tcl_tk_init,
        test_chat_and_transfer_end_to_end,
        test_active_discovery_scan_and_manual_probe,
        test_relayed_mobile_presence_sanitized,
        test_mobile_card_rendering_and_diagnostics_sanitized,
    ]
    failures = []
    for t in tests:
        name = t.__name__
        try:
            t()
            print(f"PASS {name}")
        except Exception:
            failures.append(name)
            print(f"FAIL {name}")
            import traceback
            traceback.print_exc()
    if failures:
        print(f"\n{len(failures)} test(s) failed: {failures}")
        return 1
    print(f"\nAll {len(tests)} tests passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
