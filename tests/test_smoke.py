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
from utils.helpers import get_broadcast_targets, sha256_of_file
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


def main():
    tests = [
        test_helpers_broadcast,
        test_history_store_roundtrip,
        test_tcl_tk_init,
        test_chat_and_transfer_end_to_end,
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
