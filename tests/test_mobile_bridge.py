"""Stdlib-only verification for the optional Mobile Bridge.

Run with:  .\\venv\\Scripts\\python.exe tests\\test_mobile_bridge.py
No pytest / httpx dependency is required.
"""

from __future__ import annotations

import base64
import hashlib
import http.client
import json
import os
import socket
import struct
import sys
import tempfile
import threading
import time
import uuid
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from chat.chat_manager import ChatManager  # noqa: E402
from discovery.peer_discovery import PeerInfo  # noqa: E402
from encryption.crypto_manager import CryptoManager  # noqa: E402
from file_transfer.transfer_manager import TransferManager  # noqa: E402
from mobile_bridge.auth import COOKIE_NAME  # noqa: E402
from mobile_bridge.events import EventHub  # noqa: E402
from mobile_bridge.server import MobileBridge, sanitize_filename  # noqa: E402
from networking.peer_server import PeerServer  # noqa: E402
from utils.helpers import sha256_of_file  # noqa: E402
from utils.logger import HistoryStore  # noqa: E402


def _wait_for(predicate, timeout=6.0, interval=0.05):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(interval)
    raise AssertionError("timeout waiting for condition")


def _free_port() -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


class HttpClient:
    def __init__(self, port: int) -> None:
        self.port = port

    def request(self, method: str, path: str, body: bytes | None = None,
                headers: dict | None = None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=15)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            response = conn.getresponse()
            data = response.read()
            return response.status, {k.lower(): v for k, v in response.getheaders()}, data
        finally:
            conn.close()

    def json(self, method: str, path: str, payload=None, cookie: str | None = None):
        headers = {}
        body = None
        if payload is not None:
            body = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if cookie:
            headers["Cookie"] = cookie
        status, response_headers, data = self.request(method, path, body, headers)
        return status, response_headers, json.loads(data) if data else None

    def pair(self, token: str) -> str:
        status, headers, _ = self.request("GET", "/pair?t=" + token)
        assert status == 302, (status, headers)
        raw = headers.get("set-cookie", "")
        assert COOKIE_NAME + "=" in raw
        return raw.split(";", 1)[0]


class RawWS:
    """Minimal RFC6455 text-frame client built on stdlib sockets."""

    def __init__(self, port: int, cookie: str | None = None, token: str | None = None) -> None:
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=10)
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        headers = [
            "GET /ws HTTP/1.1",
            f"Host: 127.0.0.1:{port}",
            "Upgrade: websocket",
            "Connection: Upgrade",
            f"Sec-WebSocket-Key: {key}",
            "Sec-WebSocket-Version: 13",
        ]
        if cookie:
            headers.append("Cookie: " + cookie)
        if token:
            headers.append("Authorization: Bearer " + token)
        self.sock.sendall(("\r\n".join(headers) + "\r\n\r\n").encode("ascii"))
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                break
            buf += chunk
        self.handshake = buf.split(b"\r\n", 1)[0].decode("ascii", "replace")
        self.status = int(self.handshake.split()[1]) if len(self.handshake.split()) > 1 else 0
        self.rest = buf.split(b"\r\n\r\n", 1)[1] if b"\r\n\r\n" in buf else b""

    def _exact(self, count: int) -> bytes:
        while len(self.rest) < count:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise EOFError("websocket closed")
            self.rest += chunk
        data, self.rest = self.rest[:count], self.rest[count:]
        return data

    def read_json(self, timeout: float = 5.0):
        self.sock.settimeout(timeout)
        while True:
            head = self._exact(2)
            opcode = head[0] & 0x0F
            length = head[1] & 0x7F
            if length == 126:
                length = struct.unpack("!H", self._exact(2))[0]
            elif length == 127:
                length = struct.unpack("!Q", self._exact(8))[0]
            masked = bool(head[1] & 0x80)
            mask = self._exact(4) if masked else None
            payload = self._exact(length)
            if mask:
                payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
            if opcode == 8:
                return None
            if opcode != 1:
                continue
            return json.loads(payload.decode("utf-8"))

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass


def _multipart(filename: str, content: bytes) -> tuple[bytes, dict]:
    boundary = "----ConnectShareBridge" + uuid.uuid4().hex
    disposition = (
        f'--{boundary}\r\n'
        f'Content-Disposition: form-data; name="file"; filename="{filename}"\r\n'
        'Content-Type: application/octet-stream\r\n\r\n'
    ).encode("utf-8")
    tail = f"\r\n--{boundary}--\r\n".encode("ascii")
    return disposition + content + tail, {
        "Content-Type": f"multipart/form-data; boundary={boundary}"
    }


class PausingTransferProxy:
    """Pause a real outgoing transfer so staging persistence can be asserted."""

    def __init__(self, real: TransferManager) -> None:
        self._real = real

    def send_file(self, peer_id, file_path, password=None, relative_path=""):
        task_id = self._real.send_file(peer_id, file_path, password, relative_path)
        if task_id:
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline:
                task = self._real.get_task(task_id)
                if task is not None and task.status == "active":
                    break
                time.sleep(0.01)
            self._real.pause(task_id)
        return task_id

    def __getattr__(self, name):
        return getattr(self._real, name)


class Fixture:
    def __init__(self, *, pausing: bool = False, remote_peer: bool = False) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="cs-mobile-")
        self.root = Path(self.temp.name)
        self.downloads = self.root / "downloads"
        self.downloads.mkdir()
        self.web_data = self.root / "web"
        self.web_data.mkdir()
        self.crypto = CryptoManager("connectshare")

        self.host_tcp_port = _free_port()
        self.peer_tcp_port = _free_port()
        self.web_port = _free_port()
        self.cfg = SimpleNamespace(
            device_id="host-dev",
            username="Alice",
            device_name="laptop alice",
            tcp_port=self.host_tcp_port,
            discovery_port=_free_port(),
            download_folder=str(self.downloads),
        )
        self.peer_host = PeerInfo("remote-dev", "Bob", "phone peer", "127.0.0.1",
                                  self.peer_tcp_port, status="online")

        class Discovery:
            local_ip = "127.0.0.1"

            def __init__(inner, peers):
                inner._peers = peers

            def get_peers(inner):
                return dict(inner._peers)

            def refresh(inner):
                return None

        self.discovery = Discovery(
            {self.peer_host.peer_id: self.peer_host} if remote_peer else {}
        )

        def get_peer(peer_id):
            return self.peer_host if peer_id == self.peer_host.peer_id else None

        self.hub = EventHub()
        self.history = HistoryStore(self.root / "history")
        self.chat = ChatManager("host-dev", "Alice", "laptop alice", self.crypto,
                                self.history, get_peer, self.hub.publish)
        self.transfer = TransferManager("host-dev", "Alice", "laptop alice", self.crypto,
                                        get_peer, self.downloads, 64 * 1024, 2,
                                        self.history, self.hub.publish)
        transfer_for_bridge = PausingTransferProxy(self.transfer) if pausing else self.transfer

        self.remote_history = HistoryStore(self.root / "remote_history")
        self.remote_transfer = TransferManager(
            "remote-dev", "Bob", "phone peer", self.crypto,
            lambda peer_id: None, self.root / "remote_down", 64 * 1024, 2,
            self.remote_history, lambda t, p: None,
        )
        (self.root / "remote_down").mkdir()
        self.remote_server = PeerServer(
            "127.0.0.1", self.peer_tcp_port, "remote-dev", self.crypto,
            lambda *a: None, self.remote_transfer.handle_incoming_offer,
        )
        self.remote_server.start()

        self.bridge = MobileBridge(
            cfg=self.cfg,
            discovery=self.discovery,
            chat_manager=self.chat,
            transfer_manager=transfer_for_bridge,
            data_dir=self.web_data,
            hub=self.hub,
            host="127.0.0.1",
            port=self.web_port,
            local_test=True,
        )
        self.bridge.start()
        self.client = HttpClient(self.web_port)

    def close(self) -> None:
        try:
            self.bridge.stop()
        except Exception:
            pass
        try:
            self.chat.shutdown()
            self.transfer.shutdown()
            self.remote_transfer.shutdown()
            self.remote_server.stop()
        except Exception:
            pass
        self.temp.cleanup()


def test_unauthenticated_requests_rejected():
    f = Fixture()
    try:
        for path in ("/api/me", "/api/peers", "/api/downloads"):
            status, _headers, _data = f.client.request("GET", path)
            assert status == 401, (path, status)
        ws = RawWS(f.web_port)
        try:
            assert ws.status == 401, (ws.status, ws.handshake)
        finally:
            ws.close()
    finally:
        f.close()


def test_pairing_flow():
    f = Fixture()
    try:
        token = f.bridge.token
        status, headers, data = f.client.request("GET", "/pair?t=" + token)
        assert status == 302 and headers.get("location") == "/", (status, headers)
        cookie_header = headers.get("set-cookie", "")
        assert "HttpOnly" in cookie_header
        assert "samesite=lax" in cookie_header.lower()
        assert "secure" not in cookie_header.lower()
        assert "?t=" not in headers.get("Location", "")

        status, _headers, data = f.client.request("GET", "/pair?t=not-the-token")
        assert status == 403, status

        status, headers, body = f.client.json("POST", "/api/pair", {"token": token})
        assert status == 200 and body.get("ok") is True, body
        assert "HttpOnly" in headers.get("set-cookie", "")
        status, _headers, body = f.client.json("POST", "/api/pair", {"token": "wrong"})
        assert status == 403, status

        cookie = f.client.pair(token)
        status, _headers, me = f.client.json("GET", "/api/me", cookie=cookie)
        assert status == 200, me
        assert "network_password" not in json.dumps(me).lower()
        assert me["bridge_mode"] == "local-test" and me["web_port"] == f.web_port
    finally:
        f.close()


def test_regenerate_token_invalidates_sessions():
    f = Fixture()
    try:
        old_token = f.bridge.token
        cookie = f.client.pair(old_token)
        status, _headers, _me = f.client.json("GET", "/api/me", cookie=cookie)
        assert status == 200

        ws = RawWS(f.web_port, cookie=cookie)
        assert ws.status == 101, (ws.status, ws.handshake)
        _wait_for(lambda: f.bridge.connected_clients() == 1, timeout=5)

        new_token = f.bridge.regenerate_token()
        assert new_token != old_token
        status, _headers, _body = f.client.json("GET", "/api/me", cookie=cookie)
        assert status == 401, status

        closed = _wait_for(lambda: ws.read_json(timeout=3) is None, timeout=5)
        assert closed
        ws.close()

        cookie2 = f.client.pair(new_token)
        status, _headers, _me = f.client.json("GET", "/api/me", cookie=cookie2)
        assert status == 200
    finally:
        f.close()


def test_multi_subscriber_event_fanout():
    f = Fixture()
    try:
        gui_events = []
        bridge_events = []
        f.hub.set_gui_callback(lambda t, p: gui_events.append((t, p)))
        unsubscribe = f.hub.subscribe(lambda t, p: bridge_events.append((t, p)))

        cookie = f.client.pair(f.bridge.token)
        ws = RawWS(f.web_port, cookie=cookie)
        assert ws.status == 101, (ws.status, ws.handshake)
        _wait_for(lambda: f.bridge.connected_clients() == 1, timeout=5)

        events = [
            ("peer_update", {"peers": {"remote-dev": f.peer_host}}),
            ("chat_message", {"peer_id": "remote-dev", "content": "hello"}),
            ("transfer_update", {"task_id": "t1", "status": "active", "percent": 10}),
        ]
        seen_ws = []
        for event_type, payload in events:
            f.hub.publish(event_type, payload)
            seen_ws.append(ws.read_json(timeout=4))

        assert [t for t, _p in gui_events] == ["peer_update", "chat_message", "transfer_update"]
        assert [t for t, _p in bridge_events] == ["peer_update", "chat_message", "transfer_update"]
        assert [m.get("type") for m in seen_ws] == ["peer_update", "chat_message", "transfer_update"]
        assert seen_ws[0]["payload"]["peers"]["remote-dev"]["peer_id"] == "remote-dev"
        unsubscribe()
        ws.close()
    finally:
        f.close()


def test_direct_host_upload_and_download_integrity():
    f = Fixture()
    try:
        cookie = f.client.pair(f.bridge.token)
        payload = os.urandom(200 * 1024) + b"DIRECT-DROP"
        body, headers = _multipart("report.bin", payload)
        headers["Cookie"] = cookie
        status, _resp_headers, data = f.client.request(
            "POST", "/api/peers/host/files", body=body, headers=headers
        )
        assert status == 200, (status, data[:300])
        result = json.loads(data)
        expected = hashlib.sha256(payload).hexdigest()

        status, _headers, listing = f.client.json("GET", "/api/downloads", cookie=cookie)
        assert status == 200
        entry = next(x for x in listing["downloads"] if x["filename"] == "report.bin")
        assert entry["size"] == len(payload)

        status, download_headers, downloaded = f.client.request(
            "GET", "/api/downloads/report.bin", headers={"Cookie": cookie}
        )
        assert status == 200
        assert "attachment" in download_headers.get("content-disposition", "").lower()
        assert hashlib.sha256(downloaded).hexdigest() == expected
        assert sha256_of_file(f.downloads / "report.bin") == expected

        status, _headers, transfers = f.client.json("GET", "/api/transfers", cookie=cookie)
        assert status == 200
        assert any(t["task_id"] == result["task_id"] for t in transfers["transfers"])
    finally:
        f.close()


def test_path_traversal_rejected():
    f = Fixture()
    try:
        cookie = f.client.pair(f.bridge.token)
        payload = b"must-not-escape"
        for hostile in ("../../evil.txt", "..\\evil.txt"):
            body, headers = _multipart(hostile, payload)
            headers["Cookie"] = cookie
            status, _resp_headers, _data = f.client.request(
                "POST", "/api/peers/host/files", body=body, headers=headers
            )
            assert status == 400, (hostile, status)

        # A Windows-style path is normalised by the multipart parser to a bare
        # basename; it must never create nested or absolute destinations.
        body, headers = _multipart("C:\\temp\\evil.txt", payload)
        headers["Cookie"] = cookie
        status, _resp_headers, data = f.client.request(
            "POST", "/api/peers/host/files", body=body, headers=headers
        )
        assert status in (200, 400), status
        if status == 200:
            assert json.loads(data)["file_name"] == "evil.txt"
            assert (f.downloads / "evil.txt").exists()
        assert not (f.root / "evil.txt").exists()
        assert not (f.downloads / "temp").exists()

        for path in ("/api/downloads/..%2F..%2Fevil.txt", "/api/downloads/.."):
            status, _headers, _data = f.client.request("GET", path, headers={"Cookie": cookie})
            assert status in (400, 403, 404), (path, status)

        assert sanitize_filename("notes (1).txt") == "notes (1).txt"
    finally:
        f.close()


def test_forward_upload_to_peer_and_staged_cleanup():
    f = Fixture(pausing=True, remote_peer=True)
    try:
        cookie = f.client.pair(f.bridge.token)
        payload = os.urandom(512 * 1024) + b"FORWARDED"
        body, headers = _multipart("forward.bin", payload)
        headers["Cookie"] = cookie
        status, _resp_headers, data = f.client.request(
            "POST", "/api/peers/remote-dev/files", body=body, headers=headers
        )
        assert status == 200, (status, data[:300])
        result = json.loads(data)
        task_id = result["task_id"]

        staging_dir = f.web_data / "mobile_bridge" / "staging"
        staged = _wait_for(lambda: next(iter(staging_dir.glob("forward.bin*")), None), timeout=5)
        assert staged is not None and staged.exists(), "staged file must exist while paused"

        status, _headers, action = f.client.json(
            "POST", "/api/transfers/" + task_id + "/resume", cookie=cookie
        )
        assert status == 200, action

        received = f.root / "remote_down" / "forward.bin"
        _wait_for(lambda: received.exists() and received.stat().st_size == len(payload), timeout=10)
        _wait_for(lambda: not staged.exists(), timeout=8)

        expected = hashlib.sha256(payload).hexdigest()
        assert sha256_of_file(received) == expected
        task = f.bridge.transfer_manager.get_task(task_id)
        assert getattr(task, "status", None) == "completed"
    finally:
        f.close()


def test_lifecycle_and_withdrawn_modal_qr():
    f = Fixture()
    try:
        port = f.web_port
        assert f.bridge.is_running
        f.bridge.stop()
        assert not f.bridge.is_running
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            probe.bind(("127.0.0.1", port))
        finally:
            probe.close()
        time.sleep(0.3)
        assert not any(t.name == "MobileBridgeHTTP" and t.is_alive()
                       for t in threading.enumerate())

        # Withdrawn-window QR generation must not raise Tcl/DnD errors.
        import customtkinter as ctk
        from gui.components import build_qr_image

        root = ctk.CTk()
        try:
            root.withdraw()
            window = ctk.CTkToplevel(root)
            window.withdraw()
            image = build_qr_image(f.bridge.pair_url)
            photo = ctk.CTkImage(light_image=image, dark_image=image, size=(240, 240))
            label = ctk.CTkLabel(window, image=photo, text="")
            label.pack()
            window.update_idletasks()
            label.destroy()
            window.destroy()
        finally:
            root.destroy()
    finally:
        f.close()


def main() -> int:
    tests = [
        test_unauthenticated_requests_rejected,
        test_pairing_flow,
        test_regenerate_token_invalidates_sessions,
        test_multi_subscriber_event_fanout,
        test_direct_host_upload_and_download_integrity,
        test_path_traversal_rejected,
        test_forward_upload_to_peer_and_staged_cleanup,
        test_lifecycle_and_withdrawn_modal_qr,
    ]
    failures = []
    for test in tests:
        try:
            test()
            print("PASS " + test.__name__)
        except Exception:
            failures.append(test.__name__)
            print("FAIL " + test.__name__)
            import traceback
            traceback.print_exc()
    if failures:
        print("\n%d test(s) failed: %s" % (len(failures), failures))
        return 1
    print("\nAll %d mobile bridge tests passed" % len(tests))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
