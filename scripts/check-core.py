"""Isolated metering regression. Run with scripts/test-core.sh, never on a live server."""

import contextlib
import hashlib
import hmac
import http.server
import json
import os
import pathlib
import queue
import socket
import socketserver
import struct
import subprocess
import tempfile
import threading
import time

KEY = os.urandom(32).hex()
PASS = os.urandom(12).hex()
USER = "fixture-user"
SECOND = "other-user"
TIMEOUT = 8


def listener(host):
    s = socket.socket()
    s.settimeout(TIMEOUT)
    s.bind((host, 0))
    s.listen()
    return s


def receive(sock, length):
    data = bytearray()
    while len(data) < length:
        part = sock.recv(length - len(data))
        assert part, "unexpected EOF"
        data.extend(part)
    return bytes(data)


def transfer(src, dst, size):
    data = os.urandom(size)
    for start in range(0, size, 32768):
        chunk = data[start : start + 32768]
        src.sendall(chunk)
        assert receive(dst, len(chunk)) == chunk


def connect(stack, port, source, user, target, denied=False):
    client = stack.enter_context(socket.socket())
    client.settimeout(TIMEOUT)
    client.bind((source, 0))
    client.connect(("127.0.0.1", port))
    client.sendall(bytes([5, 1, 2]))
    assert receive(client, 2) == bytes([5, 2])
    client.sendall(
        bytes([1, len(user)]) + user.encode() + bytes([len(PASS)]) + PASS.encode()
    )
    assert receive(client, 2) == bytes([1, 0])
    address, target_port = target.getsockname()
    client.sendall(
        bytes([5, 1, 0, 1]) + socket.inet_aton(address) + struct.pack("!H", target_port)
    )
    assert receive(client, 10)[:4] == bytes([5, 0, 0, 1])
    if denied:
        client.settimeout(2)
        try:
            assert client.recv(1) == b"", "denied connection unexpectedly received data"
        except ConnectionResetError:
            pass
        client.close()
        return
    peer = stack.enter_context(target.accept()[0])
    peer.settimeout(TIMEOUT)
    return client, peer


@contextlib.contextmanager
def proxy(directory, mode, extra=None):
    with listener("127.0.0.1") as port_lock:
        port = port_lock.getsockname()[1]
    config = {
        "log": {"loglevel": "none"},
        "inbounds": [
            {
                "tag": "entry",
                "listen": "127.0.0.1",
                "port": port,
                "protocol": "socks",
                "settings": {
                    "auth": "password",
                    "accounts": [
                        {"user": user, "pass": PASS} for user in [USER, SECOND]
                    ],
                },
            }
        ],
        "outbounds": [{"tag": "direct", "protocol": "freedom"}],
    }
    if extra:
        extra(config)
    (directory / "config.json").write_text(json.dumps(config))
    (directory / "user.key").write_text(KEY)
    env = {
        "NEXUS_METER_SOCKET": str(directory / "meter.sock"),
        "NEXUS_USER_KEY_FILE": str(directory / "user.key"),
        "XRAY_BUF_SPLICE": mode,
    }
    proc = subprocess.Popen(
        ["/lab/xray", "run", "-c", "config.json"],
        cwd=directory,
        env=env,
        stdout=subprocess.DEVNULL,
    )
    try:
        for _ in range(100):
            assert proc.poll() is None, "core exited"
            try:
                socket.create_connection(("127.0.0.1", port), timeout=1).close()
                break
            except ConnectionRefusedError:
                time.sleep(0.03)
        yield port
    finally:
        proc.terminate()
        proc.wait(timeout=5)


class Receiver(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        assert self.path == "/v1/batch"
        data = self.rfile.read(int(self.headers["Content-Length"]))
        self.send_response(204 if self.server.ack else 503)
        self.end_headers()
        self.server.events.put(data)


def user_id(user):
    return hmac.new(KEY.encode(), user.encode(), hashlib.sha256).hexdigest()[:32]


def run(mode):
    with contextlib.ExitStack() as stack:
        base = pathlib.Path(stack.enter_context(tempfile.TemporaryDirectory()))
        port = stack.enter_context(proxy(base, mode))
        target_a, target_b = [
            stack.enter_context(listener(host)) for host in ("127.0.0.4", "127.0.0.5")
        ]
        cases = [
            ("127.0.0.2", USER, target_a, 8192, 2097152),
            ("127.0.0.3", USER, target_b, 777, 65537),
            ("127.0.0.2", SECOND, target_a, 317, 1024),
        ]
        clients = []
        expected = {}
        for source, user, target, up, down in cases:
            client, peer = connect(stack, port, source, user, target)
            clients.append((client, peer))
            transfer(client, peer, up)
            transfer(peer, client, down)
            expected[(source, user_id(user))] = (target.getsockname()[0], up, down)
        # No collector existed for the first part of the session.
        server = stack.enter_context(
            socketserver.UnixStreamServer(str(base / "meter.sock"), Receiver)
        )
        server.events = queue.Queue()
        server.ack = False
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        stack.callback(server.shutdown)
        first = server.events.get(timeout=TIMEOUT)
        assert all(word.encode() not in first for word in (USER, PASS, KEY, SECOND))
        server.ack = True
        assert first == server.events.get(timeout=TIMEOUT), (
            "unacknowledged bytes changed"
        )
        seq = json.loads(first)["seq"]
        assert seq == 1
        identities = {}
        closed = set()

        def wait_for(test):
            nonlocal seq
            until = time.monotonic() + TIMEOUT
            while time.monotonic() < until:
                data = json.loads(server.events.get(timeout=TIMEOUT))
                assert data["seq"] == seq + 1 and data["skipped"] == 0
                seq = data["seq"]
                values = {}
                for flow in data["flows"]:
                    key = flow["source_ip"], flow["user_id"]
                    assert (
                        key in expected and key not in values and key not in closed
                    ), flow
                    assert flow["network"] == "tcp"
                    assert (flow["inbound"], flow["outbound"]) == ("entry", "direct")
                    assert identities.setdefault(key, flow["id"]) == flow["id"]
                    values[key] = (flow["target_ip"], flow["uplink"], flow["downlink"])
                    if flow.get("ended_ms"):
                        assert values[key] == expected[key], (key, values, expected)
                        closed.add(key)
                if test(values):
                    return
            raise AssertionError((values, expected, closed))

        wait_for(lambda values: values == expected)
        assert not closed and len(set(identities.values())) == 3
        for (client, peer), (source, user, target, up, down) in zip(clients, cases):
            transfer(peer, client, 17)
            expected[source, user_id(user)] = (target.getsockname()[0], up, down + 17)
        wait_for(lambda values: values == expected)
        assert not closed, "active flow ended early"
        for client, peer in clients:
            peer.close()
            client.close()
        wait_for(lambda _: len(closed) == 3)
        wait_for(lambda values: not values)
        print(
            "PASS",
            mode,
            "3 flows, source/user association, live totals, 17-byte tail, final, retry",
            flush=True,
        )


if __name__ == "__main__":
    for path in ("auto", "disable"):
        run(path)
