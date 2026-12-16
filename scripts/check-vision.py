"""Only isolated synthetic destinations, accounts and TLS certificates."""

import base64
import contextlib
import json
import os
from pathlib import Path
import queue
import runpy
import socket
import socketserver
import ssl
import struct
import subprocess
import tempfile
import threading
import time
import uuid

helpers = runpy.run_path("/tests/check-core.py")
listen = helpers["listener"]
receive = helpers["receive"]
HOST = "127.0.0.1"
NAME = "example.test"
FLOW = "xtls-rprx-vision"


def port():
    with listen(HOST) as sock:
        return sock.getsockname()[1]


def start(stack, base, role, config, entry, observe=False):
    path = base / (role + ".json")
    config["log"] = {"loglevel": "error"}
    path.write_text(json.dumps(config))
    env = {}
    if observe:
        env = {
            "NEXUS_METER_SOCKET": str(base / "meter.sock"),
            "NEXUS_USER_KEY_FILE": str(base / "user.key"),
        }
    p = subprocess.Popen(
        ["/lab/xray", "run", "-c", str(path)], env=env, stdout=subprocess.DEVNULL
    )

    def cleanup():
        p.terminate()
        p.wait(timeout=5)

    stack.callback(cleanup)
    for _ in range(150):
        assert p.poll() is None, role + " exited"
        try:
            socket.create_connection((HOST, entry), timeout=1).close()
            return
        except ConnectionRefusedError:
            time.sleep(0.02)
    raise TimeoutError(role)


class TLSFixture:
    def __init__(self, stack, base):
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        self.ctx.set_alpn_protocols(["h2", "http/1.1"])
        self.ctx.load_cert_chain(base / "cert.pem", base / "key.pem")
        self.front = stack.enter_context(listen(HOST))
        self.front.settimeout(0.3)
        self.alive = True
        stack.callback(self.stop)
        threading.Thread(target=self.serve, daemon=True).start()

    def stop(self):
        self.alive = False

    def serve(self):
        while self.alive:
            try:
                conn = self.front.accept()[0]
                threading.Thread(
                    target=self.handshake, args=(conn,), daemon=True
                ).start()
            except socket.timeout:
                pass
            except OSError:
                return

    def handshake(self, conn):
        try:
            conn.settimeout(5)
            with self.ctx.wrap_socket(conn, server_side=True) as tls:
                if tls.recv(4096):
                    tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
        except OSError:
            conn.close()


# Count the encrypted records at the test endpoint itself. No proxy keys,
# traffic interception or inspection of third-party connections is involved.
class Endpoint:
    def __init__(self, stack, port, destination, base, tls):
        self.sock = stack.enter_context(
            socket.create_connection((HOST, port), timeout=10)
        )
        self.sock.sendall(bytes([5, 1, 0]))
        assert receive(self.sock, 2) == bytes([5, 0])
        self.sock.sendall(
            bytes([5, 1, 0, 1])
            + socket.inet_aton(HOST)
            + struct.pack("!H", destination.getsockname()[1])
        )
        assert receive(self.sock, 10)[:2] == bytes([5, 0])
        self.inbox, self.outbox = ssl.MemoryBIO(), ssl.MemoryBIO()
        client = ssl.create_default_context(cafile=str(base / "cert.pem"))
        client.minimum_version = ssl.TLSVersion.TLSv1_3
        self.ssl = client.wrap_bio(self.inbox, self.outbox, server_hostname=NAME)
        self.up = self.down = 0
        self.requests = queue.Queue()
        self.done = queue.Queue()
        threading.Thread(
            target=self.server, args=(destination, tls), daemon=True
        ).start()
        self.pump(self.ssl.do_handshake)

    def server(self, destination, tls):
        try:
            peer = destination.accept()[0]
            peer.settimeout(12)
            with tls.wrap_socket(peer, server_side=True) as conn:
                while True:
                    upload, download = self.requests.get(timeout=12)
                    if upload is None:
                        conn.unwrap().close()
                        break
                    assert receive(conn, len(upload)) == upload
                    conn.sendall(download)
            self.done.put(True)
        except Exception as e:
            self.done.put(e)

    def flush(self):
        data = self.outbox.read()
        if data:
            self.sock.sendall(data)
            self.up += len(data)

    def pump(self, operation):
        while True:
            try:
                result = operation()
                self.flush()
                return result
            except ssl.SSLWantReadError:
                self.flush()
                data = self.sock.recv(65536)
                assert data, "EOF before TLS shutdown"
                self.down += len(data)
                self.inbox.write(data)

    def transfer(self, up, down):
        upload, download = os.urandom(up), os.urandom(down)
        self.requests.put((upload, download))
        assert self.pump(lambda: self.ssl.write(upload)) == up
        result = bytearray()
        while len(result) < down:
            result.extend(self.pump(lambda: self.ssl.read(65536)))
        assert result == download

    def close(self):
        self.requests.put((None, None))
        self.pump(self.ssl.unwrap)
        assert self.done.get(timeout=5) is True
        self.sock.close()


def verify():
    with contextlib.ExitStack() as stack:
        base = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        (base / "user.key").write_text(helpers["KEY"])
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-days",
                "1",
                "-subj",
                "/CN=" + NAME,
                "-addext",
                "subjectAltName=DNS:" + NAME,
                "-keyout",
                "key.pem",
                "-out",
                "cert.pem",
            ],
            cwd=base,
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        tls = TLSFixture(stack, base)
        destination = [stack.enter_context(listen(HOST)) for _ in range(2)]
        silent_dest = stack.enter_context(listen(HOST))
        burst_dest = stack.enter_context(listen(HOST))
        server = stack.enter_context(
            socketserver.UnixStreamServer(str(base / "meter.sock"), helpers["Receiver"])
        )
        server.events, server.ack = queue.Queue(), True
        threading.Thread(target=server.serve_forever, daemon=True).start()
        stack.callback(server.shutdown)
        # Only the two ephemeral loopback endpoints in this networkless fixture.
        fixture_access = {
            "finalRules": [
                {
                    "action": "allow",
                    "network": "tcp",
                    "ip": [HOST],
                    "port": str(dest.getsockname()[1]),
                }
                for dest in (*destination, silent_dest, burst_dest)
            ]
        }
        ss, entry = port(), port()
        secret = {
            "method": "2022-blake3-aes-256-gcm",
            "password": base64.b64encode(os.urandom(32)).decode(),
        }
        start(
            stack,
            base,
            "relay",
            {
                "inbounds": [
                    {
                        "listen": HOST,
                        "port": ss,
                        "protocol": "shadowsocks",
                        "settings": secret,
                    }
                ],
                "outbounds": [{"protocol": "freedom", "settings": fixture_access}],
            },
            ss,
        )
        keys = subprocess.check_output(["/lab/xray", "x25519"], text=True).splitlines()
        private, public = [line.split(":", 1)[1].strip() for line in keys[:2]]
        sid = os.urandom(8).hex()
        user = {"id": str(uuid.uuid4()), "flow": FLOW}
        site = tls.front.getsockname()[1]
        start(
            stack,
            base,
            "server",
            {
                # Tight idle windows so reclaim tests finish fast, while still
                # leaving ample margin for the initial live/closed reconciles.
                "policy": {
                    "levels": {"0": {"connIdle": 4, "uplinkOnly": 2, "downlinkOnly": 2}}
                },
                "inbounds": [
                    {
                        "tag": "entry",
                        "listen": HOST,
                        "port": entry,
                        "protocol": "vless",
                        "settings": {
                            "clients": [{**user}],
                            "decryption": "none",
                            "fallbacks": [{"name": NAME, "dest": site, "xver": 0}],
                        },
                        "streamSettings": {
                            "network": "tcp",
                            "security": "reality",
                            "realitySettings": {
                                "target": HOST + ":" + str(site),
                                "xver": 0,
                                "serverNames": [NAME],
                                "privateKey": private,
                                "shortIds": [sid],
                            },
                        },
                    }
                ],
                "outbounds": [
                    {
                        "protocol": "shadowsocks",
                        "tag": "relay",
                        "settings": {
                            "servers": [{**secret, "address": HOST, "port": ss}]
                        },
                    },
                    {
                        "protocol": "freedom",
                        "tag": "direct",
                        "settings": fixture_access,
                    },
                ],
                "routing": {
                    "rules": [
                        {
                            "type": "field",
                            "port": str(destination[1].getsockname()[1]),
                            "outboundTag": "direct",
                        }
                    ]
                },
            },
            entry,
            True,
        )
        browser = ssl.create_default_context(cafile=str(base / "cert.pem"))
        with browser.wrap_socket(
            socket.create_connection((HOST, entry), timeout=5), server_hostname=NAME
        ) as conn:
            conn.sendall(b"GET / HTTP/1.1\r\nHost: example.test\r\n\r\n")
            assert b"200 OK" in conn.recv(512)
        endpoints = {}
        client0_port = 0
        for i, path in enumerate(["relay", "direct"]):
            local = port()
            source = "127.0.0." + str(i + 2)
            start(
                stack,
                base,
                "client" + str(i),
                {
                    "inbounds": [
                        {
                            "listen": HOST,
                            "port": local,
                            "protocol": "socks",
                            "settings": {"auth": "noauth"},
                        }
                    ],
                    "outbounds": [
                        {
                            "protocol": "vless",
                            "sendThrough": source,
                            "settings": {
                                "vnext": [
                                    {
                                        "address": HOST,
                                        "port": entry,
                                        "users": [{**user, "encryption": "none"}],
                                    }
                                ]
                            },
                            "streamSettings": {
                                "network": "tcp",
                                "security": "reality",
                                "realitySettings": {
                                    "fingerprint": "chrome",
                                    "serverName": NAME,
                                    "password": public,
                                    "shortId": sid,
                                },
                            },
                        }
                    ],
                },
                local,
            )
            peer = Endpoint(stack, local, destination[i], base, tls.ctx)
            peer.transfer([4096, 777][i], [1048593, 65537][i])
            endpoints[source] = peer, path
            if i == 0:
                client0_port = local

        def reconcile(closed):
            end = time.monotonic() + 7
            ended = {}
            actual = {}
            while time.monotonic() < end:
                data = json.loads(server.events.get(timeout=5))
                if closed:
                    for s in data["flows"]:
                        assert s["source_ip"] in endpoints
                        if s.get("ended_ms"):
                            ended[s["source_ip"]] = s
                    actual = ended
                else:
                    actual = {s["source_ip"]: s for s in data["flows"]}
                    if len(actual) != 2:
                        continue
                    assert len(data["flows"]) == 2
                    if any(s.get("ended_ms") for s in actual.values()):
                        continue
                if len(actual) != len(endpoints):
                    continue
                for source, (endpoint, path) in endpoints.items():
                    flow = actual[source]
                    assert flow["outbound"] == path and flow["inbound"] == "entry"
                    assert flow["user_id"] == helpers["user_id"]("uuid/" + user["id"])
                    got = (flow["uplink"], flow["downlink"])
                    want = (endpoint.up, endpoint.down)
                    if got != want:
                        if closed:
                            raise AssertionError((path, got, want))
                        break
                else:
                    print(
                        "PASS Vision",
                        "closed" if closed else "live",
                        [(p, e.up, e.down) for e, p in endpoints.values()],
                    )
                    return
            raise AssertionError(("missing expected Vision totals", actual))

        reconcile(False)
        for peer, _ in endpoints.values():
            peer.close()
        reconcile(True)

        def socks_connect(target_port):
            sock = socket.create_connection((HOST, client0_port), timeout=10)
            sock.sendall(bytes([5, 1, 0]))
            assert receive(sock, 2) == bytes([5, 0])
            sock.sendall(
                bytes([5, 1, 0, 1])
                + socket.inet_aton(HOST)
                + struct.pack("!H", target_port)
            )
            assert receive(sock, 10)[:2] == bytes([5, 0])
            return sock

        def wait_ended(target_port, outbound, limit):
            # Batches may still hold flows from earlier checks; track only the
            # flow of this target until it reports its final sample.
            end = time.monotonic() + limit
            while time.monotonic() < end:
                try:
                    data = json.loads(server.events.get(timeout=1))
                except queue.Empty:
                    continue
                for s in data["flows"]:
                    if (
                        s.get("target_port") == target_port
                        and s.get("outbound") == outbound
                        and s.get("ended_ms")
                    ):
                        return s
            raise AssertionError(("flow did not end", target_port))

        # A silent destination never writes; the vless -> ss2022 relay flow must
        # still be reclaimed by the idle policy and end clean (v26.6.27
        # singbridge leak regression).
        silent_port = silent_dest.getsockname()[1]

        def hold_silent():
            try:
                conn = silent_dest.accept()[0]
            except OSError:
                return
            stack.callback(conn.close)
            try:
                conn.recv(4096)  # block without writing until the relay closes
            except OSError:
                pass

        threading.Thread(target=hold_silent, daemon=True).start()
        sock = socks_connect(silent_port)
        sock.sendall(b"x" * 64)
        flow = wait_ended(silent_port, "relay", 12)
        assert flow["ended_ms"] > 0
        assert flow["downlink"] == 0
        assert not flow.get("partial")
        sock.close()
        print("PASS Vision ss2022 idle reclaim")

        # Flooding downlink and abruptly resetting the client mid-flow must end
        # the flow without a partial flag: peer-initiated closes are not
        # accounting gaps and failed buffers are simply not counted.
        burst_port = burst_dest.getsockname()[1]

        def burst_serve():
            try:
                conn = burst_dest.accept()[0]
            except OSError:
                return
            stack.callback(conn.close)
            try:
                while True:
                    conn.sendall(b"D" * 32768)
            except OSError:
                pass

        threading.Thread(target=burst_serve, daemon=True).start()
        sock = socks_connect(burst_port)
        sock.sendall(b"GET")
        got = 0
        while got < 16384:
            part = sock.recv(65536)
            assert part, "EOF before burst reset"
            got += len(part)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        sock.close()
        flow = wait_ended(burst_port, "relay", 10)
        assert flow["ended_ms"] > 0
        assert flow["downlink"] > 0
        assert not flow.get("partial")
        print("PASS Vision abrupt close non-partial")


if __name__ == "__main__":
    verify()
