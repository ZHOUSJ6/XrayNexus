"""Isolated multi-destination UDP, Mux and HTTP transport integration fixtures."""

import contextlib
import json
import pathlib
import queue
import runpy
import socket
import socketserver
import struct
import tempfile
import threading
import uuid

fixture = runpy.run_path("/tests/check-vision.py")
core = fixture["helpers"]
HOST = fixture["HOST"]


def collector(stack, state):
    (state / "user.key").write_text(core["KEY"])
    server = stack.enter_context(
        socketserver.UnixStreamServer(str(state / "meter.sock"), core["Receiver"])
    )
    server.events = queue.Queue()
    server.ack = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    stack.callback(server.shutdown)
    return server.events


def check_udp(xudp=False):
    with contextlib.ExitStack() as stack:
        base = pathlib.Path(stack.enter_context(tempfile.TemporaryDirectory()))
        events = collector(stack, base)

        def enable(config):
            config["inbounds"][0]["settings"]["udp"] = True

        if xudp:
            # An isolated VLESS pair exposes two datagram targets through
            # one SOCKS association. Only the VLESS server has a meter.
            entry, port = fixture["port"](), fixture["port"]()
            uid = str(uuid.uuid4())
            fixture["start"](
                stack,
                base,
                "udp-server",
                {
                    "inbounds": [
                        {
                            "tag": "fixture",
                            "listen": HOST,
                            "port": entry,
                            "protocol": "vless",
                            "settings": {
                                "clients": [{"id": uid}],
                                "decryption": "none",
                            },
                        }
                    ],
                    "outbounds": [
                        {
                            "protocol": "freedom",
                            "tag": "egress",
                            "settings": {
                                "finalRules": [
                                    {
                                        "action": "allow",
                                        "network": "udp",
                                        "ip": ["127.0.0.4", "127.0.0.5"],
                                    }
                                ]
                            },
                        }
                    ],
                },
                entry,
                True,
            )
            fixture["start"](
                stack,
                base,
                "udp-client",
                {
                    "inbounds": [
                        {
                            "listen": HOST,
                            "port": port,
                            "protocol": "socks",
                            "settings": {
                                "udp": True,
                                "auth": "password",
                                "accounts": [
                                    {"user": core["USER"], "pass": core["PASS"]}
                                ],
                            },
                        }
                    ],
                    "outbounds": [
                        {
                            "protocol": "vless",
                            "mux": {
                                "enabled": True,
                                "concurrency": 4,
                                "xudpConcurrency": 2,
                            },
                            "settings": {
                                "vnext": [
                                    {
                                        "address": HOST,
                                        "port": entry,
                                        "users": [{"id": uid, "encryption": "none"}],
                                    }
                                ]
                            },
                        }
                    ],
                },
                port,
            )
        else:
            port = stack.enter_context(core["proxy"](base, "auto", enable))
        control = stack.enter_context(socket.create_connection((HOST, port), timeout=6))
        control.sendall(bytes([5, 1, 2]))
        assert core["receive"](control, 2) == bytes([5, 2])
        user, password = core["USER"].encode(), core["PASS"].encode()
        control.sendall(
            bytes([1, len(user)]) + user + bytes([len(password)]) + password
        )
        assert core["receive"](control, 2) == bytes([1, 0])
        control.sendall(bytes([5, 3, 0, 1]) + bytes(6))
        response = core["receive"](control, 10)
        assert response[:4] == bytes([5, 0, 0, 1])
        relay = (HOST, struct.unpack("!H", response[-2:])[0])

        def udp(ip):
            s = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            s.bind((ip, 0))
            s.settimeout(5)
            return s

        source = udp(HOST)
        targets = [udp("127.0.0.4"), udp("127.0.0.5")]
        expected = {}
        for i in [0, 1, 0, 1, 1]:
            target = targets[i]
            addr, port = target.getsockname()
            header = (
                bytes([0, 0, 0, 1]) + socket.inet_aton(addr) + struct.pack("!H", port)
            )
            up, down = b"x" * (13 + i), b"y" * (19 + 2 * i)
            source.sendto(header + up, relay)
            actual, remote = target.recvfrom(1024)
            assert actual == up
            target.sendto(down, remote)
            assert source.recvfrom(1024)[0] == header + down
            a, b = expected.get(addr, (0, 0))
            expected[addr] = (a + len(up), b + len(down))
        for _ in range(5):
            frames = json.loads(events.get(timeout=5))["flows"]
            actual = {f["target_ip"]: (f["uplink"], f["downlink"]) for f in frames}
            if actual == expected and len(frames) == 2:
                assert all(f["network"] == "udp" for f in frames)
                if xudp:
                    assert all(
                        f.get("user_id") == core["user_id"]("uuid/" + uid)
                        for f in frames
                    )
                    assert all(f.get("carrier", 0) > 0 for f in frames)
                print(
                    "PASS",
                    "XUDP" if xudp else "UDP",
                    "two targets in same association",
                    actual,
                )
                return
        raise AssertionError((actual, expected))


def run(transport, mux=False, protocol="vless", mode="packet-up"):
    with contextlib.ExitStack() as stack:
        base = pathlib.Path(stack.enter_context(tempfile.TemporaryDirectory()))
        events = collector(stack, base)
        targets = [stack.enter_context(core["listener"](HOST)) for _ in range(2)]
        entry, local = fixture["port"](), fixture["port"]()
        uid = str(uuid.uuid4())
        user = {"id": uid}
        client = {"id": uid}
        settings = {"clients": [user]}
        if protocol == "vless":
            settings["decryption"] = "none"
            client["encryption"] = "none"
        elif protocol == "vmess":
            client["security"] = "auto"
        elif protocol == "trojan":
            user = {"password": uid, "email": core["USER"]}
            settings = {"clients": [user]}
        stream = {"network": transport}
        if transport == "xhttp":
            stream["xhttpSettings"] = {"mode": mode, "path": "/fixture"}
        if transport == "grpc":
            stream["grpcSettings"] = {"serviceName": "fixture"}
        outbound = {"vnext": [{"address": HOST, "port": entry, "users": [client]}]}
        if protocol == "trojan":
            outbound = {"servers": [{"address": HOST, "port": entry, "password": uid}]}
        allow = {
            "finalRules": [
                {"action": "allow", "ip": [HOST], "port": str(t.getsockname()[1])}
                for t in targets
            ]
        }
        fixture["start"](
            stack,
            base,
            "server",
            {
                "inbounds": [
                    {
                        "listen": HOST,
                        "port": entry,
                        "protocol": protocol,
                        "tag": "fixture",
                        "settings": settings,
                        "streamSettings": stream,
                    }
                ],
                "outbounds": [
                    {"protocol": "freedom", "tag": "egress", "settings": allow}
                ],
            },
            entry,
            True,
        )
        fixture["start"](
            stack,
            base,
            "client",
            {
                "inbounds": [
                    {
                        "listen": HOST,
                        "port": local,
                        "protocol": "socks",
                        "settings": {
                            "auth": "password",
                            "accounts": [{"user": core["USER"], "pass": core["PASS"]}],
                        },
                    }
                ],
                "outbounds": [
                    {
                        "protocol": protocol,
                        "settings": outbound,
                        "streamSettings": stream,
                        "mux": {"enabled": mux, "concurrency": 4},
                    }
                ],
            },
            local,
        )
        pairs = []
        expected = {}
        for i, t in enumerate(targets):
            client, peer = core["connect"](stack, local, HOST, core["USER"], t)
            pairs.append((client, peer))
            up, down = (757 + i, 16381 + i)
            core["transfer"](client, peer, up)
            core["transfer"](peer, client, down)
            expected[t.getsockname()[1]] = (up, down)

        def expect(snapshot):
            values = {s["target_port"]: (s["uplink"], s["downlink"]) for s in snapshot}
            if len(snapshot) != 2 or values != expected:
                return False
            if mux:
                assert len({s["carrier"] for s in snapshot}) == 1
            if protocol in ["vmess", "vless"]:
                assert all(
                    s["user_id"] == core["user_id"]("uuid/" + uid) for s in snapshot
                )
            return True

        for _ in range(5):
            snapshot = json.loads(events.get(timeout=5))["flows"]
            if expect(snapshot):
                break
        else:
            raise AssertionError((protocol, transport, mux, snapshot))
        pairs[0][1].close()
        pairs[0][0].close()
        core["transfer"](pairs[1][1], pairs[1][0], 17)
        pairs[1][1].close()
        pairs[1][0].close()
        expected[targets[1].getsockname()[1]] = (758, 16399)
        terminal = {}
        for _ in range(6):
            for f in json.loads(events.get(timeout=6))["flows"]:
                if f.get("ended_ms"):
                    assert f["id"] not in terminal
                    terminal[f["id"]] = f
            if expect(list(terminal.values())):
                print(
                    "PASS",
                    protocol,
                    transport,
                    mode if transport == "xhttp" else "",
                    "mux" if mux else "plain",
                    "two concurrent flows and tail",
                )
                return
        raise AssertionError((protocol, transport, mux, terminal))


if __name__ == "__main__":
    check_udp()
    check_udp(True)
    run("tcp", mux=True)
    run("xhttp")
    run("xhttp", mode="stream-up")
    run("xhttp", mode="stream-one")
    run("ws")
    run("grpc")
    run("tcp", protocol="vmess")
    run("tcp", protocol="trojan")
