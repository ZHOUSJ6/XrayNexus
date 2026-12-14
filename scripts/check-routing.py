"""Exercise IPv6 and HTTP CONNECT routing against local-only, controlled listeners."""

import contextlib
import json
import pathlib
import runpy
import socket
import subprocess
import tempfile
import time

transport = runpy.run_path("/tests/check-transports.py")
core = transport["core"]


def ipv6(stack):
    sock = stack.enter_context(socket.socket(socket.AF_INET6))
    sock.bind(("::1", 0))
    sock.listen()
    sock.settimeout(6)
    return sock


def start(stack, state, config, port):
    path = state / "server.json"
    path.write_text(json.dumps(config))
    proc = subprocess.Popen(
        ["/lab/xray", "run", "-c", str(path)],
        env={
            "NEXUS_METER_SOCKET": str(state / "meter.sock"),
            "NEXUS_USER_KEY_FILE": str(state / "user.key"),
        },
        stdout=subprocess.DEVNULL,
    )

    def stop():
        proc.terminate()
        proc.wait(5)

    stack.callback(stop)
    for _ in range(100):
        assert proc.poll() is None, "IPv6 test core exited"
        try:
            with socket.create_connection(("::1", port), timeout=1):
                return
        except ConnectionRefusedError:
            time.sleep(0.03)
    raise TimeoutError("IPv6 listener")


def run():
    with contextlib.ExitStack() as stack:
        state = pathlib.Path(stack.enter_context(tempfile.TemporaryDirectory()))
        events = transport["collector"](stack, state)
        dest6 = ipv6(stack)
        dest4 = stack.enter_context(core["listener"]("127.0.0.4"))
        reserved = ipv6(stack)
        port = reserved.getsockname()[1]
        reserved.close()
        # The default outbound discards traffic. Only the two local rules match.
        name = "billing-test.example"
        config = {
            "log": {"loglevel": "error"},
            "inbounds": [
                {
                    "tag": "local",
                    "listen": "::1",
                    "port": port,
                    "protocol": "http",
                    "settings": {},
                }
            ],
            "outbounds": [
                {"protocol": "blackhole", "tag": "reject"},
                {"protocol": "freedom", "tag": "v6-test"},
                {
                    "protocol": "freedom",
                    "tag": "fixture-1",
                    "settings": {"domainStrategy": "UseIPv4"},
                },
            ],
            "dns": {"hosts": {name: "127.0.0.4"}, "servers": ["localhost"]},
            "routing": {
                "balancers": [
                    {
                        "tag": "pool",
                        "selector": ["fixture-"],
                        "strategy": {"type": "random"},
                    }
                ],
                "rules": [
                    {
                        "type": "field",
                        "domain": ["full:" + name],
                        "balancerTag": "pool",
                    },
                    {
                        "type": "field",
                        "ip": ["::1/128"],
                        "inboundTag": ["local"],
                        "network": "tcp",
                        "outboundTag": "v6-test",
                    },
                ],
            },
        }
        start(stack, state, config, port)
        for index, (host, target) in enumerate([("[::1]", dest6), (name, dest4)]):
            addr = f"{host}:{target.getsockname()[1]}"
            with socket.create_connection(("::1", port), timeout=5) as client:
                client.sendall(
                    f"CONNECT {addr} HTTP/1.1\r\nHost: {addr}\r\n\r\n".encode()
                )
                header = b""
                while not header.endswith(b"\r\n\r\n"):
                    header += core["receive"](client, 1)
                    assert len(header) < 4096
                assert b" 200 " in header
                client.sendall(bytes(171 + index))
                with target.accept()[0] as peer:
                    peer.settimeout(5)
                    assert core["receive"](peer, 171 + index) == bytes(171 + index)
                    core["transfer"](peer, client, 701 + index)
        closed = {}
        for _ in range(6):
            frame = json.loads(events.get(timeout=6))
            for f in frame["flows"]:
                assert f["source_ip"] == "::1" and f["inbound"] == "local"
                assert not f.get("can_disconnect", False)
                if f.get("ended_ms"):
                    assert f["outbound"] not in closed
                    closed[f["outbound"]] = f
            if len(closed) == 2:
                break
        a, b = closed["v6-test"], closed["fixture-1"]
        assert a["target_ip"] == "::1" and not a.get("domain")
        assert b["domain"] == name
        assert (a["uplink"], a["downlink"], b["uplink"], b["downlink"]) == (
            171,
            701,
            172,
            702,
        )
        print(
            "PASS HTTP CONNECT, IPv6 source and target, DNS hosts, explicit IP and balancer selection, payload bytes"
        )


if __name__ == "__main__":
    run()
