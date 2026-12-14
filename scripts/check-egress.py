"""No external network. An HTTPS fixture is reachable via a loopback SOCKS path."""

import contextlib
import http.server
import importlib.util
import json
from pathlib import Path
import ssl
import subprocess
import tempfile
import threading

spec = importlib.util.spec_from_file_location("pipeline", "/tests/check-pipeline.py")
p = importlib.util.module_from_spec(spec)
spec.loader.exec_module(p)


def check(stack):
    base = Path(stack.enter_context(tempfile.TemporaryDirectory()))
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
            "/CN=test.invalid",
            "-addext",
            "subjectAltName=IP:127.0.0.4",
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
    status = 302
    visited = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_HEAD(self):
            visited.append(self.path)
            self.send_response(status)
            if status == 302:
                self.send_header("Location", "/never-follow")
            self.end_headers()

    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(base / "cert.pem", base / "key.pem")
    target = stack.enter_context(http.server.HTTPServer(("127.0.0.4", 0), Handler))
    target.socket = tls.wrap_socket(target.socket, server_side=True)
    threading.Thread(target=target.serve_forever, daemon=True).start()
    stack.callback(target.shutdown)

    def local_only(config):
        config["inbounds"][0]["settings"] = {"auth": "noauth"}
        config["outbounds"][0]["settings"] = {
            "finalRules": [
                {
                    "action": "allow",
                    "network": "tcp",
                    "ip": ["127.0.0.4"],
                    "port": str(target.server_port),
                }
            ]
        }

    port = stack.enter_context(p.core["proxy"](base, "auto", local_only))
    node = p.node("本地出站探测")
    token = base / "token"
    token.write_text(node["token"])
    checks = base / "checks.json"
    checks.write_text(
        json.dumps(
            [
                dict(
                    tag="fixture-exit",
                    proxy=f"127.0.0.1:{port}",
                    url=f"https://127.0.0.4:{target.server_port}/private-check",
                )
            ]
        )
    )
    env = {
        "NEXUS_STATE": str(base),
        "NEXUS_NODE_TOKEN_FILE": str(token),
        "NEXUS_CENTRAL": "http://127.0.0.1:8080",
        "NEXUS_INTERFACE": "lo",
        "NEXUS_PROBES_FILE": str(checks),
        "SSL_CERT_FILE": str(base / "cert.pem"),
    }
    alert = "/api/v1/alerts"
    settings = p.request(alert)["thresholds"]

    def measured(ok):
        snapshot = p.system(node)["sample"] or {}
        assert "private-check" not in json.dumps(snapshot)
        return any(
            x["ok"] == ok and x["at_ms"] > 0
            for x in snapshot.get("probes", [])
            if x.get("tag") == "fixture-exit"
        )

    def incident(closed):
        response = p.request(alert, settings)
        assert response["probes"]
        assert "private-check" not in json.dumps(response)
        events = [e for e in response["incidents"] if e["kind"] == "outbound"]
        assert len(events) == 1 and bool(events[0]["closed"]) == closed

    reporter = p.process(stack, "agent", env)
    p.wait(lambda: measured(False), 40)
    incident(False)
    incident(False)
    p.stop(reporter)
    assert visited == ["/private-check"], visited
    status = 204
    p.process(stack, "agent", env)
    p.wait(lambda: measured(True), 40)
    incident(True)
    assert visited == ["/private-check", "/private-check"], visited
    assert p.overview(node)["uplink_bytes"] > 0
    print(
        "PASS outbound: isolated HTTPS via SOCKS, refused redirect, no URL leak, dedup and recovery"
    )


if __name__ == "__main__":
    with contextlib.ExitStack() as stack:
        p.central(stack)
        check(stack)
