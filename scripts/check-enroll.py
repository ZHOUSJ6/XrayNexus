"""End-to-end verification of one-click node enrollment, install.sh and auto-discovery."""

import concurrent.futures
import hashlib
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import threading
import time
import uuid

address = sys.argv[1]
assert address.startswith("127.0.0.1:")
origin = "http://" + address
root = Path(__file__).resolve().parents[1]
cookie = ""


def api(method, path, payload=None, token=None, status=200):
    headers = {}
    if payload is not None:
        headers["Content-Type"] = "application/json"
    if path.startswith("/api/v1/"):
        headers["X-Nexus-Request"] = "console"
    if token:
        headers["Authorization"] = "Bearer " + token
    elif cookie:
        headers["Cookie"] = cookie
    conn = HTTPConnection(address, timeout=15)
    try:
        body = json.dumps(payload) if payload is not None else None
        conn.request(method, path, body, headers)
        res = conn.getresponse()
        raw = res.read()
        assert res.status == status, (method, path, res.status, status)
        if path == "/api/v1/login":
            return res.getheader("Set-Cookie").split(";")[0]
        return json.loads(raw) if raw else None
    finally:
        conn.close()


def start_mock_release_server(binary_bytes):
    good_sha = hashlib.sha256(binary_bytes).hexdigest()
    bad_sha = "0" * 64
    files = {
        "/nexus-node-linux-amd64": binary_bytes,
        "/SHA256SUMS": f"{good_sha}  nexus-node-linux-amd64\n".encode(),
        "/SHA256SUMS.bad": f"{bad_sha}  nexus-node-linux-amd64\n".encode(),
    }

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/redirect":
                self.send_response(302)
                self.send_header("Location", "/nexus-node-linux-amd64")
                self.end_headers()
                return
            data = files.get(self.path)
            if data is None:
                self.send_response(404)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *_args):
            pass

    srv = HTTPServer(("127.0.0.1", 0), Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


def run_piped_install(env_extra):
    script = (root / "scripts/install.sh").read_bytes()
    env = {"PATH": os.environ["PATH"], **env_extra}
    return subprocess.run(
        ["/bin/sh"],
        input=script,
        capture_output=True,
        env=env,
        timeout=25,
    )


settings = dict(line.split("=", 1) for line in Path(".env").read_text().splitlines())
cookie = api("POST", "/api/v1/login", {"password": settings["NEXUS_ADMIN_PASSWORD"]})

# 1. Create a single-use enrollment key with preset role=entry
created = api(
    "POST",
    "/api/v1/enrollments",
    {"action": "create", "label": "东京一键节点", "role": "entry", "ttl_minutes": 30, "max_uses": 1},
)
key = created["token"]
assert re.fullmatch(r"ne_[0-9A-Za-z_-]{43}", key)
assert created["repo"] and created["ref"]

fixture_bin = b"#!/bin/sh\necho fixture-nexus-node\n"
srv, mock_url = start_mock_release_server(fixture_bin)
try:
    with tempfile.TemporaryDirectory() as work:
        dest = Path(work)
        units = dest / "etc/systemd/system"
        units.mkdir(parents=True)
        existing_xray = units / "xray.service"
        existing_xray.write_text("[Service]\nExecStart=/usr/local/bin/xray\n")

        base_env = {
            "DESTDIR": str(dest),
            "NEXUS_ARCH": "amd64",
            "NEXUS_CENTRAL": origin,
            "NEXUS_ENROLL_KEY": key,
            "NEXUS_BINARY_URL": mock_url + "/nexus-node-linux-amd64",
            "NEXUS_CHECKSUMS_URL": mock_url + "/SHA256SUMS",
        }

        # A custom download must not silently skip the integrity check.
        missing = run_piped_install({**base_env, "NEXUS_CHECKSUMS_URL": ""})
        assert missing.returncode != 0 and not (dest / "opt").exists()
        assert key.encode() not in (missing.stdout + missing.stderr)
        for bad_options in (
            {"NEXUS_QUEUE_MIB": "1"},
            {"NEXUS_QUEUE_MIB": "4097"},
            {"NEXUS_BINARY_URL": mock_url + "/redirect"},
        ):
            refused = run_piped_install({**base_env, **bad_options})
            assert refused.returncode != 0 and not (dest / "opt").exists()
            assert key.encode() not in refused.stdout + refused.stderr
        # Do not follow a pre-existing installation-directory symlink.
        untouched = dest / "other-directory"
        untouched.mkdir(mode=0o700)
        link = dest / "etc/xray-nexus"
        link.symlink_to(untouched, target_is_directory=True)
        refused = run_piped_install(base_env)
        assert refused.returncode != 0 and not list(untouched.iterdir())
        link.unlink()
        # 2. Tampered SHA256SUMS must fail BEFORE consuming the enrollment key
        bad = run_piped_install({**base_env, "NEXUS_CHECKSUMS_URL": mock_url + "/SHA256SUMS.bad"})
        assert bad.returncode != 0
        assert key.encode() not in (bad.stdout + bad.stderr)
        listing = api("GET", "/api/v1/enrollments")
        entry = next(i for i in listing["items"] if i["id"] == created["id"])
        assert entry["active"] and entry["used"] == 0

        # 3. Pre-existing target file must abort BEFORE consuming the enrollment key
        etc_dir = dest / "etc/xray-nexus"
        etc_dir.mkdir(mode=0o700)
        guard = etc_dir / "node.env"
        guard.write_text("KEEP_ME=1\n")
        blocked = run_piped_install(base_env)
        assert blocked.returncode != 0
        assert guard.read_text() == "KEEP_ME=1\n"
        listing = api("GET", "/api/v1/enrollments")
        entry = next(i for i in listing["items"] if i["id"] == created["id"])
        assert entry["active"] and entry["used"] == 0
        guard.unlink()
        etc_dir.rmdir()

        # 4. Real piped execution (`curl ... | sudo ... sh` equivalent) succeeds cleanly
        ok = run_piped_install(base_env)
        combined = ok.stdout + ok.stderr
        assert ok.returncode == 0, combined.decode(errors="replace")
        assert existing_xray.read_text() == "[Service]\nExecStart=/usr/local/bin/xray\n"

        # Verify file modes, contents, unit byte-for-byte parity, and zero secret echo
        node_bin = dest / "opt/xray-nexus/nexus-node"
        assert node_bin.read_bytes() == fixture_bin
        assert (node_bin.stat().st_mode & 0o777) == 0o755
        assert (etc_dir.stat().st_mode & 0o077) == 0

        reporter = (etc_dir / "reporter.token").read_text().strip()
        controller = (etc_dir / "controller.token").read_text().strip()
        env_text = (etc_dir / "node.env").read_text()
        assert re.fullmatch(r"nx_[0-9A-Za-z_-]{43}", reporter)
        assert re.fullmatch(r"nc_[0-9A-Za-z_-]{43}", controller)
        assert f"NEXUS_CENTRAL={origin}" in env_text
        for fname in ("node.env", "reporter.token", "controller.token"):
            f = etc_dir / fname
            assert (f.stat().st_mode & 0o077) == 0 and not f.is_symlink()
        for secret in (key, reporter, controller):
            assert secret.encode() not in combined, "secret leaked in installer output"
        for unit in ("xray-nexus.service", "xray-nexus-agent.service"):
            assert (units / unit).read_bytes() == (root / "deploy/systemd" / unit).read_bytes()

        # Second run refuses to overwrite
        twice = run_piped_install(base_env)
        assert twice.returncode != 0

        # 5. Single-use key is now exhausted and recorded the auto-discovered node
        listing = api("GET", "/api/v1/enrollments")
        entry = next(i for i in listing["items"] if i["id"] == created["id"])
        assert not entry["active"] and entry["used"] == 1
        assert len(entry["nodes"]) == 1
        discovered = entry["nodes"][0]
        assert discovered["name"] == "东京一键节点"
        node_id = discovered["id"]

        # Reusing exhausted key returns neutral stealth 401
        reused = api("POST", "/api/v2/enroll", {"hostname": "second-box"}, token=key, status=401)
        assert not re.search(r"xray|nexus|代理|节点", reused["error"], re.I)

        # Auto-discovered node already exists in overview with role=entry & enroll audit entry
        snap = api("GET", "/api/v1/overview?period=24h")
        node_row = next(n for n in snap["nodes"] if n["id"] == node_id)
        assert node_row["name"] == "东京一键节点" and node_row["role"] == "entry"
        assert any(op["action"] == "enroll" and op["node"] == "东京一键节点" for op in snap["operations"])

        # 6. Issued reporter token works on /api/v2/system and flips node to online=true
        now_ms = int(time.time() * 1000)
        api(
            "POST",
            "/api/v2/system",
            {
                "at_ms": now_ms,
                "boot": uuid.uuid4().hex,
                "device": "eth0",
                "index": 2,
                "rx": 1000,
                "tx": 2000,
                "cpu_total": 1000,
                "cpu_idle": 800,
                "memory_total": 1000000000,
                "memory_available": 600000000,
                "disk_total": 20000000000,
                "disk_available": 15000000000,
                "load1": 0.12,
                "uptime": 120,
            },
            token=reporter,
            status=204,
        )
        snap = api("GET", "/api/v1/overview?period=24h")
        node_row = next(n for n in snap["nodes"] if n["id"] == node_id)
        assert node_row["online"], "node did not turn online after first system sample"

        listing = api("GET", "/api/v1/enrollments")
        entry = next(i for i in listing["items"] if i["id"] == created["id"])
        assert entry["nodes"][0]["online"]

        # 7. Issued controller token works immediately on /api/v2/control (pre-enrolled managed state)
        api(
            "POST",
            "/api/v2/control",
            {"state": "stopped", "version": "26.11.9"},
            token=controller,
            status=200,
        )
        mgr = api("GET", f"/api/v1/nodes/{node_id}/manager")
        assert mgr["enrolled"] and mgr["state"] == "stopped" and mgr["version"] == "26.11.9"

        # 8. Concurrent multi-use enrollment (max_uses=2) + duplicate hostname collision safety
        multi = api(
            "POST",
            "/api/v1/enrollments",
            {"action": "create", "label": "", "role": "relay", "ttl_minutes": 30, "max_uses": 2},
        )
        multi_key = multi["token"]

        def try_enroll(_):
            headers = {"Content-Type": "application/json", "Authorization": "Bearer " + multi_key}
            conn = HTTPConnection(address, timeout=15)
            try:
                conn.request("POST", "/api/v2/enroll", json.dumps({"hostname": "debian"}), headers)
                res = conn.getresponse()
                body = res.read()
                return res.status, json.loads(body) if body else {}
            finally:
                conn.close()

        with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
            outcomes = list(pool.map(try_enroll, range(5)))
        ok_rows = [body for code, body in outcomes if code == 200]
        fail_codes = [code for code, _ in outcomes if code != 200]
        assert len(ok_rows) == 2 and all(c == 401 for c in fail_codes), fail_codes
        names = {r["name"] for r in ok_rows}
        assert len(names) == 2 and "debian" in names, names
        assert all(r["role"] == "relay" for r in ok_rows)

        # 9. Revoking an unused enrollment key immediately blocks /api/v2/enroll
        rev = api(
            "POST",
            "/api/v1/enrollments",
            {"action": "create", "label": "待撤销", "role": "unknown", "ttl_minutes": 30, "max_uses": 1},
        )
        api("POST", "/api/v1/enrollments", {"action": "revoke", "id": rev["id"]}, status=204)
        api("POST", "/api/v2/enroll", {"hostname": "revoked-box"}, token=rev["token"], status=401)

        # Exercise the same key channels as the console and unattended installs.
        with tempfile.TemporaryDirectory() as protected:
            env = {**base_env, "PATH": os.environ["PATH"]}
            del env["NEXUS_ENROLL_KEY"]
            for source in ("stdin", "file"):
                token = api("POST", "/api/v1/enrollments", {
                    "action":"create","label":"private-"+source, "role":"unknown",
                    "ttl_minutes":30,"max_uses":1})["token"]
                target = Path(protected)/source
                target.mkdir(mode=0o700)
                env["DESTDIR"]=str(target)
                args=["/bin/sh",str(root/"scripts/install.sh")]
                incoming=None
                if source=="stdin":
                    args.append("--key-stdin")
                    incoming=(token+"\n").encode()
                else:
                    path=Path(protected)/"credential"
                    path.write_text(token+"\n")
                    path.chmod(0o600)
                    args.extend(["--key-file",str(path)])
                run=subprocess.run(args,env=env,input=incoming,capture_output=True,timeout=25)
                assert token.encode() not in run.stdout+run.stderr
                assert run.returncode==0, ("private enrollment",source,run.returncode)
                assert (target/"opt/xray-nexus/nexus-node").read_bytes()==fixture_bin
finally:
    srv.shutdown()

print("PASS one-click enroll API, piped install.sh, SHA-256 verification, auto-discovery, race & revoke")
