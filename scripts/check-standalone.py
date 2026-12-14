"""Exercise one actual Linux bundle in three processes with no PostgreSQL."""

import contextlib
import csv
import importlib.util
import io
import json
import os
from pathlib import Path
import secrets
import sqlite3
import subprocess
import tempfile
import time
import uuid
from concurrent.futures import ThreadPoolExecutor

spec = importlib.util.spec_from_file_location("pipeline", "/tests/check-pipeline.py")
p = importlib.util.module_from_spec(spec)
spec.loader.exec_module(p)
request = p.request
wait = p.wait
core = p.core
base = "/api/v1/"
os.umask(0o077)


def check_batches(token):
    now = int(time.time() * 1000) - 100
    epoch = uuid.uuid4().hex
    frame = dict(
        epoch=epoch,
        seq=1,
        observed_ms=now,
        flows=[
            dict(
                id=i,
                network="tcp",
                source_ip="2001:db8::" + str(i),
                user_id="a" * 32,
                domain="api.openai.com",
                started_ms=now - 50,
                ended_ms=now - 10,
                uplink=i,
                downlink=100 * i,
            )
            for i in (1, 2, 3)
        ],
    )

    def send(_):
        return request("/api/v2/batches", frame, token)

    with ThreadPoolExecutor(6) as pool:
        receipts = list(pool.map(send, range(12)))
    assert sum(not r["duplicate"] for r in receipts) == 1
    for wrong in [dict(frame, flows=[]), dict(frame, seq=3, flows=[])]:
        request("/api/v2/batches", wrong, token, 409)
    summary = request(base + "analysis?group=source_ip&limit=1")
    assert summary["uplink_bytes"] == 6 and summary["downlink_bytes"] == 600
    assert summary["starts"] == 3 and len(summary["rows"]) == 2
    assert summary["rows"][0]["keys"] == ["2001:db8::3"]
    assert summary["rows"][1]["kind"] == "other"
    analysis = "analysis?group=domain,source_ip&f.source_ip=2001%3Adb8%3A%3A2"
    assert request(base + analysis)["downlink_bytes"] == 200
    exported = request(base + analysis + "&format=csv")
    row = list(csv.DictReader(io.StringIO(exported)))
    assert len(row) == 1 and int(row[0]["downlink_B"]) == 200
    masked = request(base + analysis + "&format=masked")
    assert "api.openai.com" not in masked and "2001:db8" not in masked
    print("PASS SQLite: concurrent retry, conflict, sequence, dimensions, Top N, CSV")
    return send


def check_memory(processes):
    # Restrict measurement to our four service processes, excluding the harness.
    pgids = {x.pid for x in processes}
    for f in Path("/proc").glob("[0-9]*/status"):
        values = dict(
            line.split(":", 1) for line in f.read_text().splitlines() if ":" in line
        )
        if int(values["PPid"]) == processes[-1].pid:
            pgids.add(int(f.parent.name))
    assert len(pgids) == 4
    rss = pss = 0
    for pid in pgids:
        info = Path(f"/proc/{pid}/smaps_rollup").read_text().splitlines()
        rss += int(next(x for x in info if x.startswith("Rss:")).split()[1])
        pss += int(next(x for x in info if x.startswith("Pss:")).split()[1])
    print(f"INFO four-process snapshot: sum RSS {rss} KiB, sum PSS {pss} KiB")


def test():
    with contextlib.ExitStack() as stack:
        tmp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        state = tmp / "state"
        state.mkdir(mode=0o700)
        env = {
            "NEXUS_STATE": str(state),
            "NEXUS_INTERFACE": "lo",
            "NEXUS_CENTRAL": "http://127.0.0.1:8080",
        }
        log = stack.enter_context((tmp / "console").open("wb"))

        def credential(name, value):
            f = tmp / name
            f.write_text(value + "\n")
            env["NEXUS_" + name + "_FILE"] = str(f)
            return value

        password = credential("ADMIN_PASSWORD", secrets.token_hex(24))
        key = credential("CONFIG_KEY", secrets.token_hex(32))
        ctrl = credential("CONTROL_TOKEN", "nc_" + secrets.token_urlsafe(32))
        token = credential("NODE_TOKEN", "nx_" + secrets.token_urlsafe(32))

        def launch(role):
            proc = subprocess.Popen(["/app", role], env=env, stdout=log, stderr=log)
            stack.callback(p.stop, proc)
            return proc

        def panel():
            server = launch("panel")

            def ready():
                assert server.poll() is None, "standalone panel exited"
                try:
                    return request("/healthz")["status"] == "ok"
                except ConnectionError:
                    return False

            wait(ready, 30)
            request(base + "overview", status=401)
            request(base + "login", {"password": "invalid"}, status=401)
            p.cookie = request(base + "login", {"password": password})
            return server

        server = panel()
        db = state / "nexus.db"
        assert db.is_file() and db.stat().st_mode & 0o077 == 0
        with contextlib.closing(sqlite3.connect(db)) as conn:
            assert conn.execute("pragma journal_mode").fetchone()[0] == "wal"
        overview = request(base + "overview")
        assert overview["mode"] == "standalone" and len(overview["nodes"]) == 1
        nid = overview["nodes"][0]["id"]
        prefix = base + "nodes/" + nid + "/"
        request("/api/v2/control", {}, token, 401)
        request("/api/v2/batches", {}, ctrl, 401)
        replay = check_batches(token)
        agent = launch("agent")
        supervisor = launch("supervise")
        wait(lambda: request(prefix + "manager")["state"] == "stopped", 30)
        with core["listener"]("127.0.0.1") as portlock:
            port = portlock.getsockname()[1]

        def config(port):
            return "// SENSITIVE_FIXTURE_ONLY\n" + json.dumps(
                {
                    "log": {"loglevel": "none"},
                    "inbounds": [
                        {
                            "listen": "127.0.0.1",
                            "port": port,
                            "protocol": "socks",
                            "settings": {
                                "auth": "password",
                                "accounts": [
                                    {"user": core["USER"], "pass": core["PASS"]}
                                ],
                            },
                        }
                    ],
                    "outbounds": [{"protocol": "freedom"}],
                }
            )

        first = config(port)
        form = {"text": first, "save": True}
        assert request(prefix + "configs", form, status=201, version=0)["revision"] == 1
        request(prefix + "configs", form, status=412, version=0)

        def apply(n, outcome):
            request(
                prefix + "manager",
                dict(action="apply", revision=n, confirm=True),
                status=202,
            )
            wait(lambda: request(prefix + "manager")["result"] == outcome, 30)
            assert request(prefix + "manager")["applied"] == 1

        apply(1, "confirmed")
        with core["listener"]("127.0.0.1") as occupied:
            second = config(occupied.getsockname()[1])
            request(
                prefix + "configs", dict(text=second, save=True), status=201, version=1
            )
            apply(2, "rolled_back")
        print(
            "PASS local control: authenticated, encrypted revisions, concurrent edit rejection, port rollback"
        )
        target = stack.enter_context(core["listener"]("127.0.0.5"))
        client, peer = core["connect"](stack, port, "127.0.0.2", core["USER"], target)
        core["transfer"](client, peer, 417)
        core["transfer"](peer, client, 10000)

        def current():
            return request(base + "overview")["nodes"][0]

        wait(lambda: current()["downlink_bytes"] == 10600)
        assert current()["active_connections"] == 1
        assert request(base + "live")["nodes"][0]["flows"][0]["uplink"] == 417
        # Crash the panel mid-transfer, keep the active connection and its queue.
        server.kill()
        server.wait(timeout=5)
        core["transfer"](peer, client, 9317)
        core["transfer"](client, peer, 17)
        client.close()
        peer.close()
        wait(lambda: len(list(state.glob("*.batch"))) >= 2)
        server = panel()
        wait(
            lambda: (
                current()["downlink_bytes"] == 19917
                and current()["active_connections"] == 0
            ),
            25,
        )
        assert current()["uplink_bytes"] == 440
        assert request(prefix + "configs?revision=1")["text"] == first
        assert replay(None)["duplicate"]
        assert current()["uplink_bytes"] == 440
        wait(lambda: request(base + "systems")["nodes"][0].get("sample"))
        assert request(base + "systems")["nodes"][0]["sample"]["device"] == "lo"
        assert request(base + "analysis?group=source_ip")["starts"] == 4
        print(
            "PASS standalone: active transfer during SIGKILL, WAL reopen + replay, 440 up / 19917 down"
        )
        wait(lambda: request(prefix + "manager")["state"] == "running")
        check_memory([server, agent, supervisor])
        for proc in [supervisor, agent, server]:
            p.stop(proc)
        credential("CONFIG_KEY", secrets.token_hex(32))
        assert launch("panel").wait(timeout=15) != 0, "wrong encryption key accepted"
        log.flush()
        for f in [db, tmp / "console", *state.glob("nexus.db-*")]:
            content = f.read_bytes()
            for secret in (
                core["PASS"],
                "SENSITIVE_FIXTURE_ONLY",
                key,
                token,
                ctrl,
                password,
            ):
                assert secret.encode() not in content, (
                    "plaintext credentials in database or logs"
                )
        with contextlib.closing(sqlite3.connect(db)) as conn:
            assert conn.execute("pragma integrity_check").fetchone()[0] == "ok"
        print(
            "PASS wrong key, SQLite integrity and no fixture secrets in logs/database"
        )


if __name__ == "__main__":
    test()
