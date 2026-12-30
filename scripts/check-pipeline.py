"""Exercise the actual binaries with fixture-only credentials on an isolated network."""

import contextlib
import base64
import hashlib
import hmac
import struct
import csv
import datetime
import errno
import io
from urllib.parse import urlencode
import http.client
import http.server
import threading
import json
import os
import socket
import ssl
import pathlib
import runpy
import subprocess
import tempfile
import time
import concurrent.futures
import uuid

core = runpy.run_path("/tests/check-core.py")
admin = os.urandom(24).hex()
config_key = os.urandom(32).hex()
cookie = ""


def request(path, data=None, token=None, status=200, version=None):
    conn = http.client.HTTPConnection("127.0.0.1", 8080, timeout=12)
    try:
        headers = {"Content-Type": "application/json"}
        if version is not None:
            headers["If-Match"] = '"' + str(version) + '"'
        if token:
            headers["Authorization"] = "Bearer " + token
            if path.startswith("/api/v1/") and token.startswith("na_"):
                headers["X-Nexus-Request"] = "console"
        else:
            headers["Cookie"] = cookie
            headers["X-Nexus-Request"] = "console"
        conn.request(
            "POST" if data is not None else "GET",
            path,
            body=json.dumps(data) if data is not None else None,
            headers=headers,
        )
        response = conn.getresponse()
        body = response.read()
        assert response.status == status, (path, response.status, status)
        if path.endswith("/login") and response.status == 200:
            return response.getheader("Set-Cookie").split(";")[0]
        if response.getheader("Content-Type", "").startswith("text/csv"):
            return body.decode("utf-8-sig")
        return json.loads(body) if body else None
    finally:
        conn.close()


def wait(check, seconds=15):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if check():
            return
        time.sleep(0.1)
    raise AssertionError("condition timed out: " + check.__name__)


def process(stack, name, env):
    proc = subprocess.Popen(["/bin/nx/" + name], env=env)
    stack.callback(stop, proc)
    return proc


def stop(proc):
    if proc.poll() is None:
        proc.terminate()
        proc.wait(timeout=10)


webhook = ""


def central(stack):
    global cookie
    proc = process(
        stack,
        "nexus",
        {
            "NEXUS_ADMIN_PASSWORD": admin,
            "NEXUS_CONFIG_KEY": config_key,
            "NEXUS_WEBHOOK": webhook,
            "DATABASE_URL": "postgres://postgres@127.0.0.1/nexus?sslmode=disable",
        },
    )

    def ready():
        assert proc.poll() is None, "central service exited"
        try:
            return request("/healthz")["status"] == "ok"
        except ConnectionError:
            return False

    wait(ready, 50)
    cookie = request("/api/v1/login", {"password": admin})
    return proc


def node(name):
    return request("/api/v1/nodes", {"name": name})


def overview(n):
    return next(x for x in request("/api/v1/overview")["nodes"] if x["id"] == n["id"])


def replay():
    n = node("重放")
    epoch = uuid.uuid4().hex
    at = int(time.time() * 1000) - 5000

    def batch(seq, down, closed=False):
        return {
            "epoch": epoch,
            "seq": seq,
            "observed_ms": at + seq * 1000,
            "skipped": 0,
            "flows": [
                {
                    "id": 1,
                    "started_ms": at,
                    "downlink": down,
                    "uplink": 0,
                    "network": "tcp",
                    "source_ip": "2001:db8::1",
                    "domain": "api.openai.com",
                    "ended_ms": at + seq * 1000 if closed else 0,
                }
            ],
        }

    def send(frame, status=200):
        return request("/api/v2/batches", frame, n["token"], status)

    request("/api/v2/batches", batch(1, 100), "nx_" + "x" * 43, 401)
    send(batch(2, 180), 409)
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        copies = list(pool.map(lambda _: send(batch(1, 100)), range(24)))
    assert sum(x["duplicate"] for x in copies) == 23
    send(batch(1, 200), 409)
    send(batch(2, 90), 409)
    send(batch(2, 180))
    send(dict(batch(3, 180), flows=[]), 409)
    send(batch(3, 180))
    last = batch(4, 250, True)
    send(last)
    assert send(last)["duplicate"]
    assert (
        overview(n)["downlink_bytes"] == 500 and overview(n)["active_connections"] == 0
    )
    send(batch(5, 300), 409)
    old = epoch
    epoch = uuid.uuid4().hex
    send(batch(1, 12))
    assert overview(n)["downlink_bytes"] == 524
    send(dict(batch(5, 400), epoch=old), 409)
    print(
        "PASS PostgreSQL: concurrent replay, rollback, strict sequence, closure and core restart"
    )


def check_offline_closed():
    n = node("离线短连接")
    with contextlib.ExitStack() as stack:
        state = pathlib.Path(stack.enter_context(tempfile.TemporaryDirectory()))
        port = stack.enter_context(core["proxy"](state, "auto"))

        # There is no agent yet. Every connection below closes before the
        # first collector starts and the initial unacknowledged frame retries.
        def series(index):
            user = core["USER"] if index % 2 == 0 else core["SECOND"]
            source = "127.0.0." + str(index + 2)
            up = down = 0
            with core["listener"]("127.0.0.1") as listener:
                for j in range(32):
                    with contextlib.ExitStack() as sockets:
                        client, peer = core["connect"](
                            sockets, port, source, user, listener
                        )
                        core["transfer"](client, peer, 13 + index + j)
                        core["transfer"](peer, client, 97 + index * 10 + j)
                        up += 13 + index + j
                        down += 97 + index * 10 + j
            return (source, core["user_id"](user)), (up * 2, down * 2, 32)

        with concurrent.futures.ThreadPoolExecutor(8) as pool:
            expected = dict(pool.map(series, range(8)))
        time.sleep(1.2)
        assert not (state / "meter.sock").exists() and overview(n)["last_seen"] is None
        (state / "token").write_text(n["token"])
        env = {
            "NEXUS_NODE_TOKEN_FILE": str(state / "token"),
            "NEXUS_STATE": str(state),
            "NEXUS_INTERFACE": "off",
            "NEXUS_CENTRAL": "http://127.0.0.1:8080",
        }
        reporter = process(stack, "agent", env)
        endpoint = "/api/v1/analysis?group=source_ip,user_id&f.node=" + n["id"]
        wait(
            lambda: (
                request(endpoint)["starts"] == 256
                and overview(n)["active_connections"] == 0
            ),
            25,
        )

        def rows():
            return {
                tuple(r["keys"]): (r["uplink_bytes"], r["downlink_bytes"], r["starts"])
                for r in request(endpoint)["rows"]
            }

        assert rows() == expected
        stop(reporter)
        process(stack, "agent", env)
        time.sleep(1.2)
        assert rows() == expected
        print(
            "PASS 256 offline short flows, 8 IPs, two accounts and agent restart",
            request(endpoint)["uplink_bytes"],
            request(endpoint)["downlink_bytes"],
        )


def check_enospc():
    # Never fill a host filesystem. Require a separate 4 MiB Docker tmpfs.
    volume = pathlib.Path("/limited")
    stat = os.statvfs(volume)
    assert stat.f_blocks * stat.f_frsize == 4 << 20
    assert any(
        line.split()[1:3] == ["/limited", "tmpfs"]
        for line in pathlib.Path("/proc/mounts").read_text().splitlines()
    )
    n = node("磁盘空间不足")
    with contextlib.ExitStack() as stack:
        state = pathlib.Path(
            stack.enter_context(tempfile.TemporaryDirectory(dir=volume))
        )
        key = state / "reporter.token"
        key.write_text(n["token"])
        env = {
            "NEXUS_CENTRAL": "http://127.0.0.1:8080",
            "NEXUS_STATE": str(state),
            "NEXUS_INTERFACE": "off",
            "NEXUS_NODE_TOKEN_FILE": str(key),
        }
        log = stack.enter_context(tempfile.TemporaryFile())
        reporter = subprocess.Popen(["/bin/nx/agent"], env=env, stderr=log)
        stack.callback(stop, reporter)
        wait(lambda: (state / "meter.sock").is_socket())
        port = stack.enter_context(core["proxy"](state, "auto"))
        target = stack.enter_context(core["listener"]("127.0.0.7"))
        client, peer = core["connect"](stack, port, "127.0.0.2", core["USER"], target)
        core["transfer"](client, peer, 512)
        wait(lambda: overview(n)["uplink_bytes"] == 1024)
        space = state / "fixture.bin"
        with space.open("xb", buffering=0) as f:
            try:
                for _ in range(66):
                    f.write(bytes(65536))
            except OSError as exc:
                assert exc.errno == errno.ENOSPC
            else:
                raise AssertionError("failed to reproduce ENOSPC")
        core["transfer"](peer, client, 1048593)
        wait(lambda: b"withholding acknowledgement" in os.pread(log.fileno(), 65536, 0))
        assert overview(n)["downlink_bytes"] == 0
        core["transfer"](peer, client, 123)
        core["transfer"](client, peer, 19)
        client.close()
        peer.close()
        space.unlink()
        wait(
            lambda: (
                overview(n)["downlink_bytes"] == 2097432
                and overview(n)["active_connections"] == 0
            )
        )
        assert overview(n)["uplink_bytes"] == 1062
        assert not list(state.glob(".staging-*"))
        print(
            "PASS real ENOSPC: agent withheld ACK, continued transfer, closure and 531 up / 1048716 down after recovery"
        )


def check_fleet():
    entry, relay, mixed = (node(n) for n in ("入口", "中转", "混合"))
    nodes = [entry, relay, mixed]
    paths = ["/api/v1/nodes/" + n["id"] for n in nodes]
    for path, role in zip(paths, ["entry", "relay", "unknown"]):
        request(path + "/fleet", {"role": role}, status=400)
        request(path + "/fleet", {"role": role, "confirm": True}, status=204)
    time.sleep(0.01)
    start = int(time.time() * 1000)
    epochs = [uuid.uuid4().hex for _ in nodes]
    users = [uuid.uuid4().hex for _ in nodes]

    def push(index, seq, at, amount):
        frame = dict(
            epoch=epochs[index],
            seq=seq,
            observed_ms=at,
            skipped=0,
            flows=[
                dict(
                    id=1,
                    started_ms=start,
                    network="tcp",
                    user_id=users[index],
                    source_ip="2001:db8::abcd",
                    uplink=10,
                    downlink=amount,
                )
            ],
        )
        return request("/api/v2/batches", frame, nodes[index]["token"])

    def totals():
        rows = [overview(n) for n in nodes]
        return (
            sum(r["uplink_bytes"] + r["downlink_bytes"] for r in rows),
            sum(r["entry_bytes"] for r in rows),
            sum(r["relay_bytes"] for r in rows),
        )

    for i in range(3):
        assert not push(i, 1, start, 101)["duplicate"]
    assert totals() == (666, 222, 222)
    assert push(1, 1, start, 101)["duplicate"]
    request(
        "/api/v1/reports",
        {
            "report_id": str(uuid.uuid4()),
            "uplink_bytes": 10,
            "downlink_bytes": 101,
            "active_connections": 1,
        },
        entry["token"],
        409,
    )
    assert totals() == (666, 222, 222)
    for i in range(2):
        request(
            paths[i] + "/fleet",
            dict(user=users[i], alias="同一账号", confirm=True),
            status=204,
        )
        assert (
            request(paths[i] + "/access?kind=user")["items"][0]["alias"] == "同一账号"
        )

    def linked():
        return request(
            "/api/v1/analysis?"
            + urlencode({"group": "identity,source_ip", "f.identity": "同一账号"})
        )

    row = linked()
    assert row["starts"] == 2 and row["downlink_bytes"] == 404
    assert row["rows"][0]["keys"] == ["同一账号", "2001:db8::abcd"]
    request(
        paths[1] + "/fleet", dict(user=users[1], alias="", confirm=True), status=204
    )
    assert linked()["downlink_bytes"] == 202
    # A batch buffered before the role change must retain the earlier role.
    delayed = int(time.time() * 1000)
    time.sleep(0.01)
    request(paths[0] + "/fleet", dict(role="relay", confirm=True), status=204)
    time.sleep(0.01)
    push(0, 2, delayed, 111)
    assert totals() == (686, 242, 222)
    # A delta straddling a change is ambiguous and stays unassigned.
    push(0, 3, int(time.time() * 1000), 120)
    assert totals() == (704, 242, 222)
    push(0, 4, int(time.time() * 1000), 140)
    assert totals() == (744, 242, 262)
    assert overview(entry)["role"] == "relay"
    print(
        "PASS fleet: 333 node bytes = 111 entry + 111 relay + 111 unknown, late, boundary, v1 and identities"
    )


def check_analysis(n):
    def read(**params):
        return request("/api/v1/analysis?" + urlencode({"f.node": n["id"], **params}))

    assert request("/api/v1/live?node=" + n["id"])["nodes"][0]["flows"] == []
    for group in (
        "source_ip,category",
        "source_ip,domain",
        "user_id,source_ip",
        "user_id,category",
        "inbound,source_ip",
        "outbound,category",
        "day,source_ip",
        "hour,category",
    ):
        data = read(group=group, period="7d")
        assert (
            data["uplink_bytes"] == 9211 * 2
            and data["downlink_bytes"] == 1114293 * 2
            and data["starts"] == 2
        ), data
        assert abs(sum(row["share"] for row in data["rows"]) - 1) < 1e-10
    data = read(group="source_ip", limit=1)
    assert [row["kind"] for row in data["rows"]] == ["known", "other"]
    assert data["rows"][0]["keys"] == ["127.0.0.3"]
    assert data["rows"][1]["remaining"] == 1
    for group, kind in (("source_ip", "known"), ("domain,source_ip", "unknown")):
        first = read(group=group, limit=1)
        assert first["rows"][1]["remaining"] == 1
        page = read(group=group, limit=1, offset=1)
        assert len(page["rows"]) == 1 and page["rows"][0]["kind"] == kind
        assert page["rows"][0]["keys"][-1] == "127.0.0.2"
        assert page["rows"][0]["share"] == first["rows"][1]["share"]
        assert page["downlink_bytes"] == first["downlink_bytes"]
        assert read(group=group, limit=1, offset=2)["rows"] == []
    request("/api/v1/analysis?offset=-1", status=400)
    request("/api/v1/analysis?offset=1&offset=2", status=400)
    params = {"group": "target_ip", "f.source_ip": "127.0.0.2"}
    data = read(**params)
    assert len(data["rows"]) == 1 and data["rows"][0]["keys"] == ["127.0.0.4"]
    assert data["downlink_bytes"] == 65627 * 2 and data["uplink_bytes"] == 898 * 2
    rows = list(csv.DictReader(io.StringIO(read(format="csv", **params))))
    assert (
        len(rows) == 1
        and rows[0]["downlink_B"] == str(65627 * 2)
        and rows[0]["target_ip"] == "127.0.0.4"
    )
    assert read(group="domain")["rows"][0]["kind"] == "unknown"
    assert read(group="network", q="127.0.0.3")["starts"] == 1
    request("/api/v1/analysis?group=unknown", status=400)
    request("/api/v1/analysis?f.node=bad", status=400)
    request("/api/v1/analysis?tz=Local", status=400)
    request("/api/v1/overview?period=7d&tz=Local", status=400)
    request("/api/v1/systems?tz=Local", status=400)
    tz_day = read(group="day", period="today", tz="Asia/Shanghai")
    assert tz_day["timezone"] == "Asia/Shanghai" and tz_day["downlink_bytes"] == 1114293 * 2, tz_day
    tz_hour = read(group="hour", period="today", tz="Asia/Shanghai")
    assert tz_hour["downlink_bytes"] == 1114293 * 2 and len(tz_hour["rows"]) >= 1, tz_hour
    tz_ov = request("/api/v1/overview?period=7d&tz=Asia/Shanghai&node=" + n["id"])
    assert len(tz_ov["series"]) == 7 and tz_ov["series"][-1]["reported"] and tz_ov["series"][-1]["downlink_bytes"] == 1114293 * 2, tz_ov
    tz_sys = next(row for row in request("/api/v1/systems?tz=Asia/Shanghai")["nodes"] if row["id"] == n["id"])
    assert tz_sys["today"] == (9211 + 1114293) * 2 and tz_sys["month"] == (9211 + 1114293) * 2, tz_sys
    print("PASS 8 cross groups, specific IP totals, Top N, unknown, search, CSV and IANA timezone queries")


def system(n):
    return next(
        row for row in request("/api/v1/systems")["nodes"] if row["id"] == n["id"]
    )


def configs():
    n = node("版本编辑测试")
    url = "/api/v1/nodes/" + n["id"] + "/configs"
    raw = """{
// comment
"inbounds":[{"protocol":"socks","tag":"local","port":31871,"settings":{"auth":"noauth"}}],
"outbounds":[{"tag":"direct","protocol":"freedom"}],
"routing":{"rules":[{"inboundTag":["local"],"outboundTag":"direct"}]},
"advanced":{"opaque":12345678912345678912345678,"secret":"SENSITIVE_TEST_VALUE"}
}"""
    assert request(url)["versions"] == []
    form = {"text": raw, "save": True}
    request(url, form, status=428)
    assert request(url, form, status=201, version=0)["revision"] == 1
    request(url, form, status=412, version=0)
    edit = {"op": "set", "path": ["inbounds", "0", "port"], "value": 39111}
    preview = request(url, {"text": raw, "edit": edit})
    assert preview["text"] == raw.replace("31871", "39111")
    assert len(request(url)["versions"]) == 1
    assert request(url, dict(form, edit=edit), status=201, version=1)["revision"] == 2
    assert request(url + "?revision=1")["text"] == raw
    assert request(url + "?revision=2")["text"] == preview["text"]
    assert "SENSITIVE_TEST_VALUE" not in json.dumps(request(url))
    assert "SENSITIVE_TEST_VALUE" not in json.dumps(request("/api/v1/overview"))
    request(url, {"text": raw.replace("i" + "nbounds", "outbounds")}, status=400)
    request(
        url,
        {"text": raw.replace('"outboundTag":"direct"', '"outboundTag":"missing"')},
        status=400,
    )
    print(
        "PASS lossless JSONC, encrypted revision history, If-Match and invalid references"
    )
    return url, raw


def check_retention():
    node_id = node("分层保留")
    url = "/api/v1/retention"
    config = request(url)
    assert config["hour_days"] == 90
    cfg = {"minute_days": 7, "hour_days": 90, "receipt_days": 14, "confirm": True}
    request(url, dict(cfg, hour_days=5), status=400)
    day = datetime.datetime.now(datetime.timezone.utc).replace(
        hour=0, minute=0, second=0, microsecond=0
    )
    source = "2001:db8::5"

    def upload(age, amounts):
        base = int((day - datetime.timedelta(days=age)).timestamp() * 1000)
        epoch = uuid.uuid4().hex
        for seq, amount in enumerate(amounts, 1):
            at = base + seq * 60000
            payload = {
                "epoch": epoch,
                "seq": seq,
                "observed_ms": at,
                "flows": [
                    {
                        "id": seq,
                        "started_ms": at,
                        "ended_ms": at,
                        "network": "tcp",
                        "source_ip": source,
                        "domain": "private.example",
                        "downlink": amount,
                    }
                ],
            }
            request("/api/v2/batches", payload, node_id["token"])

    def analyze(age, by="source_ip", fmt="", status=200):
        params = {
            "period": "custom",
            "group": by,
            "format": fmt,
            "f.node": node_id["id"],
            "f.source_ip": source,
            "start": (day - datetime.timedelta(days=age)).isoformat(),
            "end": (day - datetime.timedelta(days=age - 1)).isoformat(),
        }
        return request("/api/v1/analysis?" + urlencode(params), status=status)

    upload(92, [105, 203])
    upload(9, [100, 20])
    for _ in range(2):
        request(url, cfg)
        assert (
            analyze(92)["precision"] == "day" and analyze(92)["downlink_bytes"] == 616
        )
        assert analyze(9)["precision"] == "hour" and analyze(9)["downlink_bytes"] == 240
    analyze(92, "hour", status=422)
    analyze(9, "minute", status=422)
    upload(92, [17])
    assert analyze(92)["downlink_bytes"] == 650
    request(url, cfg)
    result = analyze(92)
    assert result["downlink_bytes"] == 650 and result["starts"] == 3
    masked = analyze(92, "source_ip,domain", "masked")
    assert (
        source not in masked
        and "private.example" not in masked
        and "hidden-" in masked
        and "redacted" in masked
    )
    print(
        "PASS retention: day/hour, rerun, late correction, precision errors, masked export"
    )


def check_classification():
    n = node("自定义分类")
    url = "/api/v1/classification"
    first = request(url)
    src = uuid.uuid4().hex

    def send(frame, amount):
        now = int(time.time() * 1000)
        payload = {
            "epoch": src,
            "seq": frame,
            "observed_ms": now,
            "flows": [
                {
                    "id": frame,
                    "started_ms": now,
                    "ended_ms": now,
                    "network": "tcp",
                    "source_ip": "2001:db8::9",
                    "domain": "api.openai.com",
                    "downlink": amount,
                }
            ],
        }
        request("/api/v2/batches", payload, n["token"])

    send(1, 777)
    v = first["version"]
    rule = {
        "id": "group",
        "priority": 100,
        "match": "full",
        "pattern": "api.openai.com",
        "category": "自定义",
        "service": "Demo",
    }
    request(
        url,
        {"version": v, "rules": [dict(rule, match="regex", pattern="[")]},
        status=400,
    )
    assert request(url)["version"] == v
    after = request(url, {"version": v, "rules": [rule]})["version"]
    request(url, {"version": v, "rules": []}, status=409)
    send(2, 121)
    result = request("/api/v1/analysis?group=category&f.node=" + n["id"])
    assert [(r["keys"][0], r["downlink_bytes"]) for r in result["rows"]] == [
        ("AI 服务", 1554),
        ("自定义", 242),
    ], result
    request(url, {"version": after, "rules": first["rules"]})
    print(
        "PASS classification: immutable history, invalid expression rollback, stale version rejected"
    )


def verify_plan():
    n = node("网卡独立计量")
    at = int(time.time() * 1000) - 10000
    sample = {
        "at_ms": at,
        "boot": uuid.uuid4().hex,
        "device": "ens3",
        "index": 2,
        "rx": 1350,
        "tx": 900,
        "cpu_total": 9000,
        "cpu_idle": 7000,
        "memory_total": 2048,
        "memory_available": 1024,
        "disk_total": 4000,
        "disk_available": 3000,
        "load1": 1.6,
        "uptime": 3600,
    }
    uri = "/api/v1/nodes/" + n["id"] + "/plan"
    plan = {
        "quota": 1000,
        "cost": 3900,
        "currency": "CNY",
        "direction": "both",
        "timezone": "Asia/Shanghai",
        "reset_day": 31,
    }
    request(uri, dict(plan, reset_day=32), status=400)
    request(uri, dict(plan, direction="tx"), status=400)
    request(uri, plan, status=204)
    assert system(n)["forecast"] is None
    request("/api/v2/system", sample, n["token"], 204)
    second = dict(
        sample, at_ms=at + 5000, rx=1700, tx=1600, cpu_total=10000, cpu_idle=7750
    )
    for _ in range(2):
        request("/api/v2/system", second, n["token"], 204)
    request("/api/v2/system", sample, n["token"], 409)
    data = system(n)
    assert data["rx"] == 350 and data["tx"] == 700 and data["diff"]["cpu"] == 25
    assert data["forecast"]["overage"] == 50 and data["forecast"]["threshold"] == 100 and data["forecast"]["predicted"] is None
    request(
        "/api/v2/system", dict(second, at_ms=at + 8000, rx=0, tx=50), n["token"], 204
    )
    data = system(n)
    assert data["diff"]["gap"] == "reset" and data["forecast"]["overage"] == 50
    assert data["forecast"]["threshold"] == 100 and overview(n)["uplink_bytes"] == 0
    print(
        "PASS NIC receipt, counter reset, transfer direction, plan, CPU, incomplete coverage"
    )


def verify_disconnect(stack, n, targets, port):
    links = [
        core["connect"](stack, port, "127.0.0." + str(i + 2), core["USER"], t)
        for i, t in enumerate(targets)
    ]
    for client, peer in links:
        core["transfer"](client, peer, 125)
        core["transfer"](peer, client, 1024)
    wait(lambda: overview(n)["active_connections"] == 2)
    live = request("/api/v1/live?node=" + n["id"])["nodes"][0]
    first = next(f for f in live["flows"] if f["source_ip"] == "127.0.0.2")
    assert first["can_disconnect"]
    url = "/api/v1/nodes/" + n["id"] + "/disconnect"
    body = {"epoch": live["epoch"], "id": first["id"]}
    request(url, dict(body, epoch=uuid.uuid4().hex), status=409)
    a = request(url, body, status=202)
    assert request(url, body, status=202) == a and a["outcome"] == "pending"
    links[0][0].settimeout(7)
    assert links[0][0].recv(16) == b"", "requested stream not closed"
    core["transfer"](links[1][1], links[1][0], 73)
    wait(lambda: overview(n)["active_connections"] == 1)
    request(url, body, status=409)
    op = request("/api/v1/overview")["operations"][0]
    assert op["action"] == "disconnect" and op["outcome"] == "confirmed", op
    links[1][0].close()
    links[1][1].close()
    wait(lambda: overview(n)["active_connections"] == 0)
    assert overview(n)["downlink_bytes"] == (1114293 + 2048 + 73) * 2
    print(
        "PASS disconnect specific live TCP, sibling survives, stale and duplicate request, audit"
    )


def verify_policy(stack, n, port):
    path = "/api/v1/nodes/" + n["id"] + "/access"
    target = stack.enter_context(core["listener"]("127.0.0.1"))

    def connect(ip, denied=False):
        return core["connect"](
            stack, port, "127.0.0." + str(ip), core["USER"], target, denied=denied
        )

    def users():
        return request(path + "?kind=user")

    def apply(body):
        request(path, body, status=202)
        wait(lambda: users()["applied"])

    client, peer = connect(2)
    core["transfer"](client, peer, 511)
    core["transfer"](peer, client, 513)
    wait(lambda: overview(n)["downlink_bytes"] == 1026)
    row = users()["items"][0]
    assert row["used"] == 2048
    user = {
        "kind": "user",
        "subject": row["subject"],
        "mode": "normal",
        "note": "A",
        "max_ips": 1,
        "max_connections": 2,
    }
    apply(user)
    connect(3, denied=True)
    c2, p2 = connect(2)
    connect(2, denied=True)
    c2.close()
    p2.close()
    peer.close()
    client.close()
    wait(lambda: overview(n)["active_connections"] == 0)
    c3, p3 = connect(3)
    apply(dict(user, quota=2000))
    connect(3, denied=True)
    core["transfer"](c3, p3, 16)
    wait(lambda: users()["items"][0]["used"] == 2080)
    apply(dict(user, reset=True))
    assert users()["items"][0]["used"] == 0 and overview(n)["uplink_bytes"] == 1054
    connect(3)[0].close()
    apply(dict(user, mode="block"))
    connect(3, denied=True)
    apply(dict(user, expiry=int(time.time()) - 10))
    connect(3, denied=True)
    apply(dict(user, max_ips=0, max_connections=0))
    ip = {"kind": "ip", "mode": "block", "subject": "127.0.0.2", "note": "fixture"}
    apply(ip)
    connect(2, denied=True)
    assert request(path + "?kind=ip&q=fixture")["items"][0]["subject"] == "127.0.0.2"
    request(path, dict(ip, mode="allow"), status=400)
    apply(dict(ip, mode="allow", confirm_allow=True))
    connect(3, denied=True)
    c4, p4 = connect(2)
    core["transfer"](c4, p4, 32)
    c4.close()
    p4.close()
    c3.close()
    p3.close()
    print(
        "PASS policy on real core: IP/connection limits, release, expiry, quota, history-preserving reset, block/allow"
    )


def managed_node(stack):
    n = node("独立托管测试")
    path = "/api/v1/nodes/" + n["id"]
    uri = path + "/manager"
    assert not request(uri)["enrolled"]
    request(uri, {"action": "control_key"}, status=400)
    access = request(uri, {"action": "control_key", "confirm": True})["token"]
    request("/api/v2/control", {}, n["token"], 401)
    request("/api/v2/system", {}, access, 401)
    state = pathlib.Path(stack.enter_context(tempfile.TemporaryDirectory()))
    (state / "control.token").write_text(access)
    env = {
        "NEXUS_STATE": str(state),
        "NEXUS_CONTROL_TOKEN_FILE": str(state / "control.token"),
        "NEXUS_XRAY": "/lab/xray",
        "NEXUS_CENTRAL": "http://127.0.0.1:8080",
    }
    (state / "reporter.token").write_text(n["token"])
    reporter = process(
        stack,
        "agent",
        {
            **env,
            "NEXUS_NODE_TOKEN_FILE": str(state / "reporter.token"),
            "NEXUS_INTERFACE": "lo",
        },
    )
    proc = subprocess.Popen(["/bin/nx/agent", "supervise"], env=env)
    stack.callback(stop, proc)
    wait(lambda: request(uri)["state"] == "stopped")

    def command(action, outcome, revision=None):
        body = {"action": action, "confirm": True, "revision": revision}
        request(uri, body, status=202)
        wait(lambda: request(uri)["result"] == outcome, 20)
        return request(uri)

    with core["listener"]("127.0.0.1") as ephemeral:
        ss_port = ephemeral.getsockname()[1]
    ss_key = base64.b64encode(os.urandom(32)).decode()

    def configure(port, old):
        cfg = {
            "log": {"loglevel": "none"},
            "inbounds": [
                {
                    "listen": "127.0.0.1",
                    "port": port,
                    "protocol": "socks",
                    "settings": {
                        "auth": "password",
                        "accounts": [{"user": core["USER"], "pass": core["PASS"]}],
                    },
                },
                {
                    "tag": "export",
                    "listen": "127.0.0.1",
                    "port": ss_port,
                    "protocol": "shadowsocks",
                    "settings": {
                        "method": "2022-blake3-aes-256-gcm",
                        "password": ss_key,
                    },
                },
            ],
            "outbounds": [{"protocol": "freedom"}],
        }
        return request(
            path + "/configs",
            {"text": json.dumps(cfg), "save": True},
            status=201,
            version=old,
        )["revision"]

    with core["listener"]("127.0.0.1") as tmp:
        port = tmp.getsockname()[1]
    v1 = configure(port, 0)
    data = command("apply", "confirmed", v1)
    assert data["state"] == "running" and data["applied"] == 1
    with core["listener"]("127.0.0.1") as conflict:
        v2 = configure(conflict.getsockname()[1], v1)
        data = command("apply", "rolled_back", v2)
        assert data["state"] == "running" and data["applied"] == 1

    sub = path + "/subscriptions"
    options = {
        "action": "subscribe",
        "name": "fixture",
        "days": 7,
        "host": "test.example",
        "revision": v1,
        "selections": [{"inbound": 1, "client": 0}],
    }
    request(sub, dict(options, revision=v2), status=409)
    read = request(sub, dict(options, action="links"))
    assert len(read["links"]) == 1 and read["links"][0].startswith("ss://")
    issued = request(sub, options)

    def fetch(token, status=200):
        conn = http.client.HTTPConnection("127.0.0.1", 8080, timeout=5)
        try:
            conn.request("GET", "/sub/" + token)
            response = conn.getresponse()
            assert response.status == status
            if status == 200:
                assert base64.b64decode(response.read()).decode() == read["links"][0]
        finally:
            conn.close()

    fetch(issued["token"])
    rotated = request(sub, {"action": "rotate_subscription", "id": issued["id"]})
    fetch(issued["token"], 404)
    fetch(rotated["token"])
    request(sub, {"action": "revoke_subscription", "id": issued["id"]})
    fetch(rotated["token"], 404)
    print(
        "PASS specific client export, revision enforcement, subscription rotation and revocation"
    )

    def probe():
        with socket.create_connection(("127.0.0.1", port), timeout=3) as conn:
            conn.sendall(bytes([5, 1, 2]))
            assert core["receive"](conn, 2) == bytes([5, 2])

    probe()
    assert command("stop", "confirmed")["state"] == "stopped"
    assert command("start", "confirmed")["state"] == "running"
    probe()
    verify_policy(stack, n, port)
    stop(reporter)
    request(path + "/revoke", {})
    request("/api/v2/control", {"state": "running", "version": "26.11.9"}, access, 401)
    probe()
    stop(proc)
    print(
        "PASS independent supervisor: isolated credential, config activation, rollback, stop/start, revocation"
    )


def verify_graceful_switch(stack):
    n = node("零中断热切换")
    path = "/api/v1/nodes/" + n["id"]
    uri = path + "/manager"
    access = request(uri, {"action": "control_key", "confirm": True})["token"]
    state = pathlib.Path(stack.enter_context(tempfile.TemporaryDirectory()))
    (state / "control.token").write_text(access)
    (state / "reporter.token").write_text(n["token"])
    env = {
        "NEXUS_STATE": str(state),
        "NEXUS_CONTROL_TOKEN_FILE": str(state / "control.token"),
        "NEXUS_XRAY": "/lab/xray",
        "NEXUS_CENTRAL": "http://127.0.0.1:8080",
        "NEXUS_DRAIN_TIMEOUT": "20s",
    }
    reporter = process(
        stack,
        "agent",
        {
            **env,
            "NEXUS_NODE_TOKEN_FILE": str(state / "reporter.token"),
            "NEXUS_INTERFACE": "lo",
        },
    )
    proc = subprocess.Popen(["/bin/nx/agent", "supervise"], env=env)
    stack.callback(stop, proc)
    wait(lambda: request(uri)["state"] == "stopped")

    def command(action, outcome, revision=None):
        body = {"action": action, "confirm": True, "revision": revision}
        request(uri, body, status=202)
        wait(lambda: request(uri)["applied"] == revision and request(uri)["result"] == outcome, 20)
        return request(uri)

    with core["listener"]("127.0.0.1") as tmp:
        port = tmp.getsockname()[1]

    def save_cfg(tag, users, old):
        cfg = {
            "log": {"loglevel": "none"},
            "inbounds": [
                {
                    "tag": tag,
                    "listen": "127.0.0.1",
                    "port": port,
                    "protocol": "socks",
                    "settings": {
                        "auth": "password",
                        "accounts": [{"user": u, "pass": core["PASS"]} for u in users],
                    },
                }
            ],
            "outbounds": [{"protocol": "freedom"}],
        }
        return request(
            path + "/configs",
            {"text": json.dumps(cfg), "save": True},
            status=201,
            version=old,
        )["revision"]

    v1 = save_cfg("in-v1", [core["USER"]], 0)
    assert command("apply", "confirmed", v1)["state"] == "running"

    t1 = stack.enter_context(core["listener"]("127.0.0.6"))
    t2 = stack.enter_context(core["listener"]("127.0.0.7"))
    c1, p1 = core["connect"](stack, port, "127.0.0.2", core["USER"], t1)
    core["transfer"](c1, p1, 333)
    core["transfer"](p1, c1, 1111)
    wait(
        lambda: (
            overview(n)["active_connections"] == 1
            and overview(n)["downlink_bytes"] == 2222
        )
    )

    # Apply v2 on the EXACT same port with a new inbound tag and second account.
    v2 = save_cfg("in-v2", [core["SECOND"]], v1)
    assert command("apply", "confirmed", v2)["state"] == "running"

    # Existing connection c1 on the draining v1 core must continue without drop.
    core["transfer"](c1, p1, 444)
    core["transfer"](p1, c1, 2222)

    # New connection c2 on the same port must immediately route to the new v2 core.
    c2, p2 = core["connect"](stack, port, "127.0.0.3", core["SECOND"], t2)
    core["transfer"](c2, p2, 555)
    core["transfer"](p2, c2, 3333)
    wait(
        lambda: (
            overview(n)["active_connections"] == 2
            and overview(n)["downlink_bytes"] == 13332
        )
    )

    live = request("/api/v1/live?node=" + n["id"])["nodes"][0]
    by_ip = {f["source_ip"]: f for f in live["flows"]}
    assert by_ip["127.0.0.2"]["inbound"] == "in-v1", by_ip
    assert by_ip["127.0.0.3"]["inbound"] == "in-v2", by_ip
    assert by_ip["127.0.0.2"]["can_disconnect"] and by_ip["127.0.0.3"]["can_disconnect"]

    # Disconnect must reach the draining v1 flow specifically while v2 flow survives.
    request(
        path + "/disconnect",
        {"epoch": live["epoch"], "id": by_ip["127.0.0.2"]["id"]},
        status=202,
    )
    c1.settimeout(7)
    assert c1.recv(16) == b"", "draining v1 flow was not disconnected"
    core["transfer"](c2, p2, 111)
    core["transfer"](p2, c2, 222)
    wait(lambda: overview(n)["active_connections"] == 1)
    c2.close()
    p2.close()
    c1.close()
    p1.close()
    wait(
        lambda: (
            overview(n)["active_connections"] == 0
            and overview(n)["downlink_bytes"] == 13776
        )
    )
    assert overview(n)["uplink_bytes"] == 2886
    analysis = request("/api/v1/analysis?group=inbound&f.node=" + n["id"])
    rows = {r["keys"][0]: (r["uplink_bytes"], r["downlink_bytes"]) for r in analysis["rows"]}
    assert rows == {"in-v1": (1554, 6666), "in-v2": (1332, 7110)}, rows
    assert analysis["gaps"] == 0, analysis
    stop(proc)
    stop(reporter)
    print(
        "PASS zero-drop graceful switch: active flow survived, new flow hit v2, draining disconnect & exact bytes (1443 up / 6888 down, 0 gaps)"
    )


def verify_auth():
    global cookie
    uri = "/api/v1/security"

    def edit(action, **kw):
        return request(uri, {"action": action, "password": admin, **kw})

    assert not request(uri)["totp"]
    key = edit("new_key", name="summary", scope="summary", days=5)["token"]
    request("/api/v1/overview", token=key)
    request("/api/v1/live", token=key, status=403)
    request(uri, token=key, status=403)
    read = edit("new_key", name="analysis", scope="traffic", days=3)["token"]
    request("/api/v1/live", token=read)
    request("/api/v1/analysis", token=read)
    for token in (key, read):
        request("/api/v1/enrollments", token=token, status=403)
        request("/api/v1/enrollments", {"action":"create"}, token, 403)
        request("/api/v1/security", {"action":"begin","password":admin}, token, 403)
    request("/api/v1/nodes/" + str(uuid.uuid4()) + "/configs", token=read, status=403)
    keys = request(uri)["tokens"]
    assert read not in json.dumps(keys) and key not in json.dumps(keys)
    edit("revoke_key", id=next(k["id"] for k in keys if k["name"] == "summary"))
    request("/api/v1/overview", token=key, status=401)
    secret = edit("begin")["secret"]

    def otp(offset=0):
        msg = struct.pack(">Q", int(time.time()) // 30 + offset)
        mac = hmac.new(base64.b32decode(secret), msg, hashlib.sha1).digest()
        index = mac[-1] & 15
        return "%06d" % (
            (int.from_bytes(mac[index : index + 4], "big") & 0x7FFFFFFF) % 1000000
        )

    login = "/api/v1/login"
    first_session = cookie
    cookie = ""
    cookie = request(login, {"password": admin})
    code = otp()
    recovery = edit("enable_totp", secret=secret, code=code)["recovery"]
    assert request(uri)["totp"]
    current_session = cookie
    cookie = first_session
    request(uri, status=401)
    cookie = current_session
    # An ordinary session must present a fresh factor to remove MFA.
    for invalid in ("", code):
        request(uri, {"action":"disable_totp","password":admin,"code":invalid},status=400)
    assert request(uri)["totp"]
    request(login, {"password": admin}, status=401)
    request(login, {"password": admin, "code": code}, status=401)
    next_code = otp(1)
    cookie = ""
    cookie = request(login, {"password": admin, "code": next_code})
    request(login, {"password": admin, "code": next_code}, status=401)
    cookie = ""
    cookie = request(login, {"password": admin, "code": recovery})
    recovered = cookie
    cookie = current_session
    request(uri, {"action":"disable_totp","password":admin},status=400)
    cookie = recovered
    request(login, {"password": admin, "code": recovery}, status=401)
    edit("disable_totp")
    assert not request(uri)["totp"]
    assert request(uri)["events"][0]["action"] == "disable_totp_recovery"
    cookie = current_session
    request(uri, status=401)
    cookie = recovered
    secret = edit("begin")["secret"]
    edit("enable_totp", secret=secret, code=otp())
    request(uri, {"action":"disable_totp","password":admin},status=400)
    edit("disable_totp", code=otp(1))
    assert not request(uri)["totp"]
    assert request(uri)["events"][0]["action"] == "disable_totp"
    print(
        "PASS independent API permissions, key revocation, TOTP and one-use recovery replay guards"
    )


def verify_tls(stack):
    folder = pathlib.Path(stack.enter_context(tempfile.TemporaryDirectory()))

    def issue(n):
        cert = folder / ("cert" + n)
        key = folder / ("key" + n)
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
                "/CN=console.test",
                "-addext",
                "subjectAltName=DNS:console.test",
                "-addext",
                "basicConstraints=critical,CA:FALSE",
                "-keyout",
                str(key),
                "-out",
                str(cert),
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        return {"chain": cert.read_text(), "key": key.read_text()}

    one = issue("1")
    two = issue("2")
    uri = "/api/v1/certificate"
    info = request(uri, one)
    assert "key" not in info and info["expiring"] and "console.test" in info["names"]
    request(uri, dict(one, key=two["key"]), status=400)
    with core["listener"]("127.0.0.1") as listener:
        port = listener.getsockname()[1]
    env = {
        "NEXUS_LISTEN": "127.0.0.1:" + str(port),
        "NEXUS_ADMIN_PASSWORD": admin,
        "NEXUS_CONFIG_KEY": config_key,
        "DATABASE_URL": "postgres://postgres@127.0.0.1/nexus?sslmode=disable",
        "NEXUS_TLS_MODE": "manual",
        "NEXUS_TLS_DOMAIN": "console.test",
        "NEXUS_TLS_CA_FILE": str(folder / "cert1"),
    }
    proc = process(stack, "nexus", env)

    def ready():
        assert proc.poll() is None
        return (
            subprocess.run(
                ["/bin/nx/nexus", "healthcheck"], env=env, stderr=subprocess.DEVNULL
            ).returncode
            == 0
        )

    wait(ready)

    def tls_call(cert, path, body, session=""):
        context = ssl.create_default_context(cadata=cert["chain"])
        with context.wrap_socket(
            socket.create_connection(("127.0.0.1", port), timeout=4),
            server_hostname="console.test",
        ) as client:
            data = json.dumps(body).encode()
            headers = f"POST {path} HTTP/1.1\r\nHost: console.test\r\nContent-Type: application/json\r\nX-Nexus-Request: console\r\nContent-Length: {len(data)}\r\nCookie: {session}\r\nConnection: close\r\n\r\n"
            client.sendall(headers.encode() + data)
            response = http.client.HTTPResponse(client)
            response.begin()
            assert response.status == 200, response.status
            return response.getheader("Set-Cookie")

    auth = tls_call(one, "/api/v1/login", {"password": admin})
    assert "Secure" in auth
    tls_call(one, uri, two, auth.split(";")[0])
    assert "Secure" in tls_call(two, "/api/v1/login", {"password": admin})
    stop(proc)
    print(
        "PASS encrypted certificate import, invalid replacement, TLS healthcheck, secure cookie and hot reload"
    )


def test_alerts(stack, events):
    uri = "/api/v1/alerts"
    initial = request(uri)
    assert initial["channels"] == ["webhook"]
    cfg = dict(initial["thresholds"], ip_bytes=1, user_bytes=1000)
    request(uri, dict(cfg, cpu=101), status=400)

    def selected():
        return [x for x in request(uri)["incidents"] if x["kind"] == "ip_bytes"]

    request(uri, cfg)
    before = selected()
    assert (
        len(before) == 2
        and len({e["object"] for e in before}) == 2
        and all(not e["closed"] for e in before)
    ), before
    request(uri, cfg)
    assert [(e["object"], e["opened"]) for e in selected()] == [
        (e["object"], e["opened"]) for e in before
    ]
    restored = request(uri, initial["thresholds"])
    assert len(selected()) == 2 and all(e["closed"] for e in selected())
    assert any(x["kind"] == "certificate" for x in restored["incidents"])
    assert any(x["kind"] == "quota_100" for x in restored["incidents"])

    def received():
        return any(
            "ip_bytes" in event and "active" in event for event in events
        ) and any("ip_bytes" in event and "resolved" in event for event in events)

    wait(received, 35)
    assert not any("2001:db8" in e or "openai." in e or "nx_" in e for e in events)
    print(
        "PASS threshold filtering, duplicate suppression, recovery and private webhook receiver"
    )


def notification_fixture(stack):
    global webhook
    events = []

    class Hook(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            events.append(
                json.loads(self.rfile.read(int(self.headers["Content-Length"])))["text"]
            )
            self.send_response(204)
            self.end_headers()

    server = stack.enter_context(http.server.HTTPServer(("127.0.0.1", 0), Hook))
    webhook = "http://127.0.0.1:" + str(server.server_port) + "/sink"
    threading.Thread(target=server.serve_forever, daemon=True).start()
    stack.callback(server.shutdown)
    return events


def verify_users_and_dynamic_subscriptions(stack):
    n = node("🇭🇰 HK-统一测试")
    path = "/api/v1/nodes/" + n["id"]
    uri = path + "/manager"
    access = request(uri, {"action": "control_key", "confirm": True})["token"]
    request(path + "/fleet", {"public_host": "hk-edge.example.com", "confirm": True}, status=204)
    assert overview(n)["public_host"] == "hk-edge.example.com"

    # Keygen verification
    kg_uuid = request("/api/v1/keygen", {"kind": "uuid"})
    kg_reality = request("/api/v1/keygen", {"kind": "reality"})
    assert len(kg_uuid["uuid"]) == 36 and kg_reality["private_key"] and kg_reality["public_key"] and kg_reality["short_id"]

    state = pathlib.Path(stack.enter_context(tempfile.TemporaryDirectory()))
    (state / "control.token").write_text(access)
    (state / "reporter.token").write_text(n["token"])
    env = {
        "NEXUS_STATE": str(state),
        "NEXUS_CONTROL_TOKEN_FILE": str(state / "control.token"),
        "NEXUS_NODE_TOKEN_FILE": str(state / "reporter.token"),
        "NEXUS_XRAY": "/lab/xray",
        "NEXUS_CENTRAL": "http://127.0.0.1:8080",
        "NEXUS_INTERFACE": "lo",
    }
    reporter = process(stack, "agent", env)
    sup = subprocess.Popen(["/bin/nx/agent", "supervise"], env=env)
    stack.callback(stop, sup)
    wait(lambda: request(uri)["state"] == "stopped")

    with core["listener"]("127.0.0.1") as l1, core["listener"]("127.0.0.1") as l2:
        socks_port = l1.getsockname()[1]
        vless_port = l2.getsockname()[1]

    seed_uuid = kg_uuid["uuid"]
    base_cfg = "// KEEP_COMMENT_SYNC\n" + json.dumps(
        {
            "log": {"loglevel": "none"},
            "inbounds": [
                {
                    "tag": "socks-in",
                    "listen": "127.0.0.1",
                    "port": socks_port,
                    "protocol": "socks",
                    "settings": {
                        "auth": "password",
                        "accounts": [{"user": core["USER"], "pass": core["PASS"]}],
                    },
                },
                {
                    "tag": "hk-vless",
                    "listen": "127.0.0.1",
                    "port": vless_port,
                    "protocol": "vless",
                    "settings": {
                        "decryption": "none",
                        "clients": [{"id": seed_uuid, "email": "seed@example.com", "flow": "xtls-rprx-vision"}],
                    },
                    "streamSettings": {
                        "network": "tcp",
                        "security": "reality",
                        "realitySettings": {
                            "target": "127.0.0.1:443",
                            "serverNames": ["test.example"],
                            "privateKey": kg_reality["private_key"],
                            "shortIds": [kg_reality["short_id"]],
                        },
                    },
                },
            ],
            "outbounds": [{"protocol": "freedom"}],
        }
    )
    v1 = request(path + "/configs", {"text": base_cfg, "save": True}, status=201, version=0)["revision"]
    request(uri, {"action": "apply", "revision": v1, "confirm": True}, status=202)
    wait(lambda: request(uri)["applied"] == v1, 20)

    # Pre-traffic supervisor client binding immediately appears in access list!
    wait(
        lambda: any(
            item.get("client_label") == "seed@example.com" and item.get("inbound_tag") == "hk-vless"
            for item in request(path + "/access?kind=user")["items"]
        ),
        15,
    )
    seed_item = next(
        item for item in request(path + "/access?kind=user")["items"] if item.get("client_label") == "seed@example.com"
    )
    request(
        path + "/access",
        {
            "kind": "user",
            "subject": seed_item["subject"],
            "mode": "normal",
            "note": "pre-traffic",
            "reset_days": 30,
            "quota": 1000000,
        },
        status=202,
    )
    assert any(
        item["subject"] == seed_item["subject"] and item.get("reset_days") == 30
        for item in request(path + "/access?kind=user")["items"]
    )

    # Unified User create + lossless JSONC sync + auto-apply
    created_u = request(
        "/api/v1/users",
        {
            "action": "create",
            "name": "unified-alice",
            "email": "u-alice@example.com",
            "note": "team",
            "enabled": True,
            "flow": "xtls-rprx-vision",
            "quota": 50000000,
            "reset_days": 30,
            "targets": [{"node_id": n["id"], "inbound_tag": "hk-vless"}],
            "sync_config": True,
            "apply": True,
        },
    )
    uid = created_u["id"]
    wait(lambda: request(uri)["applied"] == 2, 20)
    v2_text = request(path + "/configs?revision=2")["text"]
    assert "// KEEP_COMMENT_SYNC" in v2_text and "u-alice@example.com" in v2_text

    # Reconciled pseudonym on unified user; never leaks raw credentials in list API
    wait(
        lambda: any(
            u["id"] == uid and u["bindings"] and len(u["bindings"][0].get("pseudonym", "")) == 32
            for u in request("/api/v1/users")["users"]
        ),
        15,
    )
    users_payload = json.dumps(request("/api/v1/users"))
    assert kg_reality["private_key"] not in users_payload and seed_uuid not in users_payload

    # A retired template identifier from an older console must have no effect.
    request("/api/v1/sub-templates", status=404)
    sub = request(
        "/api/v1/subscriptions",
        {
            "action": "create",
            "name": "Alice主力订阅",
            "user_id": uid,
            "options": {
                "default_target": "auto",
                "template": "full",
                "emoji": True,
                "udp": True,
                "fingerprint": "safari",
                "sort": "default",
                "update_interval": 12,
                "allow_portal": True,
            },
            "days": 30,
        },
    )
    token = sub["token"]

    def get_sub(tok, qs="", headers=None, expect=200):
        conn = http.client.HTTPConnection("127.0.0.1", 8080, timeout=5)
        try:
            conn.request("GET", "/sub/" + tok + qs, headers=headers or {})
            resp = conn.getresponse()
            body = resp.read().decode("utf-8", errors="replace")
            assert resp.status == expect, (resp.status, body[:200])
            return resp.headers, body
        finally:
            conn.close()

    h_b64, b_b64 = get_sub(token)
    assert "total=50000000" in (h_b64.get("Subscription-Userinfo") or "")
    assert (h_b64.get("Profile-Title") or "").startswith("base64:")
    assert h_b64.get("Profile-Update-Interval") == "12"
    decoded_links = base64.b64decode(b_b64).decode()
    assert "vless://" in decoded_links and "fp=safari" in decoded_links and "hk-edge.example.com" in decoded_links
    assert kg_reality["private_key"] not in decoded_links and seed_uuid not in decoded_links

    h_clash, b_clash = get_sub(token, headers={"User-Agent": "ClashMeta/1.18"})
    assert "type: select" in b_clash and "type: url-test" in b_clash and "香港节点" not in b_clash
    _, verge = get_sub(token, headers={"User-Agent": "clash-verge/v2.6.0"})
    assert verge == b_clash and len(verge.encode()) < 4 * 1024 * 1024 and "rule-providers:" not in verge
    assert "geox-url:" in verge and "GEOSITE,category-ads-all,REJECT" in verge and "GEOSITE,cn,DIRECT" in verge
    assert "DOMAIN-SUFFIX,steampowered.com,PROXY" in b_clash and b_clash.endswith("MATCH,PROXY\n")
    assert "\n      support-x25519mlkem768: true\n" in b_clash
    _, b_sing = get_sub(token, headers={"User-Agent": "sing-box/1.10"})
    assert json.loads(b_sing)["route"]["final"] == "proxy"
    _, b_xray = get_sub(token, "?target=xray")
    xray_profile = json.loads(b_xray)
    last_rule = xray_profile["routing"]["rules"][-1]
    assert last_rule["network"] == "tcp,udp" and (last_rule.get("balancerTag") == "auto" or last_rule.get("outboundTag", "").startswith("node/"))
    _, b_html = get_sub(token, headers={"Accept": "text/html", "User-Agent": "Mozilla/5.0"})
    assert "<svg" in b_html and "<script" not in b_html and "Xray Nexus" not in b_html

    # Apply revision v3 on node -> dynamic subscription MUST survive without revocation!
    v3_text = v2_text.replace("// KEEP_COMMENT_SYNC", "// KEEP_COMMENT_SYNC_V3")
    v3 = request(path + "/configs", {"text": v3_text, "save": True}, status=201, version=2)["revision"]
    request(uri, {"action": "apply", "revision": v3, "confirm": True}, status=202)
    wait(lambda: request(uri)["applied"] == v3, 20)
    get_sub(token, "?target=clash", expect=200)

    # Disabling unified user hides subscription (404); re-enabling restores it (200)
    request("/api/v1/users", {"action": "toggle", "id": uid, "enabled": False})
    get_sub(token, expect=404)
    request("/api/v1/users", {"action": "toggle", "id": uid, "enabled": True})
    get_sub(token, expect=200)

    # Rotate & revoke dynamic subscription
    rot = request("/api/v1/subscriptions", {"action": "rotate", "id": sub["id"]})
    get_sub(token, expect=404)
    get_sub(rot["token"], expect=200)
    request("/api/v1/subscriptions", {"action": "revoke", "id": sub["id"]})
    get_sub(rot["token"], expect=404)

    stop(reporter)
    stop(sup)
    print(
        "PASS Phase 1-3 central: pre-traffic bindings, unified user JSONC sync, dynamic multi-format subs surviving apply, Userinfo headers & stealth portal"
    )


def test():
    with contextlib.ExitStack() as stack:
        events = notification_fixture(stack)
        server = central(stack)
        verify_auth()
        verify_tls(stack)
        replay()
        check_classification()
        check_retention()
        verify_plan()
        test_alerts(stack, events)
        check_fleet()
        check_enospc()
        check_offline_closed()
        cfg_url, original = configs()
        managed_node(stack)
        verify_users_and_dynamic_subscriptions(stack)
        verify_graceful_switch(stack)
        n = node("真实采集")
        state = pathlib.Path(stack.enter_context(tempfile.TemporaryDirectory()))
        (state / "token").write_text(n["token"])
        env = {
            "NEXUS_NODE_TOKEN_FILE": str(state / "token"),
            "NEXUS_INTERFACE": "lo",
            "NEXUS_CENTRAL": "http://127.0.0.1:8080",
            "NEXUS_STATE": str(state),
        }
        agent = process(stack, "agent", env)
        port = stack.enter_context(core["proxy"](state, "auto"))
        targets = [
            stack.enter_context(core["listener"](host))
            for host in ["127.0.0.4", "127.0.0.5"]
        ]
        links = [
            core["connect"](stack, port, "127.0.0." + str(i + 2), core["USER"], target)
            for i, target in enumerate(targets)
        ]
        for i, (client, peer) in enumerate(links):
            core["transfer"](client, peer, [777, 8192][i])
            core["transfer"](peer, client, [65537, 1048576][i])
        wait(lambda: overview(n)["downlink_bytes"] == 1114113 * 2)
        assert overview(n)["active_connections"] == 2
        live = request("/api/v1/live?node=" + n["id"])["nodes"][0]
        assert live["fresh"] and len(live["flows"]) == 2
        assert {f["source_ip"] for f in live["flows"]} == {"127.0.0.2", "127.0.0.3"}
        stop(server)
        for client, peer in links:
            core["transfer"](peer, client, 17)
        wait(lambda: len(list(state.glob("*.batch"))) >= 2)
        stop(agent)
        for client, peer in links:
            core["transfer"](client, peer, 121)
            core["transfer"](peer, client, 73)
            peer.close()
            client.close()
        time.sleep(1.25)
        central(stack)
        assert request(cfg_url + "?revision=1")["text"] == original
        process(stack, "agent", env)
        wait(
            lambda: (
                overview(n)["active_connections"] == 0
                and overview(n)["downlink_bytes"] == 1114293 * 2
            )
        )
        assert overview(n)["uplink_bytes"] == 9211 * 2
        check_analysis(n)
        assert system(n)["sample"]["device"] == "lo"
        verify_disconnect(stack, n, targets, port)
        print(
            "PASS Xray -> socket -> durable Agent -> PostgreSQL: offline, restart, 9211 up / 1114293 down"
        )


if __name__ == "__main__":
    test()
