"""Integration checks for the private stack created by docker-smoke.sh."""
import concurrent.futures
from http.client import HTTPConnection
import json
from pathlib import Path
import sys
import uuid

address, phase = sys.argv[1:]
assert address.startswith("127.0.0.1:")
cookie = ""


def request(path, payload=None, token=None, status=200):
    headers = {"Content-Type": "application/json", "X-Nexus-Request": "console"}
    if token:
        headers["Authorization"] = "Bearer " + token
    elif cookie:
        headers["Cookie"] = cookie
    conn = HTTPConnection(address, timeout=15)
    try:
        body = json.dumps(payload) if payload is not None else None
        conn.request("POST" if body else "GET", "/api/v1/" + path, body, headers)
        response = conn.getresponse()
        data = response.read()
        assert response.status == status, (path, response.status, status)
        if path == "login":
            return response.getheader("Set-Cookie").split(";")[0]
        return json.loads(data) if data else None
    finally:
        conn.close()


settings = dict(line.split("=", 1) for line in Path(".env").read_text().splitlines())
request("overview", status=401)
cookie = request("login", {"password": settings["NEXUS_ADMIN_PASSWORD"]})
if phase == "init":
    assert request("overview")["nodes"] == []
    name = {"name": "节点 A"}
    node = request("nodes", name)
    request("nodes", name, status=409)
    token = node["token"]
    change = "nodes/" + node["id"] + "/"
    report = {"report_id": str(uuid.uuid4()), "uplink_bytes": 128, "downlink_bytes": 4097, "active_connections": 3}
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(lambda _: request("reports", report, token), range(24)))
    assert sum(r["duplicate"] for r in results) == 23
    request("reports", dict(report, uplink_bytes=99), token, 409)
    request("reports", dict(report, uplink_bytes=-1), token, 400)
    snap = request("overview?period=24h&node=" + node["id"])
    assert len(snap["series"]) == 24
    assert snap["nodes"][0]["active_connections"] == 3
    assert snap["nodes"][0]["online"]
    assert token not in json.dumps(snap)
    new_token = request(change + "rotate", {})["token"]
    request("reports", report, token, 401)
    assert request("reports", report, new_token)["duplicate"]
    request(change + "revoke", {})
    request("reports", report, new_token, 401)
    print("PASS concurrent reports, conflict handling, rotation and revocation")

for period, size in (("24h", 24), ("7d", 7), ("30d", 30)):
    data = request("overview?period=" + period)
    assert len(data["nodes"]) == 1 and len(data["series"]) == size
    assert data["nodes"][0]["revoked"] and data["nodes"][0]["active_connections"] == 0
    assert sum(row["reported"] for row in data["series"]) == 1
    assert sum(row["uplink_bytes"] for row in data["series"]) == 128
    assert sum(row["downlink_bytes"] for row in data["series"]) == 4097
    assert [x["action"] for x in data["operations"]] == ["revoke", "rotate", "create"]
request("logout", {}, status=204)
request("overview", status=401)
print("PASS", phase, "totals, audit history, logout")
