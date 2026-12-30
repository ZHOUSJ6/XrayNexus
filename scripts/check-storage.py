"""Disposable Linux/Postgres workload. Invoke via scripts/test-pipeline.sh."""

import contextlib
import importlib.util
import math
import time
import uuid
from urllib.parse import urlencode

spec = importlib.util.spec_from_file_location("pipeline", "/tests/check-pipeline.py")
p = importlib.util.module_from_spec(spec)
spec.loader.exec_module(p)
request = p.request


def p95(samples):
    return round(sorted(samples)[math.ceil(0.95 * len(samples)) - 1] * 1000, 2)


def bench(count):
    node = p.node(f"storage-{count}")
    epoch = uuid.uuid4().hex
    base = int(time.time() * 1000) - 30000
    writes = []
    reads = []
    up = down = starts = 0
    for seq in range(1, 21):
        # Terminal flows with the same keys in subsequent batches must upsert,
        # but starts belong to each individual stream. All IDs are contiguous.
        at = base + seq * 1000
        batch = {
            "epoch": epoch,
            "seq": seq,
            "observed_ms": at,
            "flows": [
                dict(
                    id=(seq - 1) * count + i,
                    source_ip=f"2001:db8::{i:x}",
                    target_ip="192.0.2.10",
                    domain=f"site-{i}.example",
                    user_id=f"{i % 50:032x}",
                    inbound="local",
                    outbound="second" if i % 3 else "direct",
                    network="tcp" if i % 2 else "udp",
                    started_ms=at - 21,
                    ended_ms=at,
                    uplink=i,
                    downlink=seq * 2,
                )
                for i in range(1, count + 1)
            ],
        }
        before = time.perf_counter()
        result = request("/api/v2/batches", batch, node["token"])
        writes.append(time.perf_counter() - before)
        assert not result["duplicate"]
        if seq % 5 == 0:
            assert request("/api/v2/batches", batch, node["token"])["duplicate"]
        up += count * (count + 1) // 2
        down += seq * 2 * count
        starts += count
        for group in (
            "source_ip,domain",
            "user_id,source_ip",
            "inbound,source_ip",
            "hour,category",
        ):
            query = urlencode({"f.node": node["id"], "group": group, "limit": 10})
            before = time.perf_counter()
            r = request("/api/v1/analysis?" + query)
            reads.append(time.perf_counter() - before)
            assert (r["uplink_bytes"], r["downlink_bytes"], r["starts"]) == (
                up * 2,
                down * 2,
                starts,
            )
            for field in ("uplink_bytes", "downlink_bytes", "starts"):
                assert sum(row[field] for row in r["rows"]) == r[field]
    status = p.overview(node)
    assert status["active_connections"] == 0 and status["downlink_bytes"] == down * 2
    print(
        f"PASS {count} unique labels/batch, {starts} starts, {up + down} bytes, p95 across 20 writes {p95(writes)} ms, 80 reads {p95(reads)} ms"
    )


if __name__ == "__main__":
    with contextlib.ExitStack() as stack:
        p.central(stack)
        for count in (8, 128, 2048):
            bench(count)
