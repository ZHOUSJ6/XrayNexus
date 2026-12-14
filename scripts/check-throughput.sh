#!/bin/sh
# Paired single-flow metering screen. This excludes storage and dashboard load.
set -eu
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
[ "$#" = 2 ] || { echo 'check-throughput.sh BASELINE CANDIDATE' >&2; exit 2; }
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
log=${NEXUS_BENCH_LOG:-"$tmp/log"}
umask 077
(set -C; : > "$log") || exit 1
arch=${GOARCH:-$(go env GOARCH)}
GOOS=linux CGO_ENABLED=0 GOARCH="$arch" go test -c -o "$tmp/probe" "$root/docs/experiments/xray_stats_linux_test.go"
docker run --rm -e "WINDOW=${WINDOW:-}" -e "WARMUP=${WARMUP:-}" --platform "linux/$arch" --read-only --tmpfs /tmp:mode=1777 --network none \
 --cap-drop ALL --user 65532:65532 -v "$1:/a:ro" -v "$2:/b:ro" -v "$tmp/probe:/probe:ro" \
 python:3.12-slim sh -ec '
 for image in a b; do
  XRAY_METER_SOCKET=/tmp/no-agent.sock XRAY_BIN="/$image" XRAY_BULK_SECONDS="$WARMUP" XRAY_BULK_MIB=128 /probe -test.timeout=360s >/dev/null
 done
 order="a b b a b a a b a b b a b a a b"
 if [ -n "$WINDOW" ]; then order="a b b a a b b a a b";fi
 for image in $order; do
  echo "image=$image"
  XRAY_METER_SOCKET=/tmp/no-agent.sock XRAY_BIN="/$image" XRAY_BULK_SECONDS="$WINDOW" XRAY_BULK_MIB=512 /probe -test.timeout=360s -test.v
 done' >> "$log" || { tail -35 "$log" >&2; exit 1; }
python3 - "$log" <<'PY'
import re,statistics,sys
measurements={"a":[],"b":[]}
for line in open(sys.argv[1]):
    if line.startswith("image="):
        current=line.strip()[-1]
    if "bulk=" in line:
        ns=int(re.search("elapsed_ns=([0-9]+)",line).group(1))
        mib=int(re.search("bulk=([0-9]+)",line).group(1))
        measurements[current].append(round(mib/1024*10**9/ns,4))
for name,values in measurements.items():
    assert len(values) in [5,8]
    print(name,"GiB/s",values,"median",statistics.median(values))
ratios=[100*(b/a-1) for a,b in zip(measurements["a"],measurements["b"],strict=True)]
print("paired deltas (%)",[round(r,2) for r in ratios])
print("median of paired deltas (%)",round(statistics.median(ratios),2))
print("ratio of medians delta (%)",round(100*(statistics.median(measurements["b"])/statistics.median(measurements["a"])-1),2))
PY
