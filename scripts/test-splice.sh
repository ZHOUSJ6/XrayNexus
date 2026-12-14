#!/bin/sh
# Keep per-syscall tracing entirely out of throughput and distribution builds.
set -eu
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
arch=${GOARCH:-$(go env GOARCH)}
cd "$root"
cp corepatch/splice_linux.go.in "$tmp/splice_linux.go"
cp corepatch/splice_linux_test.go.in "$tmp/splice_linux_test.go"
GOARCH="$arch" GOOS=linux CGO_ENABLED=0 go test -c -o "$tmp/syscalls" "$tmp/splice_linux.go" "$tmp/splice_linux_test.go"
docker run --rm --network none --platform "linux/$arch" --read-only \
 --user 65532:65532 --cap-drop ALL -v "$tmp/syscalls:/syscalls:ro" \
 python:3.12-slim /syscalls -test.timeout=35s -test.v
NEXUS_TEST_TRACE=1 GOARCH="$arch" "$root/scripts/build-core.sh" "$tmp/trace"
GOARCH="$arch" GOOS=linux CGO_ENABLED=0 go test -c -o "$tmp/probe" "$root/docs/experiments/xray_stats_linux_test.go"
docker run --rm --network none --platform "linux/$arch" --read-only --tmpfs /tmp:mode=1777 \
 --user 65532:65532 --cap-drop ALL -v "$tmp/trace:/xray:ro" -v "$tmp/probe:/probe:ro" \
 -e XRAY_BIN=/xray -e XRAY_METER_SOCKET=/tmp/no-agent.sock -e XRAY_TRACE_SPLICE=1 -e XRAY_EXPECT_PROGRESS=1 \
 python:3.12-slim /probe -test.timeout=40s -test.v
