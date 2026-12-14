#!/bin/sh
# Build the two service modes and the pinned core into one Linux artifact.
set -eu
# Production artifacts never carry the test trace core patch, even when the
# caller exported NEXUS_TEST_TRACE for splice experiments.
unset NEXUS_TEST_TRACE
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
arch=${GOARCH:-$(go env GOARCH)}
output=${1:-"$root/bin/nexus-node-linux-$arch"}
mkdir -p "$(dirname "$output")"
output=$(cd "$(dirname "$output")" && pwd)/$(basename "$output")
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
GOARCH=$arch "$root/scripts/build-core.sh" "$tmp/xray"
mkdir -p "$tmp/src/cmd" "$tmp/src/internal"
cp "$root/go.mod" "$root/go.sum" "$tmp/src/"
cp -R "$root/cmd/agent" "$tmp/src/cmd/"
for pkg in agent meter hoststats supervisor xconfig; do
 cp -R "$root/internal/$pkg" "$tmp/src/internal/"
done
cd "$tmp/src"
gzip -n -c "$tmp/xray" > cmd/agent/xray.gz
digest=$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$tmp/xray")
GOOS=linux GOARCH=$arch CGO_ENABLED=0 go build -trimpath -tags bundled -buildvcs=false \
  -ldflags="-s -w -buildid= -X main.coreSHA=$digest" -o "$output" ./cmd/agent
