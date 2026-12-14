#!/bin/sh
# Build the standalone single-machine binary: panel, agent and supervisor in
# one artifact with the embedded console and the pinned core.
set -eu
# Production artifacts never carry the test trace core patch, even when the
# caller exported NEXUS_TEST_TRACE for splice experiments.
unset NEXUS_TEST_TRACE
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
arch=${GOARCH:-$(go env GOARCH)}
output=${1:-"$root/bin/nexus-standalone-linux-$arch"}
mkdir -p "$(dirname "$output")"
output=$(cd "$(dirname "$output")" && pwd)/$(basename "$output")
[ -f "$root/cmd/nexus/static/index.html" ] || {
 echo "missing web console: run npm --prefix web run build before this script" >&2;exit 1;
}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
GOARCH=$arch "$root/scripts/build-core.sh" "$tmp/xray"
mkdir -p "$tmp/src/cmd" "$tmp/src/internal"
cp "$root/go.mod" "$root/go.sum" "$tmp/src/"
cp -R "$root/cmd/agent" "$tmp/src/cmd/"
cp -R "$root/cmd/nexus/static" "$tmp/src/cmd/agent/static"
for pkg in agent meter hoststats supervisor xconfig central classify share billing; do
 cp -R "$root/internal/$pkg" "$tmp/src/internal/"
done
cd "$tmp/src"
gzip -n -c "$tmp/xray" > cmd/agent/xray.gz
digest=$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$tmp/xray")
version=$(cat "$root/VERSION" 2>/dev/null || echo dev)
GOOS=linux GOARCH=$arch CGO_ENABLED=0 go build -mod=readonly -trimpath -tags "standalone bundled" -buildvcs=false \
  -ldflags="-s -w -buildid= -X main.coreSHA=$digest -X main.version=$version" -o "$output" ./cmd/agent
