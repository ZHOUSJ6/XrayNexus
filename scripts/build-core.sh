#!/bin/sh
# Build on the host. Never patch the caller's checkout or the Go toolchain.
set -eu
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
ref=676eaf66f8f05d4d558ee7a74b4736623d3feeb9
arch=${GOARCH:-$(go env GOARCH)}
case "$arch" in amd64|arm64) ;; *) echo "Unsupported arch $arch" >&2;exit 2;; esac
output=${1:-"$root/bin/xray-linux-$arch"}
mkdir -p "$(dirname "$output")"
output=$(cd "$(dirname "$output")" && pwd)/$(basename "$output")
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
core=${XRAY_SOURCE:-"$tmp/core"}
if [ -z "${XRAY_SOURCE:-}" ]; then
 git clone --quiet --branch v26.11.9 --depth 1 https://github.com/XTLS/Xray-core.git "$core"
fi
cd -P "$core"
[ "$(git rev-parse HEAD)" = "$ref" ] && [ -z "$(git status --porcelain)" ] || {
 echo "Expected clean Xray-core $ref" >&2;exit 1;
}
python3 "$root/corepatch/overlay.py" "$tmp"
GOOS=linux GOARCH="$arch" CGO_ENABLED=0 go build -mod=readonly -trimpath -buildvcs=false \
 -overlay "$tmp/overlay.json" -ldflags="-s -w -buildid=" -o "$output" ./main
LC_ALL=C grep -aq NEXUS_METER_SOCKET "$output" || {
 echo "Xray build did not apply the metering overlay" >&2;exit 1;
}
