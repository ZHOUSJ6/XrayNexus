#!/bin/sh
# Build on the host. Never patch the caller's checkout or the Go toolchain.
set -eu
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
ref=45cf2898ab12e97a55dd8f1f3d78d903340bdc9e
required_go=1.27.5

# Dotted-numeric compare: true when version $1 >= $2.
go_version_ge() {
 a=$1 b=$2
 while [ -n "$a" ] || [ -n "$b" ]; do
  x=${a%%.*}; [ "$x" = "$a" ] && a= || a=${a#*.}
  y=${b%%.*}; [ "$y" = "$b" ] && b= || b=${b#*.}
  x=${x:-0}; y=${y:-0}
  if [ "$x" -gt "$y" ]; then return 0; fi
  if [ "$x" -lt "$y" ]; then return 1; fi
 done
 return 0
}

# Resolve this project's Go toolchain BEFORE entering the Xray upstream tree:
# reject a missing, unusable or explicitly older toolchain, then pin
# GOTOOLCHAIN=local so the upstream go.mod cannot switch or download another
# toolchain while building Xray.
go_bin=${GO:-go}
go_bin=$(command -v "$go_bin") || {
 echo "Go toolchain '${GO:-go}' not found in PATH" >&2;exit 1;
}
# The go shim can select a newer installation from go.mod. Pin that
# installation itself before forcing local mode in the upstream tree.
go_root=$(cd "$root" && "$go_bin" env GOROOT)
go_bin="$go_root/bin/go"
export GOTOOLCHAIN=local
go_ver=$("$go_bin" env GOVERSION) || {
 echo "Go toolchain at $go_bin is not usable" >&2;exit 1;
}
go_ver=${go_ver#go}
printf '%s' "$go_ver" | LC_ALL=C grep -Eqx '[0-9]+(\.[0-9]+)*' || {
 echo "Unrecognized Go version '$go_ver' from $go_bin" >&2;exit 1;
}
go_version_ge "$go_ver" "$required_go" || {
 echo "Go >= $required_go required to build Xray-core, found $go_ver at $go_bin" >&2;exit 1;
}

arch=${GOARCH:-$("$go_bin" env GOARCH)}
case "$arch" in amd64|arm64) ;; *) echo "Unsupported arch $arch" >&2;exit 2;; esac
output=${1:-"$root/bin/xray-linux-$arch"}
mkdir -p "$(dirname "$output")"
output=$(cd "$(dirname "$output")" && pwd)/$(basename "$output")
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
core=${XRAY_SOURCE:-"$tmp/core"}
if [ -z "${XRAY_SOURCE:-}" ]; then
 git clone --quiet --branch v26.6.27 --depth 1 https://github.com/XTLS/Xray-core.git "$core"
fi
cd -P "$core"
[ "$(git rev-parse HEAD)" = "$ref" ] && [ -z "$(git status --porcelain)" ] || {
 echo "Expected clean Xray-core $ref" >&2;exit 1;
}
python3 "$root/corepatch/overlay.py" "$tmp"
GOOS=linux GOARCH="$arch" CGO_ENABLED=0 "$go_bin" build -mod=readonly -modfile="$root/corepatch/xray.mod" -trimpath -buildvcs=false \
 -overlay "$tmp/overlay.json" -ldflags="-s -w -buildid=" -o "$output" ./main
LC_ALL=C grep -aq NEXUS_METER_SOCKET "$output" || {
 echo "Xray build did not apply the metering overlay" >&2;exit 1;
}
