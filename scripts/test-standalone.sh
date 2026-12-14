#!/bin/sh
# The container is the test harness. There is no database server or network.
set -eu
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
arch=${GOARCH:-$(go env GOARCH)}
app=${1:-"$root/bin/nexus-standalone-linux-$arch"}
test -x "$app"
size=$(wc -c < "$app")
test "$size" -lt 80000000 || { echo "Package size exceeds 80 MB" >&2; exit 1; }
echo "Testing $arch, $size bytes"
docker run --rm --platform "linux/$arch" --network none --read-only --cap-drop ALL \
 --user 65532:65532 --tmpfs /tmp:mode=1777,exec,size=192m --cpus 1 --memory 512m \
 -v "$app:/app:ro" -v "$root/scripts:/tests:ro" python:3.12-slim python -Bu /tests/check-standalone.py
