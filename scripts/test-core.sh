#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
arch=${GOARCH:-$(go env GOARCH)}
core=${1:-"$root/bin/xray-linux-$arch"}
for fixture in check-core check-vision check-transports check-routing; do
 docker run --rm --network none --platform "linux/$arch" --read-only --tmpfs /tmp:mode=1777 \
 --cap-drop ALL --user 65532:65532 -v "$core:/lab/xray:ro" -v "$root/scripts:/tests:ro" \
 python:3.12-slim python -Bu "/tests/$fixture.py"
done
