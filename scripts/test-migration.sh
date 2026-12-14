#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
arch=${GOARCH:-$(go env GOARCH)}
core=${1:-"$root/bin/xray-linux-$arch"}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cd "$root"
GOOS=linux GOARCH="$arch" CGO_ENABLED=0 go build -trimpath -o "$tmp/migrate" ./cmd/migrate
chmod 755 "$tmp/migrate"
docker run --rm --network none --read-only --platform "linux/$arch" --tmpfs /tmp:mode=1777,exec,size=32m \
 --cap-drop ALL --user 65532:65532 -v "$core:/xray:ro" -v "$tmp/migrate:/migrate:ro" \
 -v "$root/scripts:/tests:ro" python:3.12-slim python -Bu /tests/check-migration.py
