#!/bin/sh
# Entire fixture shares only an isolated loopback network, with no host ports.
set -eu
umask 077
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
cd "$root"
arch=${GOARCH:-$(go env GOARCH)}
core=${1:-"$root/bin/xray-linux-$arch"}
dir=$(mktemp -d)
db=""
cleanup(){
 if [ -n "$db" ];then docker rm -fv "$db" >/dev/null; fi
 rm -rf "$dir"
}
trap cleanup EXIT
export GOOS=linux GOARCH="$arch" CGO_ENABLED=0
[ -s cmd/nexus/static/index.html ] || npm --prefix web run build
if [ -n "${NODE_BIN:-}" ];then
 cp "$NODE_BIN" "$dir/agent"
else
 go build -o "$dir/agent" ./cmd/agent
fi
go test -c -o "$dir/supervisor-test" ./internal/supervisor
chmod 755 "$dir" "$dir/supervisor-test"
go test -c -o "$dir/host-test" ./internal/hoststats
chmod 755 "$dir/host-test"
docker run --rm --network none --platform "linux/$arch" --read-only --tmpfs /tmp:mode=1777 --cap-drop ALL  --user 65532:65532 -e XRAY_BIN=/lab/xray -v "$core:/lab/xray:ro" -v "$dir:/bin/nx:ro"  python:3.12-slim sh -c '/bin/nx/host-test -test.v && /bin/nx/supervisor-test -test.v'
go build -o "$dir/nexus" ./cmd/nexus
go test -c -o "$dir/ledger" ./internal/central
chmod 755 "$dir/ledger"
chmod 755 "$dir" "$dir/agent" "$dir/nexus"
db=$(docker run -d --rm --network none --tmpfs /var/lib/postgresql -e POSTGRES_HOST_AUTH_METHOD=trust -e POSTGRES_DB=nexus "${NEXUS_POSTGRES_IMAGE:-postgres:18-alpine@sha256:160c9d77c84f677c94b26bd4756374f9e5a482a2d225b727776e4d8ad864bf58}")
ready=0
for _ in $(seq 1 45); do
 if docker exec "$db" pg_isready -q -h 127.0.0.1 -U postgres -d nexus; then ready=1;break;fi
 sleep 1
done
[ "$ready" = 1 ]
database=nx_fixture_$(openssl rand -hex 8)
docker exec "$db" createdb -U postgres "$database"
docker run --rm --network "container:$db" --platform "linux/$arch" --read-only --cap-drop ALL \
 --user 65532:65532 -v "$dir:/bin/nx:ro" -e "NEXUS_FIXTURE_DB=$database" \
 python:3.12-slim /bin/nx/ledger -test.run '^TestDisposableLedger$' -test.timeout=35s -test.v
fixture=check-pipeline.py
if [ "${NEXUS_TEST_STORAGE:-0}" = 1 ]; then fixture=check-storage.py; fi
if [ "${NEXUS_TEST_FAULTS:-0}" = 1 ]; then fixture=check-faults.py; fi
if [ "${NEXUS_TEST_EGRESS:-0}" = 1 ]; then fixture=check-egress.py; fi
docker run --rm --network "container:$db" --platform "linux/$arch" --read-only --tmpfs /tmp:mode=1777,exec \
 --tmpfs /limited:mode=1777,size=4m \
 --cap-drop ALL --user 65532:65532 -v "$core:/lab/xray:ro" -v "$dir:/bin/nx:ro" \
 -v "$root/scripts:/tests:ro" python:3.12-slim python -Bu "/tests/$fixture"
if [ "${NEXUS_TEST_STORAGE:-0}" = 1 ]; then
 docker exec "$db" psql -X -v ON_ERROR_STOP=1 -U postgres -d nexus -c "SELECT pg_database_size(current_database()) AS database_bytes,pg_total_relation_size('traffic.minute') AS minute_bytes,(SELECT sum(size) FROM pg_ls_waldir()) AS retained_wal_bytes,pg_wal_lsn_diff(pg_current_wal_lsn(),'0/0') AS end_lsn"
fi
