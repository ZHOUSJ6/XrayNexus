#!/bin/sh
# Exercise a disposable stack. Only the randomly named project created here is removed.
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
image=${1:-zhousj6/xray-nexus:$(cat "$root/VERSION")}
umask 077
work=$(mktemp -d)
project=nexus-test-$(openssl rand -hex 8)
cd "$work"
unset NEXUS_TLS_MODE NEXUS_TLS_DOMAIN NEXUS_ACME_EMAIL NEXUS_ACME_ACCEPT_TOS NEXUS_ADMIN_ALLOW NEXUS_ADMIN_DENY NEXUS_CONFIG_KEY POSTGRES_PASSWORD NEXUS_DB_PASSWORD NEXUS_ADMIN_PASSWORD NEXUS_SECURE_COOKIE NEXUS_POSTGRES_IMAGE
export NEXUS_IMAGE="$image" NEXUS_PORT=0
stack() {
    docker compose --env-file .env -f compose.yaml -p "$project" "$@"
}
started=0
cleanup() {
    if [ "$started" = 1 ]; then stack down -v --timeout 10; fi
    rm -f .env compose.yaml backup.identity test.age
    cd "$root"
    rmdir "$work"
}
trap cleanup EXIT
docker run --network none --rm "$image" compose > compose.yaml
docker run --network none --rm "$image" init-env > .env
stack config --quiet
started=1
if [ -n "${NEXUS_TEST_UPGRADE_FROM:-}" ]; then
    export NEXUS_IMAGE="$NEXUS_TEST_UPGRADE_FROM"
fi
stack up --wait --wait-timeout 90
if grep -q 'REVOKE CONNECT ON DATABASE nexus' compose.yaml; then
    acl=$(stack exec -T postgres psql -XAtq -v ON_ERROR_STOP=1 -U postgres -d nexus -c "SELECT rolsuper,rolcreatedb,rolcreaterole,has_database_privilege('nexus','nexus','CONNECT'),has_database_privilege('nexus','nexus','CREATE'),has_database_privilege('public','nexus','CONNECT') FROM pg_roles WHERE rolname='nexus'")
    test "$acl" = 'f|f|f|t|t|f'
    echo "PASS database grants, non-superuser and private connectivity"
fi
python3 "$root/scripts/check-api.py" "$(stack port server 8080)" init
if [ -n "${NEXUS_TEST_UPGRADE_FROM:-}" ]; then
    stack exec -T postgres psql -XAtq -v ON_ERROR_STOP=1 -U postgres -d nexus -c 'SELECT max(version) FROM control.nexus_migrations' | grep -x 1
    export NEXUS_IMAGE="$image"
fi
stack down
stack up --wait --wait-timeout 90
python3 "$root/scripts/check-api.py" "$(stack port server 8080)" persisted
if [ -n "${NEXUS_TEST_UPGRADE_FROM:-}" ]; then
    rows=$(stack exec -T postgres psql -XAtq -v ON_ERROR_STOP=1 -U postgres -d nexus -c 'SELECT (SELECT max(version) FROM control.nexus_migrations),sum(uplink+downlink),sum(entry_bytes+relay_bytes) FROM traffic.node_hour')
    test "$rows" = "$(find "$root/internal/central" -name '[0-9][0-9][0-9].sql' | wc -l | tr -d ' ')|4225|0"
    echo "PASS v1 upgrade preserves totals and does not retroactively assign node roles"
fi
if [ "${NEXUS_TEST_UI:-0}" = 1 ]; then
    node "$root/web/tests/console.mjs" "$(stack port server 8080)"
fi
python3 "$root/scripts/check-enroll.py" "$(stack port server 8080)"

if [ "${NEXUS_TEST_BACKUP:-0}" = 1 ]; then
    export COMPOSE_PROJECT_NAME="$project"
    recipient=$("$root/scripts/backup.sh" keygen backup.identity)
    "$root/scripts/backup.sh" save "$recipient" test.age
    restored=$("$root/scripts/backup.sh" restore backup.identity test.age)
    case "$restored" in nexus_restore_*) ;; *) exit 1 ;; esac
    for database in nexus "$restored"; do
        value=$(stack exec -T postgres psql -XAtq -v ON_ERROR_STOP=1 -U postgres -d "$database" -c "SELECT (SELECT count(*) FROM control.nodes),(SELECT count(*) FROM control.configs),(SELECT count(*) FROM control.operations),(SELECT sum(uplink+downlink) FROM traffic.node_hour)")
        if [ "$database" = nexus ]; then expected=$value; else test "$value" = "$expected"; fi
    done
    check=$(stack run -d --no-deps -e "PGDATABASE=$restored" server)
    ready=0
    for _ in 1 2 3 4 5 6 7 8; do
        if docker exec "$check" /nexus healthcheck 2>/dev/null; then ready=1;break;fi
        sleep 1
    done
    docker rm -f "$check" > /dev/null
    test "$ready" = 1
    echo 'PASS encrypted backup, separate database restore, counts and restored startup'
fi
