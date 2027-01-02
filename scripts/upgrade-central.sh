#!/bin/bash
# Run in the deployment directory. Upgrades schema 18/19/20 to 20 (preview.22).
set -Eeuo pipefail
umask 077
digest=${1:?Pass the published sha256 digest of the preview.22 index}
[[ $digest =~ ^sha256:[0-9a-f]{64}$ ]]
image="zhousj6/xray-nexus@$digest"
exec 9>.upgrade.lock
flock -n 9
server=$(docker compose ps -q server)
old=$(docker inspect -f '{{.Image}}' "$server")
previous=$(docker image inspect "$old" -f '{{index .Config.Labels "org.opencontainers.image.version"}}')
case "$previous" in
  0.2.0-preview.9|0.2.0-preview.10|0.2.0-preview.11|0.2.0-preview.12|0.2.0-preview.13|0.2.0-preview.14|0.2.0-preview.15|0.2.0-preview.16|0.2.0-preview.17|0.2.0-preview.18|0.2.0-preview.19|0.2.0-preview.20|0.2.0-preview.21) ;;
  *) echo "Unexpected source version: $previous" >&2; exit 1 ;;
esac
schema=$(docker compose exec -T postgres psql -U postgres -d nexus -XAtqc 'select max(version) from control.nexus_migrations' </dev/null)
[[ $schema = 18 || $schema = 19 || $schema = 20 ]]
docker pull -q "$image"
[[ $(docker image inspect "$image" -f '{{index .Config.Labels "org.opencontainers.image.version"}}') = 0.2.0-preview.22 ]]
mkdir -p backup
dir=$(mktemp -d backup/preview22.XXXXXX)
cp .env compose.yaml "$dir/"
tag="xray-nexus-rollback:${dir##*/}"
docker tag "$old" "$tag"
printf '%s\n' "$old" > "$dir/image-id"
printf '%s\n' "$tag" > "$dir/image-tag"
docker compose exec -T postgres pg_dump -U postgres -d nexus -Fc </dev/null > "$dir/db.dump"
docker compose exec -T postgres pg_restore -f /dev/null < "$dir/db.dump"
echo "Backup verified $dir"
set_image() {
    local ref=$1
    local tmp
    tmp=$(mktemp .env.upgrade.XXXXXX)
    awk '!/^[[:space:]]*(export[[:space:]]+)?NEXUS_IMAGE[[:space:]]*=/' "$dir/.env" > "$tmp"
    printf 'NEXUS_IMAGE=%s\n' "$ref" >> "$tmp"
    mv -f "$tmp" .env
}
restart_server() {
    docker compose up -d --no-deps --pull never --wait --wait-timeout 120 server </dev/null
}
rollback() {
    trap - ERR
    local current_schema
    current_schema=$(docker compose exec -T postgres psql -U postgres -d nexus -XAtqc 'select max(version) from control.nexus_migrations' </dev/null 2>/dev/null || true)
    if [[ $current_schema != "$schema" ]]; then
        echo "Database schema is now '${current_schema:-unknown}'; restore $dir/db.dump before reverting image $old" >&2
        exit 1
    fi
    echo "Restoring exact previous server image $old" >&2
    set_image "$tag"
    restart_server
    [[ $(docker inspect -f '{{.Image}}' "$(docker compose ps -q server)") = "$old" ]]
    echo "Rollback verified"
    exit 1
}
unset NEXUS_IMAGE
trap rollback ERR
set_image "$image"
docker compose config --images server | grep -Fx "$image"
restart_server
current=$(docker compose ps -q server)
[[ $(docker inspect -f '{{.Image}}' "$current") = "$(docker image inspect -f '{{.Id}}' "$image")" ]]
schema_after=$(docker compose exec -T postgres psql -U postgres -d nexus -XAtqc 'select max(version) from control.nexus_migrations' </dev/null)
[[ $schema_after = 20 ]]
docker exec "$current" /nexus healthcheck
trap - ERR
echo "Verified preview.22 (schema $schema_after)"
