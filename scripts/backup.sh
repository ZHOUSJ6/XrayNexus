#!/usr/bin/env bash
# Run in the Compose directory. No operation overwrites the current database.
set -euo pipefail
umask 077
usage(){
 echo "usage: backup.sh keygen PRIVATE.identity | save AGE_RECIPIENT ARCHIVE.age | restore PRIVATE.identity ARCHIVE.age" >&2
 exit 2
}
stack(){ docker compose "$@"; }
pg(){ stack exec -T postgres "$@"; }
action=${1:-}
case "$action" in
 keygen)
  [ "$#" = 2 ] || usage
  set -C
  stack exec -T server /nexus backup keygen > "$2"
  sed -n 's/^# public key: //p' "$2"
  ;;
 save)
  [ "$#" = 3 ] || usage
  tmp=$(mktemp "$(dirname "$3")/.nx-save.XXXXXXXX")
  trap 'rm -f "$tmp"' EXIT
  pg pg_dump -U postgres -d nexus -Fc | stack exec -T -e "NEXUS_BACKUP_RECIPIENT=$2" server /nexus backup seal > "$tmp"
  # A hard link atomically refuses to overwrite an existing archive.
  ln "$tmp" "$3"
  ;;
 restore)
  [ "$#" = 3 ] || usage
  [ -s "$2" ] && [ -s "$3" ] || usage
  key="$(cd "$(dirname "$2")" && pwd)/$(basename "$2")"
  tmp=$(mktemp)
  trap 'rm -f "$tmp"' EXIT
  image=$(stack images -q server)
  [ -n "$image" ] || { echo "missing application image" >&2;exit 1; }
  docker run --rm --read-only --network none --cap-drop ALL --user "$(id -u):$(id -g)" -i \
    -v "$key:/identity:ro" -e NEXUS_BACKUP_IDENTITY_FILE=/identity "$image" backup open < "$3" > "$tmp"
  pg pg_restore --list < "$tmp" > /dev/null
  database="nexus_restore_$(openssl rand -hex 8)"
  pg createdb -U postgres -O nexus "$database"
  pg pg_restore -U postgres --exit-on-error --single-transaction -d "$database" < "$tmp"
  pg psql -XAtq -v ON_ERROR_STOP=1 -U postgres -d "$database" -c 'SELECT max(version) FROM control.nexus_migrations; SELECT count(*) FROM traffic.node_hour' >/dev/null
  echo "$database"
  ;;
 *) usage;;
esac
