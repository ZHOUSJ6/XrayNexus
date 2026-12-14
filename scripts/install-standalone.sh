#!/bin/sh
# Standalone first installation on one host: panel, core supervisor and local
# agent from a single bundled binary. Reuses install-node.sh for the shared
# staging and never modifies an existing installation or any other service.
set -eu
umask 077
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
if [ "$#" -ne 1 ] || [ ! -x "$1" ];then
 echo 'Usage: install-standalone.sh path/to/standalone-linux-binary' >&2
 exit 2
fi
prefix=${DESTDIR:-}
case "$prefix" in ''|/*) ;; *) echo 'DESTDIR must be absolute' >&2; exit 2;; esac
units="$prefix/etc/systemd/system"
drop="$units/xray-nexus.service.d"
etc="$prefix/etc/xray-nexus"
bin="$prefix/opt/xray-nexus"
# Inspect every destination first. Any existing file, token, unit, drop-in or
# configuration aborts the whole run before anything is created or changed.
for destination in \
 "$units/xray-nexus.service" \
 "$units/xray-nexus-agent.service" \
 "$units/xray-nexus-panel.service" \
 "$drop" \
 "$bin/nexus-node" \
 "$etc/node.env" \
 "$etc/controller.token" \
 "$etc/reporter.token" \
 "$etc/admin.password" \
 "$etc/config.key"
do
 if [ -e "$destination" ] || [ -L "$destination" ];then
  echo "Existing installation at $destination, no files changed" >&2
  exit 1
 fi
done
if [ -z "$prefix" ];then
 [ "$(id -u)" = 0 ] || { echo 'Run as root to install the system services' >&2; exit 1; }
 command -v openssl >/dev/null || { echo 'openssl is required to generate local secrets' >&2; exit 1; }
fi
# Generate the private material before touching anything, so a failure cannot
# leave a half-written installation. Values never reach stdout, logs or
# command arguments; they land only in protected files after staging succeeds.
ctrl_token="nc_$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n')"
node_token="nx_$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n')"
admin_pw=$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n')
cfg_key=$(openssl rand -hex 32)
# Shared staging: system user, /opt/xray-nexus/nexus-node, the supervisor and
# agent units and the node.env skeleton. It refuses for the same reasons.
"$root/scripts/install-node.sh" "$1"
# The local agent and supervisor report to the local panel, not to a remote
# central service, so the skeleton placeholder becomes the loopback origin.
cat > "$etc/node.env" <<'ENV'
# Local panel origin used by the bundled agent and core supervisor.
NEXUS_CENTRAL=http://127.0.0.1:8080
# Choose a single interface for NIC metering. Empty selects the IPv4 default route.
NEXUS_INTERFACE=
NEXUS_QUEUE_MIB=64
ENV
chmod 0600 "$etc/node.env"
install -m 0644 "$root/deploy/systemd/xray-nexus-panel.service" "$units/"
mkdir "$drop"
cat > "$drop/panel.conf" <<'UNIT'
[Unit]
Wants=xray-nexus-panel.service
UNIT
chmod 0644 "$drop/panel.conf"
secret() {
 [ "${#1}" = "$2" ] || { echo 'secret generation failed' >&2; exit 1; }
 printf '%s\n' "$1" > "$3"
 chmod 0600 "$3"
}
secret "$ctrl_token" 46 "$etc/controller.token"
secret "$node_token" 46 "$etc/reporter.token"
secret "$admin_pw" 43 "$etc/admin.password"
secret "$cfg_key" 64 "$etc/config.key"
if [ -z "$prefix" ];then systemctl daemon-reload;fi
echo 'Staged. The panel password is in /etc/xray-nexus/admin.password (0600).'
echo 'Review NEXUS_INTERFACE in node.env, then systemctl enable --now xray-nexus.'
