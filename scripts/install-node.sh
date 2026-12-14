#!/bin/sh
# Stage a new installation only. Never modify existing Xray services or ports.
set -eu
umask 077
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
if [ "$#" -ne 1 ] || [ ! -x "$1" ];then
 echo 'Usage: install-node.sh path/to/bundled-linux-binary' >&2
 exit 2
fi
prefix=${DESTDIR:-}
case "$prefix" in ''|/*) ;; *) echo 'DESTDIR must be absolute' >&2; exit 2;; esac
units="$prefix/etc/systemd/system"
etc="$prefix/etc/xray-nexus"
bin="$prefix/opt/xray-nexus"
for destination in "$units/xray-nexus.service" "$units/xray-nexus-agent.service" "$bin/nexus-node" "$etc/node.env";do
 if [ -e "$destination" ] || [ -L "$destination" ];then
  echo "Existing installation at $destination, no files changed" >&2
  exit 1
 fi
done
if [ -z "$prefix" ];then
 [ "$(id -u)" = 0 ] || { echo 'Run as root to install the system services' >&2; exit 1; }
 if ! id xray-nexus >/dev/null 2>&1;then
  useradd --system --user-group --no-create-home --home-dir /var/lib/xray-nexus --shell /usr/sbin/nologin xray-nexus
 fi
 getent group xray-nexus >/dev/null
fi
mkdir -p "$units" "$bin" "$etc"
chmod 0755 "$bin"
chmod 0700 "$etc"
install -m 0755 "$1" "$bin/nexus-node"
install -m 0644 "$root/deploy/systemd/xray-nexus.service" "$units/"
install -m 0644 "$root/deploy/systemd/xray-nexus-agent.service" "$units/"
cat > "$etc/node.env" <<'ENV'
# Enter the HTTPS origin of your central service before starting.
NEXUS_CENTRAL=
# Choose a single interface. Empty selects the IPv4 default route.
NEXUS_INTERFACE=
NEXUS_QUEUE_MIB=64
ENV
if [ -z "$prefix" ];then systemctl daemon-reload;fi
echo 'Staged. Configure node.env, controller.token and reporter.token before starting xray-nexus.service.'
