#!/bin/sh
# Xray Nexus node bootstrap installer.
#
# Enrolls this host with the central service, fetches the bundled-core node
# binary from GitHub Releases (or a local file / custom mirror) and installs
# the two hardened systemd units from deploy/systemd verbatim.
#
# Pipe usage without a checkout:
#   curl -fsSL https://raw.githubusercontent.com/zhousj6/XrayNexus/main/scripts/install.sh \
#     | sudo NEXUS_CENTRAL='https://...' NEXUS_ENROLL_KEY='ne_...' sh
#
# Checkout usage:
#   sudo ./scripts/install.sh --central https://... --key ne_...
#
# Guarantees:
#   - never modifies an existing installation: if any of the six target files
#     already exists the script exits 1 with zero files changed and never
#     touches an existing xray.service or its ports;
#   - downloads and verifies the node binary BEFORE consuming the one-shot
#     enroll key, so a failed download or digest never burns the key;
#   - the enroll key and the issued reporter/controller tokens are never
#     printed and never passed through process arguments: curl reads them
#     from a 0600 config file inside the private 0700 temp directory, which
#     is removed on exit.
set -eu
umask 077

default_repo='zhousj6/XrayNexus'

central=${NEXUS_CENTRAL:-}
enroll_key=${NEXUS_ENROLL_KEY:-}
repo=${NEXUS_REPO:-$default_repo}
version=${NEXUS_VERSION:-latest}
binary_file=${NEXUS_BINARY_FILE:-}
binary_url=${NEXUS_BINARY_URL:-}
checksums_url=${NEXUS_CHECKSUMS_URL:-}
sha256=${NEXUS_SHA256:-}
node_name=${NEXUS_NODE_NAME:-}
interface=${NEXUS_INTERFACE:-}
queue_mib=${NEXUS_QUEUE_MIB:-64}
destdir=${DESTDIR:-}
arch_override=${NEXUS_ARCH:-}
no_start=0

die() {
  printf 'install.sh: %s\n' "$*" >&2
  exit 1
}

usage_error() {
  printf 'install.sh: %s\n' "$*" >&2
  printf 'install.sh: run with --help for usage\n' >&2
  exit 2
}

log() {
  printf '==> %s\n' "$*"
}

usage() {
  cat <<'USAGE'
Usage: install.sh [OPTIONS]

Enroll this host as an Xray Nexus node and install the two systemd services
(xray-nexus.service and xray-nexus-agent.service).

Options (command line values override the matching environment variable):

  --central URL        HTTPS origin of the central service (NEXUS_CENTRAL).
                       Loopback http://127.0.0.1[:port] and http://[::1][:port]
                       are also accepted. Required. A trailing "/" is trimmed;
                       no path, query or fragment is allowed.
  --key KEY            One-shot enrollment key from the central console:
                       "ne_" followed by 43 characters of [0-9A-Za-z_-]
                       (NEXUS_ENROLL_KEY). Required.
  --repo OWNER/REPO    GitHub repository holding the release assets
                       (NEXUS_REPO, default zhousj6/XrayNexus).
  --version TAG        Release tag to install (NEXUS_VERSION, default latest).
  --binary PATH        Install an already-downloaded nexus-node Linux binary
                       instead of downloading (NEXUS_BINARY_FILE).
  --binary-url URL     Fetch the binary from a custom mirror instead of GitHub
                       releases (NEXUS_BINARY_URL). Must be https:// or a
                       loopback http:// URL.
  --checksums-url URL  SHA256SUMS file for a custom mirror download
                       (NEXUS_CHECKSUMS_URL).
  --sha256 HEX         Expected 64-character lowercase SHA-256 digest of the
                       binary; enforced when set (NEXUS_SHA256).
  --name NAME          Node display name, defaults to the system hostname
                       (NEXUS_NODE_NAME).
  --interface IFACE    Interface to meter, written to node.env; empty selects
                       the IPv4 default route (NEXUS_INTERFACE).
  --queue-mib N        Offline queue size in MiB (NEXUS_QUEUE_MIB, default 64).
  --destdir DIR        Stage under DIR instead of touching the running system:
                       skips the root/Linux/systemd checks, does not create a
                       user and never starts services (DESTDIR). NEXUS_ARCH
                       overrides the detected amd64/arm64 architecture in this
                       mode only.
  --no-start           Install files and reload systemd but do not enable the
                       services.
  -h, --help           Show this help.

Example without a checkout:

  curl -fsSL https://raw.githubusercontent.com/zhousj6/XrayNexus/main/scripts/install.sh \
    | sudo NEXUS_CENTRAL='https://central.example.com' NEXUS_ENROLL_KEY='ne_...' sh

The installer refuses to run twice: any of /etc/systemd/system/xray-nexus.service,
/etc/systemd/system/xray-nexus-agent.service, /opt/xray-nexus/nexus-node or files
inside /etc/xray-nexus already present means exit 1 with nothing changed.
From GitHub Releases the SHA256SUMS digest is always verified unless --sha256
is given explicitly.
USAGE
}

# token_valid VALUE PREFIX — 46 chars, PREFIX + 43 chars of [0-9A-Za-z_-].
token_valid() {
  tv_value=$1
  tv_prefix=$2
  [ "${#tv_value}" -eq 46 ] || return 1
  case "$tv_value" in
    "$tv_prefix"*) ;;
    *) return 1 ;;
  esac
  case "$tv_value" in
    *[!A-Za-z0-9_-]*) return 1 ;;
  esac
  return 0
}

# is_https_or_loopback URL — https anywhere, plain http only for loopback.
is_https_or_loopback() {
  case "$1" in
    https://*) return 0 ;;
    'http://127.0.0.1'|'http://127.0.0.1:'[0-9]*|'http://127.0.0.1/'*) return 0 ;;
    'http://[::1]'|'http://[::1]:'[0-9]*|'http://[::1]'/*) return 0 ;;
  esac
  return 1
}

# central_charset_ok URL — reject whitespace, control characters, quotes and
# shell metacharacters so the value is safe for node.env and curl arguments.
central_charset_ok() {
  case "$1" in
    *[[:space:]]*|*[![:print:]]*) return 1 ;;
    *\"*|*"'"*|*'\'*|*'`'*|*'$'*) return 1 ;;
    *';'*|*'&'*|*'|'*|*'<'*|*'>'*) return 1 ;;
    *'('*|*')'*|*'?'*|*'#'*|*'@'*|*','*) return 1 ;;
    *'%'*|*'*'*|*'!'*|*'='*) return 1 ;;
  esac
  return 0
}

# check_download_url URL LABEL — sanity checks for optional mirror URLs.
check_download_url() {
  case "$1" in
    *[[:space:]]*|*[![:print:]]*|*\"*|*"'"*)
      die "$2 must not contain spaces, control characters or quotes"
      ;;
  esac
  is_https_or_loopback "$1" ||
    die "$2 must be an https:// URL or a loopback http://127.0.0.1 / http://[::1] URL"
}

# is_hex64 VALUE — exactly 64 lowercase hexadecimal characters.
is_hex64() {
  case "$1" in
    *[!0-9a-f]*) return 1 ;;
  esac
  [ "${#1}" -eq 64 ] || return 1
  return 0
}

# json_string VALUE — print VALUE as the inner text of a JSON string:
# control characters stripped, backslash and double quote escaped.
json_string() {
  printf '%s' "$1" | tr -d '\000-\037\177' | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g'
}

# json_field KEY FILE — print the value of KEY from a flat JSON object as a
# single line. Handles string escapes and bare number/literal values; no jq.
json_field() {
  awk -v key="$1" '
    { buf = buf $0 "\n" }
    END {
      pat = "\"" key "\""
      n = index(buf, pat)
      if (n == 0) exit 1
      rest = substr(buf, n + length(pat))
      m = index(rest, ":")
      if (m == 0) exit 1
      rest = substr(rest, m + 1)
      sub(/^[ \t\r\n]*/, "", rest)
      c = substr(rest, 1, 1)
      if (c == "\"") {
        rest = substr(rest, 2)
        out = ""
        i = 1
        len = length(rest)
        closed = 0
        while (i <= len) {
          ch = substr(rest, i, 1)
          if (ch == "\"") { closed = 1; break }
          if (ch == "\\") {
            nxt = substr(rest, i + 1, 1)
            if (nxt == "") exit 1
            if (nxt == "\"") { out = out "\""; i += 2; continue }
            if (nxt == "\\") { out = out "\\"; i += 2; continue }
            if (nxt == "/")  { out = out "/";  i += 2; continue }
            if (nxt == "b")  { out = out "\b"; i += 2; continue }
            if (nxt == "f")  { out = out "\f"; i += 2; continue }
            if (nxt == "n")  { out = out "\n"; i += 2; continue }
            if (nxt == "r")  { out = out "\r"; i += 2; continue }
            if (nxt == "t")  { out = out "\t"; i += 2; continue }
            if (nxt == "u") {
              hex = substr(rest, i + 2, 4)
              if (length(hex) < 4) exit 1
              code = 0
              for (h = 1; h <= 4; h++) {
                d = index("0123456789abcdef", tolower(substr(hex, h, 1)))
                if (d == 0) exit 1
                code = code * 16 + d - 1
              }
              i += 6
              if (code < 128) {
                out = out sprintf("%c", code)
              } else {
                out = out "\\u" hex
              }
              continue
            }
            exit 1
          }
          out = out ch
          i++
        }
        if (!closed) exit 1
        printf "%s\n", out
        exit 0
      }
      if (c ~ /[0-9-]/) {
        out = ""
        len = length(rest)
        for (i = 1; i <= len; i++) {
          ch = substr(rest, i, 1)
          if (ch == "," || ch == "}" || ch == "]") break
          if (ch == " " || ch == "\t" || ch == "\n" || ch == "\r") break
          out = out ch
        }
        if (out == "null") out = ""
        printf "%s\n", out
        exit 0
      }
      exit 1
    }
  ' "$2"
}

# parse_enroll_response — emit reporter_token, controller_token, node_id and
# name, one per line, from the enroll response. python3 when available, else
# a pure awk reader. Values are control-character free so the four lines stay
# aligned.
parse_enroll_response() {
  if command -v python3 >/dev/null 2>&1; then
    PYTHONIOENCODING=utf-8 python3 - "$tmp/enroll-res.json" <<'PY' || return 1
import json, sys

with open(sys.argv[1], "r", encoding="utf-8") as handle:
    data = json.load(handle)
fields = []
for key in ("reporter_token", "controller_token", "node_id", "name"):
    value = data.get(key)
    if value is None:
        value = ""
    elif isinstance(value, bool):
        value = "true" if value else "false"
    elif not isinstance(value, str):
        value = str(value)
    value = "".join(ch for ch in value if ord(ch) >= 32 and ord(ch) != 127)
    fields.append(value)
sys.stdout.write("\n".join(fields) + "\n")
PY
  else
    json_field reporter_token "$tmp/enroll-res.json" || return 1
    json_field controller_token "$tmp/enroll-res.json" || return 1
    json_field node_id "$tmp/enroll-res.json" || return 1
    json_field name "$tmp/enroll-res.json" || return 1
  fi
}

# fetch URL DEST — curl download; plain-http loopback mirrors keep their
# scheme, everything else is pinned to TLS 1.2+.
fetch() {
  case "$1" in
    https://*) curl -fsSL --proto '=https' --tlsv1.2 -o "$2" "$1" ;;
    *) curl -fsSL -o "$2" "$1" ;;
  esac || die "Download failed: $1"
}

# verify_digest EXPECTED FILE — needs sha256sum or shasum in PATH.
verify_digest() {
  vd_expected=$1
  vd_file=$2
  if [ -z "$sha_tool" ]; then
    die 'SHA-256 verification requires sha256sum or shasum in PATH'
  fi
  vd_raw=$($sha_tool "$vd_file") || die "Failed to hash $vd_file"
  vd_actual=$(printf '%s\n' "$vd_raw" | awk '{ print $1 }')
  if [ "$vd_actual" != "$vd_expected" ]; then
    die "SHA-256 mismatch for $vd_file: expected $vd_expected, got $vd_actual"
  fi
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    --central) [ "$#" -ge 2 ] || usage_error "option $1 requires a value"; central=$2; shift 2 ;;
    --key) [ "$#" -ge 2 ] || usage_error "option $1 requires a value"; enroll_key=$2; shift 2 ;;
    --repo) [ "$#" -ge 2 ] || usage_error "option $1 requires a value"; repo=$2; shift 2 ;;
    --version) [ "$#" -ge 2 ] || usage_error "option $1 requires a value"; version=$2; shift 2 ;;
    --binary) [ "$#" -ge 2 ] || usage_error "option $1 requires a value"; binary_file=$2; shift 2 ;;
    --binary-url) [ "$#" -ge 2 ] || usage_error "option $1 requires a value"; binary_url=$2; shift 2 ;;
    --checksums-url) [ "$#" -ge 2 ] || usage_error "option $1 requires a value"; checksums_url=$2; shift 2 ;;
    --sha256) [ "$#" -ge 2 ] || usage_error "option $1 requires a value"; sha256=$2; shift 2 ;;
    --name) [ "$#" -ge 2 ] || usage_error "option $1 requires a value"; node_name=$2; shift 2 ;;
    --interface) [ "$#" -ge 2 ] || usage_error "option $1 requires a value"; interface=$2; shift 2 ;;
    --queue-mib) [ "$#" -ge 2 ] || usage_error "option $1 requires a value"; queue_mib=$2; shift 2 ;;
    --destdir) [ "$#" -ge 2 ] || usage_error "option $1 requires a value"; destdir=$2; shift 2 ;;
    --no-start) no_start=1; shift ;;
    --) shift; break ;;
    *) usage_error "unknown option: $1" ;;
  esac
done
[ "$#" -eq 0 ] || usage_error 'unexpected positional arguments'

# ---- validation (no side effects before this point) ------------------------

if [ -z "$central" ]; then
  die 'NEXUS_CENTRAL / --central is required (HTTPS origin of the central service)'
fi
while :; do
  case "$central" in */) central=${central%/} ;; *) break ;; esac
done
central_charset_ok "$central" ||
  die 'NEXUS_CENTRAL contains forbidden characters (whitespace, control characters, quotes or shell metacharacters)'
case "$central" in
  *://*/*) die 'NEXUS_CENTRAL must be a bare origin without a path (https://host[:port])' ;;
esac
[ "${central#*://}" != "" ] || die 'NEXUS_CENTRAL host is empty'
is_https_or_loopback "$central" ||
  die 'NEXUS_CENTRAL must be an https:// origin or loopback http://127.0.0.1[:port] / http://[::1][:port]'

if ! token_valid "$enroll_key" ne_; then
  die 'NEXUS_ENROLL_KEY must be 46 characters: "ne_" followed by 43 characters of [0-9A-Za-z_-]'
fi

if [ -z "$repo" ]; then
  die 'NEXUS_REPO / --repo must be OWNER/REPO'
fi
case "$repo" in
  *[!A-Za-z0-9._/-]*) die 'NEXUS_REPO must match OWNER/REPO with [A-Za-z0-9._-] only' ;;
esac
case "$repo" in
  */*) ;;
  *) die 'NEXUS_REPO must be OWNER/REPO' ;;
esac
case "${repo#*/}" in
  */*) die 'NEXUS_REPO must contain exactly one "/"' ;;
esac
case "$repo" in
  /*) die 'NEXUS_REPO owner part is empty' ;;
  */) die 'NEXUS_REPO repository part is empty' ;;
  */*) ;;
esac

case "$version" in
  ''|*[!A-Za-z0-9._+-]*) die 'NEXUS_VERSION must be "latest" or a tag of [A-Za-z0-9._+-]' ;;
esac

if [ -n "$binary_url" ]; then
  check_download_url "$binary_url" 'NEXUS_BINARY_URL'
fi
if [ -n "$checksums_url" ]; then
  check_download_url "$checksums_url" 'NEXUS_CHECKSUMS_URL'
fi

if [ -n "$sha256" ]; then
  is_hex64 "$sha256" || die 'NEXUS_SHA256 must be 64 lowercase hexadecimal characters'
fi

case "$queue_mib" in
  ''|*[!0-9]*) die 'NEXUS_QUEUE_MIB must be a positive integer' ;;
esac
[ "$queue_mib" -gt 0 ] 2>/dev/null || die 'NEXUS_QUEUE_MIB must be a positive integer'

case "$interface" in
  *[!A-Za-z0-9._:-]*) die 'NEXUS_INTERFACE contains characters outside [A-Za-z0-9._:-]' ;;
esac

case "$destdir" in
  ''|/*) ;;
  *) die 'DESTDIR / --destdir must be an absolute path' ;;
esac

# ---- architecture -----------------------------------------------------------

if [ -n "$arch_override" ]; then
  if [ -z "$destdir" ]; then
    die 'NEXUS_ARCH overrides the architecture only together with DESTDIR'
  fi
  case "$arch_override" in
    amd64|arm64) arch=$arch_override ;;
    *) die 'NEXUS_ARCH must be amd64 or arm64' ;;
  esac
else
  machine=$(uname -m 2>/dev/null) || machine=''
  case "$machine" in
    x86_64|amd64) arch=amd64 ;;
    aarch64|arm64) arch=arm64 ;;
    *) die "Unsupported architecture: $machine (this installer provides amd64 and arm64 builds)" ;;
  esac
fi

# ---- pre-flight (before any download and before the enroll key is used) -----

if [ -z "$destdir" ]; then
  [ "$(uname -s 2>/dev/null)" = Linux ] ||
    die 'This installer targets Linux systems; set DESTDIR for a staging dry run'
  [ "$(id -u)" = 0 ] || die 'Run as root (sudo) to install the system services'
  command -v systemctl >/dev/null 2>&1 || die 'systemctl not found: a systemd host is required'
fi
command -v curl >/dev/null 2>&1 || die 'curl is required but was not found in PATH'

units="$destdir/etc/systemd/system"
bin="$destdir/opt/xray-nexus"
etc="$destdir/etc/xray-nexus"

log 'Checking for an existing installation'
for destination in \
  "$units/xray-nexus.service" \
  "$units/xray-nexus-agent.service" \
  "$bin/nexus-node" \
  "$etc/node.env" \
  "$etc/reporter.token" \
  "$etc/controller.token"
do
  if [ -e "$destination" ] || [ -L "$destination" ]; then
    die "Existing installation at $destination, no files changed"
  fi
done

if command -v sha256sum >/dev/null 2>&1; then
  sha_tool=sha256sum
elif command -v shasum >/dev/null 2>&1; then
  sha_tool='shasum -a 256'
else
  sha_tool=''
fi

# ---- binary source and checksum policy (decided before any download) --------

asset="nexus-node-linux-$arch"
verify_mode=none
sums_url=''
if [ -n "$binary_file" ]; then
  if [ ! -f "$binary_file" ] || [ ! -r "$binary_file" ]; then
    die "NEXUS_BINARY_FILE is not a readable regular file: $binary_file"
  fi
  if [ -n "$sha256" ]; then verify_mode=given; fi
elif [ -n "$binary_url" ]; then
  bin_url=$binary_url
  if [ -n "$sha256" ]; then
    verify_mode=given
  elif [ -n "$checksums_url" ]; then
    verify_mode=sums
    sums_url=$checksums_url
  fi
else
  case "$version" in
    latest) base="https://github.com/$repo/releases/latest/download" ;;
    *) base="https://github.com/$repo/releases/download/$version" ;;
  esac
  bin_url="$base/$asset"
  if [ -n "$sha256" ]; then
    verify_mode=given
  else
    verify_mode=sums
    sums_url="$base/SHA256SUMS"
  fi
fi
if [ "$verify_mode" != none ] && [ -z "$sha_tool" ]; then
  die 'SHA-256 verification needs sha256sum or shasum in PATH'
fi

# ---- temporary workspace ----------------------------------------------------

tmp=$(mktemp -d) || die 'Failed to create a temporary directory'
trap 'rm -rf "$tmp"' EXIT INT TERM

# ---- obtain and verify the node binary (the enroll key is still unused) -----

if [ -n "$binary_file" ]; then
  log "Using local node binary: $binary_file"
  cp "$binary_file" "$tmp/nexus-node"
else
  log "Downloading node binary: $bin_url"
  fetch "$bin_url" "$tmp/nexus-node"
fi
[ -s "$tmp/nexus-node" ] || die "Node binary is empty: ${binary_file:-$bin_url}"

case "$verify_mode" in
  given)
    log 'Verifying SHA-256 digest'
    verify_digest "$sha256" "$tmp/nexus-node"
    ;;
  sums)
    log "Downloading checksums: $sums_url"
    fetch "$sums_url" "$tmp/SHA256SUMS"
    expected=$(awk -v asset="$asset" \
      '{ sub(/\r$/, ""); if ($2 == asset) { print $1; exit } }' "$tmp/SHA256SUMS")
    if [ -z "$expected" ]; then
      die "SHA256SUMS does not contain an entry for $asset"
    fi
    expected=$(printf '%s' "$expected" | tr 'A-Z' 'a-z')
    is_hex64 "$expected" || die "SHA256SUMS entry for $asset is not a 64-character hex digest"
    log 'Verifying SHA-256 digest'
    verify_digest "$expected" "$tmp/nexus-node"
    ;;
esac

# ---- enroll with the central service ---------------------------------------

log "Enrolling node at $central"
host_raw=$(hostname 2>/dev/null || uname -n)
host_s=$(json_string "$host_raw")
node_name_s=$(json_string "$node_name")

req="{\"hostname\":\"$host_s\""
if [ -n "$node_name" ]; then
  req="$req,\"name\":\"$node_name_s\""
fi
req="$req,\"arch\":\"$arch\",\"os\":\"linux\"}"
printf '%s\n' "$req" > "$tmp/enroll-req.json"

# The enroll key travels through a 0600 curl config file, never as a process
# argument that other users could read from ps output.
cat > "$tmp/curl.cfg" <<EOF
header = "Authorization: Bearer $enroll_key"
header = "Content-Type: application/json"
EOF

curl_proto=''
case "$central" in
  https://*) curl_proto='--proto =https --tlsv1.2' ;;
esac
# shellcheck disable=SC2086
status=$(curl -sS $curl_proto --connect-timeout 10 --max-time 20 \
  -K "$tmp/curl.cfg" \
  -d @"$tmp/enroll-req.json" \
  -o "$tmp/enroll-res.json" \
  -w '%{http_code}' \
  "$central/api/v2/enroll") || die "Could not reach $central/api/v2/enroll"
if [ "$status" != 200 ]; then
  server_error=$( (json_field error "$tmp/enroll-res.json" || true) | tr -d '\000-\037\177')
  if [ -n "$server_error" ]; then
    die "Enrollment failed: HTTP $status, server error: $server_error"
  fi
  die "Enrollment failed: HTTP $status"
fi

parse_enroll_response > "$tmp/enroll.fields" || die 'Could not parse the enrollment response'
{
  IFS= read -r reporter_token || reporter_token=''
  IFS= read -r controller_token || controller_token=''
  IFS= read -r node_id || node_id=''
  IFS= read -r resp_name || resp_name=''
} < "$tmp/enroll.fields"

[ -n "$node_id" ] || die 'Enrollment response is missing node_id'
token_valid "$reporter_token" nx_ || die 'Enrollment response has an invalid reporter token'
token_valid "$controller_token" nc_ || die 'Enrollment response has an invalid controller token'

node_id_show=$(printf '%s' "$node_id" | tr -d '\000-\037\177')
resp_name_show=$(printf '%s' "$resp_name" | tr -d '\000-\037\177')
resp_name_show=${resp_name_show:-$(printf '%s' "$host_raw" | tr -d '\000-\037\177')}

# ---- install ----------------------------------------------------------------

log 'Installing files'
if [ -z "$destdir" ]; then
  if ! id xray-nexus >/dev/null 2>&1; then
    log 'Creating system user xray-nexus'
    useradd --system --user-group --no-create-home --home-dir /var/lib/xray-nexus --shell /usr/sbin/nologin xray-nexus
  fi
  getent group xray-nexus >/dev/null
fi
mkdir -p "$units" "$bin" "$etc"
chmod 0755 "$units" "$bin"
chmod 0700 "$etc"
install -m 0755 "$tmp/nexus-node" "$bin/nexus-node"

cat > "$etc/node.env" <<ENV
# Written by scripts/install.sh. Loaded by both xray-nexus units.
NEXUS_CENTRAL=$central
# Choose a single interface. Empty selects the IPv4 default route.
NEXUS_INTERFACE=$interface
NEXUS_QUEUE_MIB=$queue_mib
ENV
chmod 0600 "$etc/node.env"

printf '%s\n' "$reporter_token" > "$etc/reporter.token"
printf '%s\n' "$controller_token" > "$etc/controller.token"
chmod 0600 "$etc/reporter.token" "$etc/controller.token"

# Hardened units, byte-for-byte the ones in deploy/systemd.
cat > "$units/xray-nexus.service" <<'UNIT_SUPERVISOR'
[Unit]
Description=Xray Nexus independent core supervisor
Wants=network-online.target xray-nexus-agent.service
After=network-online.target xray-nexus-agent.service
StartLimitIntervalSec=120
StartLimitBurst=5

[Service]
Type=simple
User=xray-nexus
Group=xray-nexus
UMask=0077
StateDirectory=xray-nexus
StateDirectoryMode=0700
EnvironmentFile=/etc/xray-nexus/node.env
Environment=NEXUS_STATE=/var/lib/xray-nexus
LoadCredential=controller:/etc/xray-nexus/controller.token
Environment=NEXUS_CONTROL_TOKEN_FILE=%d/controller
WorkingDirectory=/var/lib/xray-nexus
ExecStart=/opt/xray-nexus/nexus-node supervise
Restart=on-failure
RestartSec=5s
KillMode=mixed
TimeoutStopSec=35s
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
UNIT_SUPERVISOR
chmod 0644 "$units/xray-nexus.service"

cat > "$units/xray-nexus-agent.service" <<'UNIT_AGENT'
[Unit]
Description=Xray Nexus traffic and system reporting
Wants=network-online.target
After=network-online.target
PartOf=xray-nexus.service
StartLimitIntervalSec=120
StartLimitBurst=5

[Service]
Type=simple
User=xray-nexus
Group=xray-nexus
UMask=0077
StateDirectory=xray-nexus
StateDirectoryMode=0700
EnvironmentFile=/etc/xray-nexus/node.env
Environment=NEXUS_STATE=/var/lib/xray-nexus
LoadCredential=reporter:/etc/xray-nexus/reporter.token
Environment=NEXUS_NODE_TOKEN_FILE=%d/reporter
WorkingDirectory=/var/lib/xray-nexus
ExecStart=/opt/xray-nexus/nexus-node agent
Restart=on-failure
RestartSec=5s
TimeoutStopSec=15s
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
CapabilityBoundingSet=
InaccessiblePaths=-/var/lib/xray-nexus/core

[Install]
WantedBy=multi-user.target
UNIT_AGENT
chmod 0644 "$units/xray-nexus-agent.service"

# ---- systemd ----------------------------------------------------------------

if [ -z "$destdir" ]; then
  log 'Reloading systemd configuration'
  systemctl daemon-reload
  if [ "$no_start" = 1 ]; then
    echo 'Staged. Start the services with: systemctl enable --now xray-nexus.service'
  else
    log 'Enabling and starting xray-nexus.service'
    systemctl enable --now xray-nexus.service
  fi
fi

# ---- summary (no token values are ever printed) -----------------------------

echo
echo 'Xray Nexus node installation complete.'
echo "  Node name:   $resp_name_show"
echo "  Node ID:     $node_id_show"
echo "  Central:     $central"
echo "  Binary:      $bin/nexus-node"
echo "  Config dir:  $etc"
echo
if [ -n "$destdir" ]; then
  echo "Staged under DESTDIR=$destdir: no user, no systemd unit reload, nothing started."
elif [ "$no_start" = 1 ]; then
  echo 'Services staged but not enabled. Run: systemctl enable --now xray-nexus.service'
else
  echo 'Check status with:'
  echo '  systemctl status xray-nexus.service'
  echo '  systemctl status xray-nexus-agent.service'
  echo '  journalctl -u xray-nexus-agent.service -f'
fi
