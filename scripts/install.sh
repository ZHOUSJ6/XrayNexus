#!/bin/sh
# Xray Nexus node bootstrap installer.
#
# Enrolls this host with the central service, fetches the bundled-core node
# binary from GitHub Releases (or a local file / custom mirror) and installs
# the two hardened systemd units from deploy/systemd verbatim.
#
# After verifying this installer, pass a private key file to it:
#   sudo ./scripts/install.sh --central https://panel.example.org --key-file /path/to/key
#
# Guarantees:
#   - never modifies an existing installation: if any of the six target files
#     already exists the script exits 1 with zero files changed and never
#     touches an existing xray.service or its ports;
#   - downloads and verifies the node binary BEFORE consuming the one-shot
#     enroll key, so a failed download or digest never burns the key;
#   - every remote binary channel (GitHub Releases and any custom mirror) is
#     SHA-256 verified before install; a mirror given without --sha256 or
#     --checksums-url is refused before anything is downloaded;
#   - plain http:// is accepted only for numeric loopback hosts, userinfo
#     ("user@host") is rejected, loopback http is never redirected and https
#     transfers only follow https redirects; every curl call starts with -q
#     (curlrc ignored) and carries a connect and a total timeout;
#   - use --key-stdin or --key-file to keep secrets out of command lines.
#     curl reads the key from a 0600 config file inside the
#     private 0700 temp directory, which is removed on exit;
#   - target files are never written through symbolic links, pre-existing
#     directory permissions are left untouched and final files are created
#     with no-clobber writes.
set -eu
umask 077

default_repo='zhousj6/XrayNexus'

central=${NEXUS_CENTRAL:-}
enroll_key=${NEXUS_ENROLL_KEY:-}
unset NEXUS_ENROLL_KEY
key_file=''
key_stdin=0
key_from_arg=0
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
                       (NEXUS_ENROLL_KEY). Avoid: a key on the command line
                       is visible in process listings; prefer --key-file or
                       --key-stdin.
  --key-file PATH      Read the key from the first line of PATH; the file
                       should be chmod 600.
  --key-stdin          Read the key from the first stdin line. Only valid
                       when the script runs from a file: via "curl | sh"
                       stdin is the installer itself, so this combination
                       is refused by validation.
  --repo OWNER/REPO    GitHub repository holding the release assets
                       (NEXUS_REPO, default zhousj6/XrayNexus).
  --version TAG        Release tag to install (NEXUS_VERSION, default latest).
  --binary PATH        Install an already-downloaded nexus-node Linux binary
                       instead of downloading (NEXUS_BINARY_FILE).
  --binary-url URL     Fetch the binary from a custom mirror instead of GitHub
                       releases (NEXUS_BINARY_URL). Must be https:// or a
                       loopback http:// URL, and must be combined with
                       --sha256 or --checksums-url.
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

Example with a verified local script and a private (0600) key file:

  sudo sh ./install.sh --central 'https://central.example.com' --key-file /path/to/key

From GitHub Releases the SHA256SUMS digest is always verified unless --sha256
is given explicitly. A custom --binary-url mirror is only accepted together
with --sha256 or --checksums-url; without a digest source the install is
refused before anything is downloaded.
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
  origin=${1#*://}
  authority=${origin%%/*}
  case "$authority" in
    ''|*'@'*|*'\'*) return 1 ;;
  esac
  case "$1" in
    https://*) ;;
    http://*)
      case "$authority" in
        '127.0.0.1'|'[::1]') return 0 ;;
        '127.0.0.1:'*|'[::1]:'*) ;;
        *) return 1 ;;
      esac ;;
    *) return 1 ;;
  esac
  case "$authority" in
    *']') return 0 ;;
    *:*)
      port=${authority##*:}
      case "$port" in ''|*[!0-9]*|??????*) return 1 ;; esac
      [ "$port" -ge 1 ] && [ "$port" -le 65535 ] || return 1 ;;
  esac
  return 0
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
    *[[:space:]]*|*[![:print:]]*|*\"*|*"'"*|*'@'*)
      die "$2 must not contain spaces, control characters, quotes or userinfo ('@')"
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

# fetch URL DEST — curl download with -q (curlrc ignored), globoff, a
# connect and a total timeout, and a strict HTTP 200 check.
# - https:// is pinned to TLS 1.2+; --proto also pins any followed redirect
#   to https, so an https transfer can never fall back to plain http.
# - plain http:// is only reached for numeric loopback hosts; redirects are
#   never followed there (no -L), so anything but a direct 200 fails.
fetch() {
  case "$1" in
    https://*)
      fetch_status=$(curl -q -g -fsSL --proto '=https' --tlsv1.2 \
        --connect-timeout 10 --max-time 300 \
        -o "$2" -w '%{http_code}' "$1") || die "Download failed: $1"
      ;;
    *)
      fetch_status=$(curl -q -g -fsS --proto '=http' --noproxy '*' \
        --connect-timeout 10 --max-time 300 \
        -o "$2" -w '%{http_code}' "$1") || die "Download failed: $1"
      ;;
  esac
  [ "$fetch_status" = 200 ] || die "Download failed: HTTP $fetch_status for $1"
}

# A correct release checksum can still identify a retired, vulnerable build.
# The two v0.2.0-preview.1 artifacts embed an outdated Go runtime and core.
verify_digest() {
  vd_expected=$1
  vd_file=$2
  if [ -z "$sha_tool" ]; then
    die 'SHA-256 verification requires sha256sum or shasum in PATH'
  fi
  vd_raw=$($sha_tool "$vd_file") || die "Failed to hash $vd_file"
  vd_actual=$(printf '%s\n' "$vd_raw" | awk '{ print $1 }')
  case "$vd_actual" in
    6015bd8ab7c5986141ee76197dc1cf77076bb8c728442644695f43b09984397c|f96f8d5b0b1b8687caeb23a71f33089b39dc89ecf893edf5c3514ec6e2b1d68f)
      die 'Retired v0.2.0-preview.1 node binary: use a patched build. The enrollment key has not been sent.' ;;
  esac
  if [ -n "$vd_expected" ] && [ "$vd_actual" != "$vd_expected" ]; then
    die "SHA-256 mismatch for $vd_file: expected $vd_expected, got $vd_actual"
  fi
}

# check_symlink_escape ROOT PATH — die if any existing component of PATH
# between ROOT (exclusive) and PATH itself is a symbolic link, so writes to
# the target tree can never be redirected outside it.
check_symlink_escape() {
  cse_acc=$1
  cse_rest=${2#"$1"}
  cse_rest=${cse_rest#/}
  [ ! -L "$cse_acc" ] || die "Refusing a symbolic link as staging root"
  while [ -n "$cse_rest" ]; do
    cse_comp=${cse_rest%%/*}
    case "$cse_rest" in
      */*) cse_rest=${cse_rest#*/} ;;
      *) cse_rest='' ;;
    esac
    [ -n "$cse_comp" ] || continue
    cse_acc="$cse_acc/$cse_comp"
    if [ -L "$cse_acc" ]; then
      die "Refusing to write through a symbolic link: $cse_acc"
    fi
    if [ -e "$cse_acc" ]; then
      [ -d "$cse_acc" ] || die "Expected an installation directory: $cse_acc"
      if [ -z "$destdir" ]; then
        [ "$(stat -c %u "$cse_acc")" = 0 ] || die "Expected root-owned directory: $cse_acc"
        cse_mode=$(stat -c %a "$cse_acc") || die "Cannot check permissions: $cse_acc"
        [ "$((0$cse_mode & 022))" = 0 ] || die "Writable installation directory: $cse_acc"
      fi
    fi
  done
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    --central) [ "$#" -ge 2 ] || usage_error "option $1 requires a value"; central=$2; shift 2 ;;
    --key) [ "$#" -ge 2 ] || usage_error "option $1 requires a value"; enroll_key=$2; key_from_arg=1; shift 2 ;;
    --key-file) [ "$#" -ge 2 ] || usage_error "option $1 requires a value"; key_file=$2; shift 2 ;;
    --key-stdin) key_stdin=1; shift ;;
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

if [ "$key_from_arg" = 1 ] && [ -n "$key_file" ]; then
  usage_error 'use only one key source: --key or --key-file'
fi
if [ "$key_from_arg" = 1 ] && [ "$key_stdin" = 1 ]; then
  usage_error 'use only one key source: --key or --key-stdin'
fi
if [ -n "$key_file" ] && [ "$key_stdin" = 1 ]; then
  usage_error 'use only one key source: --key-file or --key-stdin'
fi
if [ "$key_from_arg" = 1 ]; then
  printf 'install.sh: warning: the enrollment key was passed as a command-line argument\n' >&2
  printf 'install.sh: warning: prefer --key-file PATH or --key-stdin so it stays out of process listings\n' >&2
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
if [ -n "$checksums_url" ] && [ -z "$binary_url" ]; then
  die 'NEXUS_CHECKSUMS_URL is only used together with NEXUS_BINARY_URL'
fi
if [ -n "$binary_file" ] && [ -n "$binary_url" ]; then
  die 'Use only one binary source: NEXUS_BINARY_FILE or NEXUS_BINARY_URL'
fi

if [ -n "$sha256" ]; then
  is_hex64 "$sha256" || die 'NEXUS_SHA256 must be 64 lowercase hexadecimal characters'
fi
# Every remote channel must have a digest source before anything is downloaded.
if [ -n "$binary_url" ] && [ -z "$sha256" ] && [ -z "$checksums_url" ]; then
  die 'NEXUS_BINARY_URL requires NEXUS_SHA256 / --sha256 or NEXUS_CHECKSUMS_URL / --checksums-url (a mirror without a digest source is never trusted)'
fi

case "$queue_mib" in
  ''|*[!0-9]*) die 'NEXUS_QUEUE_MIB must be a positive integer' ;;
esac
[ "$queue_mib" -ge 8 ] 2>/dev/null && [ "$queue_mib" -le 4096 ] 2>/dev/null || die 'NEXUS_QUEUE_MIB must be 8 to 4096'

case "$interface" in
  *[!A-Za-z0-9._:-]*) die 'NEXUS_INTERFACE contains characters outside [A-Za-z0-9._:-]' ;;
esac

case "$destdir" in
  ''|/*) ;;
  *) die 'DESTDIR / --destdir must be an absolute path' ;;
esac

# ---- enrollment key source (read early; used only after verification) ------

if [ -n "$key_file" ]; then
  [ -f "$key_file" ] || die "Key file is not a regular file: $key_file"
  [ -r "$key_file" ] || die "Key file is not readable: $key_file"
  [ ! -L "$key_file" ] || die 'Key file must not be a symbolic link'
  case "$(LC_ALL=C ls -ld "$key_file" | cut -c5-10)" in ------) ;; *) die 'Key file must be private (chmod 600)' ;; esac
  enroll_key=$(head -n 1 < "$key_file" | tr -d '\r')

elif [ "$key_stdin" = 1 ]; then
  printf 'install.sh: reading the enrollment key from stdin\n' >&2
  enroll_key=''
  IFS= read -r enroll_key || [ -n "$enroll_key" ] || die 'Could not read the enrollment key from stdin'
  enroll_key=$(printf '%s' "$enroll_key" | tr -d '\r')
fi
token_valid "$enroll_key" ne_ ||
  die 'The enrollment key must be 46 characters: "ne_" followed by 43 characters of [0-9A-Za-z_-] (--key, --key-file or --key-stdin)'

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
for destination in \
  "$units/xray-nexus.service" \
  "$units/xray-nexus-agent.service" \
  "$bin/nexus-node" \
  "$etc/node.env" \
  "$etc/reporter.token" \
  "$etc/controller.token"
do
  check_symlink_escape "$destdir" "$destination"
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
  else
    # checksums_url is guaranteed non-empty by the pre-download digest rule.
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
if [ -z "$sha_tool" ]; then
  die 'SHA-256 verification needs sha256sum or shasum in PATH'
fi

# ---- temporary workspace ----------------------------------------------------

tmp=$(mktemp -d) || die 'Failed to create a temporary directory'
trap 'rm -rf "$tmp"' EXIT
trap 'exit 1' INT TERM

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
  none)
    verify_digest '' "$tmp/nexus-node"
    ;;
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

curl_proto='--proto =http --noproxy 127.0.0.1,::1'
case "$central" in
  https://*) curl_proto='--proto =https --tlsv1.2' ;;
esac
# shellcheck disable=SC2086
status=$(curl -q -g -sS $curl_proto --connect-timeout 10 --max-time 20 \
  -K "$tmp/curl.cfg" \
  -d @"$tmp/enroll-req.json" \
  -o "$tmp/enroll-res.json" \
  -w '%{http_code}' \
  "$central/api/v2/enroll") || die "Could not reach $central/api/v2/enroll"
if [ "$status" != 200 ]; then
  die "Enrollment failed: HTTP $status"
fi
# The one-shot key has been consumed; drop it so it cannot reach later commands.
enroll_key=''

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
# Last-moment TOCTOU guards: the six targets must still be absent and no
# path component may have turned into a symbolic link since the pre-flight.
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
  check_symlink_escape "$destdir" "$destination"
done

if [ -z "$destdir" ]; then
  if ! id xray-nexus >/dev/null 2>&1; then
    log 'Creating system user xray-nexus'
    useradd --system --user-group --no-create-home --home-dir /var/lib/xray-nexus --shell /usr/sbin/nologin xray-nexus
  fi
  getent group xray-nexus >/dev/null
fi

# Only fix the mode of directories created by this run; an existing systemd
# or config directory keeps its current permissions.
made_units=0
made_bin=0
made_etc=0
[ -d "$units" ] || made_units=1
[ -d "$bin" ] || made_bin=1
[ -d "$etc" ] || made_etc=1
mkdir -p "$units" "$bin" "$etc"
if [ "$made_units" = 1 ]; then chmod 0755 "$units"; fi
if [ "$made_bin" = 1 ]; then chmod 0755 "$bin"; fi
if [ "$made_etc" = 1 ]; then chmod 0700 "$etc"; fi

# No-clobber create first, then fill: an existing or racing file on the
# target path is never silently overwritten.
( set -C; : > "$bin/nexus-node" ) || die "Refusing to overwrite $bin/nexus-node"
install -m 0755 "$tmp/nexus-node" "$bin/nexus-node"

( set -C; cat > "$etc/node.env" <<ENV
# Written by scripts/install.sh. Loaded by both xray-nexus units.
NEXUS_CENTRAL=$central
# Choose a single interface. Empty selects the IPv4 default route.
NEXUS_INTERFACE=$interface
NEXUS_QUEUE_MIB=$queue_mib
ENV
) || die 'Refusing to overwrite /etc/xray-nexus/node.env'
chmod 0600 "$etc/node.env"

( set -C; printf '%s\n' "$reporter_token" > "$etc/reporter.token" ) ||
  die 'Refusing to overwrite /etc/xray-nexus/reporter.token'
( set -C; printf '%s\n' "$controller_token" > "$etc/controller.token" ) ||
  die 'Refusing to overwrite /etc/xray-nexus/controller.token'
chmod 0600 "$etc/reporter.token" "$etc/controller.token"

# Hardened units, byte-for-byte the ones in deploy/systemd.
( set -C; cat > "$units/xray-nexus.service" <<'UNIT_SUPERVISOR'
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
) || die 'Refusing to overwrite xray-nexus.service'
chmod 0644 "$units/xray-nexus.service"

( set -C; cat > "$units/xray-nexus-agent.service" <<'UNIT_AGENT'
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
) || die 'Refusing to overwrite xray-nexus-agent.service'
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
