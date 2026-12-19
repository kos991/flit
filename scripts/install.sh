#!/bin/sh
set -eu

# Flit L1 Blackbox Gateway one-line installer (POSIX sh)
# Default release manifest placeholder (set FLIT_MANIFEST_URL or --manifest-url)
DEFAULT_MANIFEST_URL="https://PLACEHOLDER_ALMA_RELAY/flit/release.json"
MANIFEST_URL="${FLIT_MANIFEST_URL:-$DEFAULT_MANIFEST_URL}"
LOCAL_BUNDLE=""
SETUP_IFACE=""
SETUP_IP=""

usage() {
    cat <<'EOF'
Usage: install.sh [OPTIONS]
  --manifest-url <url>   HTTPS (or LAN HTTP) release.json manifest URL
  --bundle <path>        Use a local Flit installer bundle instead of downloading
  --iface <ifname>       Override LAN interface passed to flit setup --auto
  --ip <ipv4>            Override gateway IPv4 passed to flit setup --auto
  -h, --help             Show this help message
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --manifest-url)
            [ "$#" -ge 2 ] || { echo "error: --manifest-url requires a value" >&2; exit 2; }
            MANIFEST_URL="$2"
            shift 2
            ;;
        --bundle)
            [ "$#" -ge 2 ] || { echo "error: --bundle requires a value" >&2; exit 2; }
            LOCAL_BUNDLE="$2"
            shift 2
            ;;
        --iface)
            [ "$#" -ge 2 ] || { echo "error: --iface requires a value" >&2; exit 2; }
            SETUP_IFACE="$2"
            shift 2
            ;;
        --ip)
            [ "$#" -ge 2 ] || { echo "error: --ip requires a value" >&2; exit 2; }
            SETUP_IP="$2"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "error: unknown option: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

if [ "$(id -u)" -ne 0 ]; then
    echo "error: please run as root" >&2
    exit 1
fi

if [ ! -r /etc/os-release ]; then
    echo "error: unsupported OS (missing /etc/os-release)" >&2
    exit 1
fi
OS_ID="$(. /etc/os-release && printf '%s' "${ID:-}")"
OS_LIKE="$(. /etc/os-release && printf '%s' "${ID_LIKE:-}")"
case " $OS_ID $OS_LIKE " in
    *" debian "*|*" ubuntu "*|*" armbian "*) ;;
    *)
        echo "error: Flit requires Debian, Ubuntu, or Armbian (detected: ${OS_ID:-unknown})" >&2
        exit 1
        ;;
esac

if ! command -v dpkg >/dev/null 2>&1; then
    echo "error: dpkg not found" >&2
    exit 1
fi
ARCH="$(dpkg --print-architecture)"
case "$ARCH" in
    amd64|arm64) ;;
    *)
        echo "error: unsupported architecture: $ARCH (expected amd64 or arm64)" >&2
        exit 1
        ;;
esac

if ! command -v sha256sum >/dev/null 2>&1; then
    echo "error: sha256sum not found" >&2
    exit 1
fi

TMP_DIR=""
cleanup() {
    if [ -n "$TMP_DIR" ] && [ -d "$TMP_DIR" ]; then
        rm -rf "$TMP_DIR"
    fi
}
trap cleanup EXIT INT TERM

download_file() {
    url="$1"
    dest="$2"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL --connect-timeout 15 --max-time 300 -o "$dest" "$url"
    elif command -v wget >/dev/null 2>&1; then
        wget -q -T 30 -O "$dest" "$url"
    else
        echo "error: curl or wget is required" >&2
        exit 1
    fi
}

parse_manifest_field() {
    manifest_file="$1"
    arch="$2"
    field="$3"
    if command -v python3 >/dev/null 2>&1; then
        python3 - "$manifest_file" "$arch" "$field" <<'PY'
import json, sys
data = json.load(open(sys.argv[1], "r", encoding="utf-8"))
entry = data.get("arch", {}).get(sys.argv[2], {})
val = entry.get(sys.argv[3], "")
if not isinstance(val, str) or not val:
    sys.exit(1)
print(val)
PY
    elif command -v jq >/dev/null 2>&1; then
        jq -er --arg a "$arch" --arg f "$field" '.arch[$a][$f]' "$manifest_file"
    else
        echo "error: python3 or jq is required to parse release.json" >&2
        exit 1
    fi
}

BUNDLE_PATH=""
if [ -n "$LOCAL_BUNDLE" ]; then
    [ -f "$LOCAL_BUNDLE" ] || { echo "error: local bundle not found: $LOCAL_BUNDLE" >&2; exit 1; }
    BUNDLE_PATH="$LOCAL_BUNDLE"
else
    case "$MANIFEST_URL" in
        *PLACEHOLDER_ALMA_RELAY*)
            echo "error: FLIT_MANIFEST_URL is not configured. Pass --manifest-url <url> or --bundle <path>." >&2
            exit 1
            ;;
    esac
    TMP_DIR="$(mktemp -d)"
    MANIFEST_FILE="$TMP_DIR/release.json"
    echo "[flit] fetching release manifest from $MANIFEST_URL ..."
    download_file "$MANIFEST_URL" "$MANIFEST_FILE"

    BUNDLE_URL="$(parse_manifest_field "$MANIFEST_FILE" "$ARCH" "bundle_url")" || {
        echo "error: release manifest missing arch.$ARCH.bundle_url" >&2
        exit 1
    }
    case "$BUNDLE_URL" in
        https://*|http://192.168.*|http://10.*|http://172.1[6-9].*|http://172.2[0-9].*|http://172.3[0-1].*|http://127.0.0.1*) ;;
        *)
            echo "error: unsafe bundle_url scheme or host: $BUNDLE_URL (requires https:// or LAN http://)" >&2
            exit 1
            ;;
    esac
    BUNDLE_SHA="$(parse_manifest_field "$MANIFEST_FILE" "$ARCH" "bundle_sha256")" || {
        echo "error: release manifest missing arch.$ARCH.bundle_sha256" >&2
        exit 1
    }

    case "$BUNDLE_SHA" in
        *[!0-9a-fA-F]*|"")
            echo "error: invalid bundle_sha256 in manifest" >&2
            exit 1
            ;;
    esac
    if [ "${#BUNDLE_SHA}" -ne 64 ]; then
        echo "error: bundle_sha256 must be 64 hex characters" >&2
        exit 1
    fi

    BUNDLE_PATH="$TMP_DIR/flit-installer-$ARCH"
    echo "[flit] downloading bundle ($ARCH) ..."
    download_file "$BUNDLE_URL" "$BUNDLE_PATH"

    ACTUAL_SHA="$(sha256sum "$BUNDLE_PATH" | awk '{print $1}')"
    if [ "$(printf '%s' "$ACTUAL_SHA" | tr 'A-F' 'a-f')" != "$(printf '%s' "$BUNDLE_SHA" | tr 'A-F' 'a-f')" ]; then
        echo "error: bundle SHA-256 mismatch (expected $BUNDLE_SHA, got $ACTUAL_SHA)" >&2
        exit 1
    fi
    chmod 0755 "$BUNDLE_PATH"
fi

if [ ! -x "$BUNDLE_PATH" ]; then
    chmod 0755 "$BUNDLE_PATH"
fi

set -- install --auto
if [ -n "$SETUP_IFACE" ]; then
    set -- "$@" --iface "$SETUP_IFACE"
fi
if [ -n "$SETUP_IP" ]; then
    set -- "$@" --ip "$SETUP_IP"
fi

echo "[flit] running installer ($ARCH) ..."
"$BUNDLE_PATH" "$@"

LAN_IP=""
if [ -n "$SETUP_IP" ]; then
    LAN_IP="$SETUP_IP"
elif command -v ip >/dev/null 2>&1; then
    LAN_IP="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") {print $(i+1); exit}}' || true)"
fi
if [ -z "$LAN_IP" ] && command -v hostname >/dev/null 2>&1; then
    LAN_IP="$(hostname -I 2>/dev/null | awk '{print $1}' || true)"
fi
[ -n "$LAN_IP" ] || LAN_IP="<gateway-ip>"

echo "[flit] installation complete. Open http://$LAN_IP/ to finish setup."
