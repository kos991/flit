#!/bin/sh
set -eu

# Flit L1 Blackbox Gateway unified one-line installer (POSIX sh)
DEFAULT_MANIFEST_URL="https://resh.jinfei.org:9998/release.json"
MANIFEST_URL="${FLIT_MANIFEST_URL:-$DEFAULT_MANIFEST_URL}"
LOCAL_BUNDLE=""
SETUP_IFACE=""
SETUP_IP=""
CN_MIRROR=""
INSTALL_XANMOD=0

usage() {
    cat <<'EOF'
Usage: install.sh [OPTIONS]
  --manifest-url <url>           HTTPS (or LAN HTTP) release.json manifest URL
  --bundle <path>                Use a local Flit installer bundle instead of downloading
  --iface <ifname>               Override LAN interface passed to flit setup --auto
  --ip <ipv4>                    Override gateway IPv4 passed to flit setup --auto
  --cn-mirror [aliyun|ustc|tuna] Switch Debian APT sources to a China mirror (with backup)
  --install-xanmod               Install XanMod 7.x kernel from release.json and prompt reboot
  -h, --help                     Show this help message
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
        --cn-mirror)
            if [ "$#" -ge 2 ] && [ "${2#-}" = "$2" ]; then
                CN_MIRROR="$2"
                shift 2
            else
                CN_MIRROR="aliyun"
                shift 1
            fi
            ;;
        --install-xanmod)
            INSTALL_XANMOD=1
            shift 1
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
OS_CODENAME="$(. /etc/os-release && printf '%s' "${VERSION_CODENAME:-trixie}")"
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

TMP_DIR="$(mktemp -d)"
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

check_safe_url() {
    url="$1"
    case "$url" in
        https://*|http://192.168.*|http://10.*|http://172.1[6-9].*|http://172.2[0-9].*|http://172.3[0-1].*|http://127.0.0.1*) ;;
        *)
            echo "error: unsafe URL scheme or host: $url (requires https:// or LAN http://)" >&2
            exit 1
            ;;
    esac
}

verify_sha256() {
    file_path="$1"
    expected="$2"
    case "$expected" in
        *[!0-9a-fA-F]*|"")
            echo "error: invalid sha256 digest in manifest" >&2
            exit 1
            ;;
    esac
    if [ "${#expected}" -ne 64 ]; then
        echo "error: sha256 digest must be 64 hex characters" >&2
        exit 1
    fi
    actual="$(sha256sum "$file_path" | awk '{print $1}')"
    if [ "$(printf '%s' "$actual" | tr 'A-F' 'a-f')" != "$(printf '%s' "$expected" | tr 'A-F' 'a-f')" ]; then
        echo "error: SHA-256 mismatch (expected $expected, got $actual)" >&2
        exit 1
    fi
}

parse_json_path() {
    manifest_file="$1"
    dot_path="$2"
    if command -v python3 >/dev/null 2>&1; then
        python3 - "$manifest_file" "$dot_path" <<'PY'
import json, sys
cur = json.load(open(sys.argv[1], "r", encoding="utf-8"))
for key in sys.argv[2].split("."):
    if not isinstance(cur, dict) or key not in cur:
        sys.exit(1)
    cur = cur[key]
if not isinstance(cur, str) or not cur:
    sys.exit(1)
print(cur)
PY
    elif command -v jq >/dev/null 2>&1; then
        jq -er --arg p "$dot_path" 'getpath($p | split(".")) | strings | select(length > 0)' "$manifest_file"
    else
        echo "error: python3 or jq is required to parse release.json" >&2
        exit 1
    fi
}

detect_psabi_level() {
    if [ "$ARCH" != "amd64" ] || [ ! -r /proc/cpuinfo ]; then
        printf '%s' "v3"
        return 0
    fi
    flags="$(awk -F: '/^flags[ \t]*:/ {print $2; exit}' /proc/cpuinfo | tr 'A-Z' 'a-z')"
    has_all() {
        for f in "$@"; do
            case " $flags " in
                *" $f "*) ;;
                *) return 1 ;;
            esac
        done
        return 0
    }
    if has_all avx512f avx512bw avx512cd avx512dq avx512vl; then
        printf '%s' "v4"
    elif has_all avx avx2 bmi1 bmi2 f16c fma movbe xsave; then
        printf '%s' "v3"
    elif has_all cx16 lahf_lm popcnt sse4_1 sse4_2 ssse3; then
        printf '%s' "v2"
    else
        printf '%s' "v1"
    fi
}

switch_debian_mirror() {
    choice="$1"
    case "$choice" in
        aliyun) host="mirrors.aliyun.com" ;;
        ustc) host="mirrors.ustc.edu.cn" ;;
        tuna) host="mirrors.tuna.tsinghua.edu.cn" ;;
        *)
            echo "error: unknown --cn-mirror '$choice' (expected aliyun, ustc, or tuna)" >&2
            exit 2
            ;;
    esac
    if [ -f /etc/apt/sources.list.d/debian.sources ]; then
        if [ ! -f /etc/apt/sources.list.d/debian.sources.flit-bak ]; then
            cp -a /etc/apt/sources.list.d/debian.sources /etc/apt/sources.list.d/debian.sources.flit-bak
        fi
        cat > /etc/apt/sources.list.d/debian.sources <<EOF
Types: deb
URIs: https://${host}/debian
Suites: ${OS_CODENAME} ${OS_CODENAME}-updates ${OS_CODENAME}-backports
Components: main
Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg

Types: deb
URIs: https://${host}/debian-security
Suites: ${OS_CODENAME}-security
Components: main
Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg
EOF
    elif [ -f /etc/apt/sources.list ]; then
        if [ ! -f /etc/apt/sources.list.flit-bak ]; then
            cp -a /etc/apt/sources.list /etc/apt/sources.list.flit-bak
        fi
        cat > /etc/apt/sources.list <<EOF
deb https://${host}/debian ${OS_CODENAME} main
deb https://${host}/debian ${OS_CODENAME}-updates main
deb https://${host}/debian-security ${OS_CODENAME}-security main
EOF
    fi
    echo "[flit] switched Debian APT mirror to https://${host}/debian (${OS_CODENAME})"
}

ensure_apt_ready() {
    if [ -n "$CN_MIRROR" ]; then
        switch_debian_mirror "$CN_MIRROR"
        DEBIAN_FRONTEND=noninteractive apt-get update -qq
        return 0
    fi
    # Refresh only when lists are empty, with automatic China mirror fallback on Debian.
    has_lists=0
    for f in /var/lib/apt/lists/*; do
        [ -f "$f" ] || continue
        case "$(basename "$f")" in lock|partial) continue ;; esac
        has_lists=1
        break
    done
    if [ "$has_lists" -eq 0 ]; then
        if ! DEBIAN_FRONTEND=noninteractive apt-get update -qq; then
            if [ "$OS_ID" = "debian" ]; then
                echo "[flit] default APT source failed; falling back to mirrors.aliyun.com ..."
                switch_debian_mirror "aliyun"
                if ! DEBIAN_FRONTEND=noninteractive apt-get update -qq; then
                    echo "[flit] aliyun mirror failed; falling back to mirrors.ustc.edu.cn ..."
                    switch_debian_mirror "ustc"
                    DEBIAN_FRONTEND=noninteractive apt-get update -qq
                fi
            else
                exit 1
            fi
        fi
    fi
}

kernel_ok=0
KREL="$(uname -r)"
KMAJ="$(printf '%s' "$KREL" | cut -d. -f1)"
KMIN="$(printf '%s' "$KREL" | cut -d. -f2 | cut -d- -f1 | cut -d+ -f1)"
case "$KMAJ" in ''|*[!0-9]*) KMAJ=0 ;; esac
case "$KMIN" in ''|*[!0-9]*) KMIN=0 ;; esac
if [ "$KMAJ" -gt 6 ] || { [ "$KMAJ" -eq 6 ] && [ "$KMIN" -ge 12 ]; }; then
    if [ -f /sys/kernel/btf/vmlinux ]; then
        kernel_ok=1
    fi
fi

MANIFEST_FILE=""
fetch_manifest() {
    if [ -n "$MANIFEST_FILE" ] && [ -f "$MANIFEST_FILE" ]; then
        return 0
    fi
    MANIFEST_FILE="$TMP_DIR/release.json"
    echo "[flit] fetching release manifest from $MANIFEST_URL ..."
    download_file "$MANIFEST_URL" "$MANIFEST_FILE"
}

if [ "$INSTALL_XANMOD" -eq 1 ]; then
    if [ "$ARCH" != "amd64" ]; then
        echo "error: XanMod kernels are only supported on amd64" >&2
        exit 1
    fi
    fetch_manifest
    LEVEL="$(detect_psabi_level)"
    if [ "$LEVEL" = "v1" ]; then LEVEL="v2"; fi
    KKEY="addons.kernel.${ARCH}.xanmod-main-${LEVEL}"
    if ! KURL="$(parse_json_path "$MANIFEST_FILE" "${KKEY}.deb_url" 2>/dev/null)"; then
        if [ "$LEVEL" = "v4" ]; then
            LEVEL="v3"
            KKEY="addons.kernel.${ARCH}.xanmod-main-v3"
            KURL="$(parse_json_path "$MANIFEST_FILE" "${KKEY}.deb_url")" || {
                echo "error: release manifest missing ${KKEY}.deb_url" >&2
                exit 1
            }
        else
            echo "error: release manifest missing ${KKEY}.deb_url" >&2
            exit 1
        fi
    fi
    KSHA="$(parse_json_path "$MANIFEST_FILE" "${KKEY}.deb_sha256")" || {
        echo "error: release manifest missing ${KKEY}.deb_sha256" >&2
        exit 1
    }
    check_safe_url "$KURL"
    KDEB="$TMP_DIR/xanmod-${LEVEL}.deb"
    echo "[flit] downloading XanMod 7.x kernel (${LEVEL}) from mirror ..."
    download_file "$KURL" "$KDEB"
    verify_sha256 "$KDEB" "$KSHA"
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends --no-remove "$KDEB"
    echo "[flit] XanMod 7.x kernel (${LEVEL}) installed. Reboot now, then re-run:"
    echo "       curl -fsSL ${MANIFEST_URL%/*}/install.sh | bash"
    exit 0
fi

if [ "$kernel_ok" -ne 1 ]; then
    echo "error: Flit requires Linux kernel >= 6.12 with BTF (/sys/kernel/btf/vmlinux); detected: $KREL" >&2
    if [ "$ARCH" = "amd64" ]; then
        echo "       To install XanMod 7.x from the unified mirror, run:" >&2
        echo "       curl -fsSL ${MANIFEST_URL%/*}/install.sh | bash -s -- --install-xanmod" >&2
    fi
    exit 1
fi

ensure_apt_ready

BUNDLE_PATH=""
if [ -n "$LOCAL_BUNDLE" ]; then
    [ -f "$LOCAL_BUNDLE" ] || { echo "error: local bundle not found: $LOCAL_BUNDLE" >&2; exit 1; }
    BUNDLE_PATH="$LOCAL_BUNDLE"
else
    fetch_manifest
    BUNDLE_URL="$(parse_json_path "$MANIFEST_FILE" "arch.${ARCH}.bundle_url")" || {
        echo "error: release manifest missing arch.${ARCH}.bundle_url" >&2
        exit 1
    }
    check_safe_url "$BUNDLE_URL"
    BUNDLE_SHA="$(parse_json_path "$MANIFEST_FILE" "arch.${ARCH}.bundle_sha256")" || {
        echo "error: release manifest missing arch.${ARCH}.bundle_sha256" >&2
        exit 1
    }
    BUNDLE_PATH="$TMP_DIR/flit-installer-$ARCH"
    echo "[flit] downloading Flit bundle ($ARCH) ..."
    download_file "$BUNDLE_URL" "$BUNDLE_PATH"
    verify_sha256 "$BUNDLE_PATH" "$BUNDLE_SHA"
    chmod 0755 "$BUNDLE_PATH"
fi

if [ ! -x "$BUNDLE_PATH" ]; then
    chmod 0755 "$BUNDLE_PATH"
fi

set -- install --auto --manifest-url "$MANIFEST_URL"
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
