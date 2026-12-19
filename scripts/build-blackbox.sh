#!/usr/bin/env bash
set -euo pipefail

FLIT_ONLY=0
M1_AUDIT=0
for arg in "$@"; do
    case "$arg" in
        --flit-only) FLIT_ONLY=1 ;;
        --m1-audit) M1_AUDIT=1 ;;
        *) echo "unknown arg: $arg" >&2; exit 2 ;;
    esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
CARGO_HOME_DIR="${CARGO_HOME:-$HOME/.cargo}"
RUSTUP_HOME_DIR="${RUSTUP_HOME:-$HOME/.rustup}"

export RUSTFLAGS="--remap-path-prefix=${REPO_ROOT}=/s --remap-path-prefix=${CARGO_HOME_DIR}=/c --remap-path-prefix=${RUSTUP_HOME_DIR}=/r"

echo "[build-blackbox] RUSTFLAGS=$RUSTFLAGS"
cargo build --release --manifest-path "$REPO_ROOT/flit/Cargo.toml"

if [ "$FLIT_ONLY" -eq 0 ]; then
    cargo build --release --manifest-path "$REPO_ROOT/flit-core/Cargo.toml"
fi

BIN="$REPO_ROOT/flit/target/release/flit"
echo "[build-blackbox] auditing strings on $BIN"

fail=0
check_absent() {
    local label="$1"
    local pattern="$2"
    if strings "$BIN" | grep -Fq "$pattern"; then
        echo "[FAIL] leaked string ($label): $pattern" >&2
        fail=1
    else
        echo "[OK] absent ($label)"
    fi
}

check_absent "repo path" "项目工程"
check_absent "wsl mount path" "/mnt/d/"

if [ "$M1_AUDIT" -eq 0 ]; then
    check_absent "packets nft table" "table inet flit_packets"
    check_absent "quic nft table" "table inet flit_quic"
    check_absent "quic udp 443 rule" "udp dport 443"
else
    echo "[NOTE] --m1-audit: skipping raw nft literal check until M2 Task 9 removes legacy package.rs include_str! assets"
fi

exit "$fail"
