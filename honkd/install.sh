#!/usr/bin/env bash
set -euo pipefail

VERSION="0.1.0-beta.7"
BASE_URL="${HONK_BASE_URL:-}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [ "$(id -u)" -ne 0 ]; then
  echo "请使用 root 权限运行 (sudo bash $0)" >&2
  exit 1
fi

ARCH_RAW="$(uname -m)"
case "$ARCH_RAW" in
  x86_64|amd64)  ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  *)
    echo "不支持的架构: $ARCH_RAW (仅支持 amd64 / arm64)" >&2
    exit 1
    ;;
esac

BIN_NAME="honkd-linux-${ARCH}"
SRC_BIN=""
TMP_DIR=""
PASSTHROUGH=()

cleanup() {
  if [ -n "${TMP_DIR:-}" ] && [ -d "$TMP_DIR" ]; then
    rm -rf "$TMP_DIR"
  fi
}
trap cleanup EXIT

while [ $# -gt 0 ]; do
  case "$1" in
    --base-url)
      BASE_URL="${2:-}"
      shift 2
      ;;
    *)
      PASSTHROUGH+=("$1")
      shift
      ;;
  esac
done

if [ -f "${SCRIPT_DIR}/${BIN_NAME}" ]; then
  SRC_BIN="${SCRIPT_DIR}/${BIN_NAME}"
elif [ -f "./${BIN_NAME}" ]; then
  SRC_BIN="./${BIN_NAME}"
elif [ -n "$BASE_URL" ]; then
  TMP_DIR="$(mktemp -d)"
  SRC_BIN="${TMP_DIR}/${BIN_NAME}"
  echo "==> 从 ${BASE_URL%/}/${BIN_NAME} 下载 ${BIN_NAME} ..."
  curl -fsSL "${BASE_URL%/}/${BIN_NAME}" -o "$SRC_BIN"
  if curl -fsSL "${BASE_URL%/}/${BIN_NAME}.sha256sum" -o "${SRC_BIN}.sha256sum" 2>/dev/null; then
    (cd "$TMP_DIR" && sha256sum -c "${BIN_NAME}.sha256sum")
  fi
else
  echo "未在当前目录找到 ${BIN_NAME}，请解压安装包后运行或指定 --base-url。" >&2
  exit 1
fi

if [ -f "${SRC_BIN}.sha256sum" ]; then
  echo "==> 校验 ${BIN_NAME} SHA256 ..."
  (cd "$(dirname "$SRC_BIN")" && sha256sum -c "$(basename "${SRC_BIN}.sha256sum")")
fi

chmod +x "$SRC_BIN"
echo "==> 启动 Go 原生安装器 (${BIN_NAME} v${VERSION})"
exec "$SRC_BIN" install --force-bin "${PASSTHROUGH[@]}"
