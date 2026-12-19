#!/bin/sh
set -eu

# Publish Flit release artifacts and release.json to 192.168.0.111 (or local directory).
# Usage: scripts/publish-release.sh <version> <target-dir-or-ssh-dest> [public-base-url]

if [ "$#" -lt 2 ] || [ "$#" -gt 3 ]; then
    echo "Usage: $0 <version> <target-dir-or-user@192.168.0.111:/path> [public-base-url]" >&2
    exit 2
fi

VERSION="$1"
TARGET="$2"
PUBLIC_BASE_URL="${3:-https://resh.jinfei.org:9998}"
ARTIFACTS_DIR="${FLIT_ARTIFACTS_DIR:-dist}"

# Strip trailing slash from base URL.
PUBLIC_BASE_URL="${PUBLIC_BASE_URL%/}"

if ! command -v sha256sum >/dev/null 2>&1; then
    echo "error: sha256sum not found" >&2
    exit 1
fi

STAGE_DIR="$(mktemp -d)"
cleanup() {
    rm -rf "$STAGE_DIR"
}
trap cleanup EXIT INT TERM

PUB_DATE="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
ARCH_JSON=""
FOUND_ANY=0

for ARCH in amd64 arm64; do
    DEB_SRC="$ARTIFACTS_DIR/flit-gateway_${VERSION}_${ARCH}.deb"
    BUNDLE_SRC="$ARTIFACTS_DIR/flit-gateway-install_${VERSION}_${ARCH}"
    [ -f "$DEB_SRC" ] || continue
    [ -f "$BUNDLE_SRC" ] || continue
    FOUND_ANY=1

    DEB_NAME="flit-gateway_${VERSION}_${ARCH}.deb"
    BUNDLE_NAME="flit-gateway-install_${VERSION}_${ARCH}"
    cp -f "$DEB_SRC" "$STAGE_DIR/$DEB_NAME"
    cp -f "$BUNDLE_SRC" "$STAGE_DIR/$BUNDLE_NAME"
    DEB_SHA="$(sha256sum "$STAGE_DIR/$DEB_NAME" | awk '{print $1}')"
    BUNDLE_SHA="$(sha256sum "$STAGE_DIR/$BUNDLE_NAME" | awk '{print $1}')"

    ENTRY="$(cat <<EOF
    "$ARCH": {
      "deb_url": "$PUBLIC_BASE_URL/$VERSION/$DEB_NAME",
      "deb_sha256": "$DEB_SHA",
      "bundle_url": "$PUBLIC_BASE_URL/$VERSION/$BUNDLE_NAME",
      "bundle_sha256": "$BUNDLE_SHA"
    }
EOF
)"
    if [ -n "$ARCH_JSON" ]; then
        ARCH_JSON="$ARCH_JSON,
$ENTRY"
    else
        ARCH_JSON="$ENTRY"
    fi
done

if [ "$FOUND_ANY" -eq 0 ]; then
    echo "error: no matching artifacts found under $ARTIFACTS_DIR for version $VERSION" >&2
    echo "expected: flit-gateway_${VERSION}_{amd64,arm64}.deb and flit-gateway-install_${VERSION}_{amd64,arm64}" >&2
    exit 1
fi

cat > "$STAGE_DIR/release.json" <<EOF
{
  "version": "$VERSION",
  "published_at": "$PUB_DATE",
  "arch": {
$ARCH_JSON
  }
}
EOF

echo "[publish-release] generated release.json for $VERSION:"
cat "$STAGE_DIR/release.json"

case "$TARGET" in
    *:*)
        REMOTE_HOST="${TARGET%%:*}"
        REMOTE_PATH="${TARGET#*:}"
        REMOTE_PATH="${REMOTE_PATH%/}"
        if command -v rsync >/dev/null 2>&1; then
            ssh "$REMOTE_HOST" "mkdir -p '$REMOTE_PATH/$VERSION'"
            rsync -av --checksum "$STAGE_DIR/" "$TARGET/$VERSION/"
            ssh "$REMOTE_HOST" "cp -f '$REMOTE_PATH/$VERSION/release.json' '$REMOTE_PATH/release.json'"
        else
            ssh "$REMOTE_HOST" "mkdir -p '$REMOTE_PATH/$VERSION'"
            scp "$STAGE_DIR"/* "$REMOTE_HOST:$REMOTE_PATH/$VERSION/"
            ssh "$REMOTE_HOST" "cp -f '$REMOTE_PATH/$VERSION/release.json' '$REMOTE_PATH/release.json'"
        fi
        ;;
    *)
        TARGET_CLEAN="${TARGET%/}"
        mkdir -p "$TARGET_CLEAN/$VERSION"
        cp -f "$STAGE_DIR"/* "$TARGET_CLEAN/$VERSION/"
        cp -f "$STAGE_DIR/release.json" "$TARGET_CLEAN/release.json"
        ;;
esac

echo "[publish-release] published $VERSION to $TARGET"
