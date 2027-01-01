#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

APP_NAME="StegHide"
VERSION="1.0.0"
APP_BUNDLE="$SCRIPT_DIR/dist/${APP_NAME}.app"
DMG_PATH="$SCRIPT_DIR/dist/${APP_NAME}-${VERSION}.dmg"
STAGE_DIR="$SCRIPT_DIR/dist/dmg_stage"

if [[ ! -d "$APP_BUNDLE" ]]; then
    echo "==> App bundle missing; running ./build.sh first..."
    ./build.sh
fi

echo "==> Preparing DMG staging directory..."
rm -rf "$STAGE_DIR" "$DMG_PATH" "${DMG_PATH}.sha256"
mkdir -p "$STAGE_DIR"

cp -R "$APP_BUNDLE" "$STAGE_DIR/${APP_NAME}.app"
ln -s /Applications "$STAGE_DIR/Applications"

echo "==> Creating compressed DMG..."
hdiutil create \
    -volname "$APP_NAME" \
    -srcfolder "$STAGE_DIR" \
    -ov \
    -format UDZO \
    -imagekey zlib-level=9 \
    "$DMG_PATH"

rm -rf "$STAGE_DIR"

echo "==> Generating SHA-256 checksum..."
(cd "$SCRIPT_DIR/dist" && shasum -a 256 "$(basename "$DMG_PATH")" > "$(basename "$DMG_PATH").sha256")

echo "==> Done! DMG created at:"
echo "    $DMG_PATH"
cat "${DMG_PATH}.sha256"
