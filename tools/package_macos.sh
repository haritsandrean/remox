#!/usr/bin/env bash
set -euo pipefail

VERSION="${1:-0.1.0-rust.1}"
if ! [[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9.-]+)?$ ]]; then
  echo "Invalid version format: $VERSION" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
RUST_DIR="$REPO_ROOT"
APP_BIN="$RUST_DIR/target/release/remox"
OUT_DIR="$REPO_ROOT/build/remox-candidate/release"
STAGING_DIR="$REPO_ROOT/build/remox-candidate/dist-macos"
APP_BUNDLE="$STAGING_DIR/Remox.app"
ARCH="$(uname -m)"
DMG_PATH="$OUT_DIR/Remox-${VERSION}-macOS-${ARCH}.dmg"
SUMS_PATH="$OUT_DIR/SHA256SUMS-macOS-${ARCH}.txt"

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "package_macos.sh must be run on macOS (Darwin)." >&2
  exit 1
fi

pushd "$RUST_DIR" >/dev/null
cargo build --release -p remox-app
popd >/dev/null

if [[ ! -x "$APP_BIN" ]]; then
  echo "Release binary missing at $APP_BIN" >&2
  exit 1
fi

SMOKE_OUT="$("$APP_BIN" --smoke-test)"
if ! echo "$SMOKE_OUT" | grep -q '"status"[[:space:]]*:[[:space:]]*"PASS"'; then
  echo "Smoke test failed: $SMOKE_OUT" >&2
  exit 1
fi

rm -rf "$STAGING_DIR"
mkdir -p "$APP_BUNDLE/Contents/MacOS" "$APP_BUNDLE/Contents/Resources/licenses" "$OUT_DIR"

cp "$APP_BIN" "$APP_BUNDLE/Contents/MacOS/Remox"
chmod +x "$APP_BUNDLE/Contents/MacOS/Remox"

if [[ -f "$REPO_ROOT/crates/remox-app/assets/remox-icon.png" ]]; then
  cp "$REPO_ROOT/crates/remox-app/assets/remox-icon.png" "$APP_BUNDLE/Contents/Resources/remox-icon.png"
fi
for doc in LICENSE README.md THIRD_PARTY_NOTICES.md; do
  cp "$REPO_ROOT/$doc" "$APP_BUNDLE/Contents/Resources/$doc"
done
for font_lic in PlusJakartaSans-OFL.txt JetBrainsMono-OFL.txt; do
  cp "$REPO_ROOT/licenses/$font_lic" "$APP_BUNDLE/Contents/Resources/licenses/$font_lic"
done

cat > "$APP_BUNDLE/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key>
  <string>en</string>
  <key>CFBundleExecutable</key>
  <string>Remox</string>
  <key>CFBundleIdentifier</key>
  <string>com.remox.desktop</string>
  <key>CFBundleInfoDictionaryVersion</key>
  <string>6.0</string>
  <key>CFBundleName</key>
  <string>Remox</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleShortVersionString</key>
  <string>${VERSION}</string>
  <key>CFBundleVersion</key>
  <string>${VERSION}</string>
  <key>NSHighResolutionCapable</key>
  <true/>
</dict>
</plist>
EOF

rm -f "$DMG_PATH"
hdiutil create -volname "Remox ${VERSION}" -srcfolder "$APP_BUNDLE" -ov -format UDZO "$DMG_PATH"
(cd "$OUT_DIR" && shasum -a 256 "$(basename "$DMG_PATH")" > "$(basename "$SUMS_PATH")")

echo "macOS DMG ready: $DMG_PATH"
cat "$SUMS_PATH"
