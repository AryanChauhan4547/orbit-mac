#!/usr/bin/env bash
set -euo pipefail

# Build a self-contained macOS .app bundle + compressed .dmg release artifact:
#   dist/ORBIT-<version>-macOS.dmg
#   dist/SHA256SUMS.txt

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
VERSION="${1:-2.5.4}"
DIST_DIR="$REPO_ROOT/dist"
STAGE_DIR="$DIST_DIR/dmg-stage"
APP_DIR="$STAGE_DIR/ORBIT.app"
DMG_NAME="ORBIT-${VERSION}-macOS.dmg"
DMG_PATH="$DIST_DIR/$DMG_NAME"

rm -rf "$STAGE_DIR" "$DMG_PATH"
mkdir -p "$APP_DIR/Contents/MacOS" "$APP_DIR/Contents/Resources/payload"

# Copy portable ORBIT payload inside ORBIT.app/Contents/Resources/payload
cp -R "$REPO_ROOT/src" "$APP_DIR/Contents/Resources/payload/"
cp -R "$REPO_ROOT/bin" "$APP_DIR/Contents/Resources/payload/"
cp -R "$REPO_ROOT/config" "$APP_DIR/Contents/Resources/payload/"
cp -R "$REPO_ROOT/launchd" "$APP_DIR/Contents/Resources/payload/"
cp -R "$REPO_ROOT/scripts" "$APP_DIR/Contents/Resources/payload/"
cp -p "$REPO_ROOT/LICENSE" "$APP_DIR/Contents/Resources/payload/LICENSE"
# Signed payload manifest: install.sh verifies it (Ed25519 + SHA-256)
# before overwriting anything. Required; fail the build without it.
cp -p "$REPO_ROOT/orbit-manifest.json" "$APP_DIR/Contents/Resources/payload/orbit-manifest.json"

# Generate Info.plist
cat > "$APP_DIR/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key>
  <string>en</string>
  <key>CFBundleExecutable</key>
  <string>ORBIT</string>
  <key>CFBundleIdentifier</key>
  <string>io.github.aryanchauhan4547.orbit</string>
  <key>CFBundleInfoDictionaryVersion</key>
  <string>6.0</string>
  <key>CFBundleName</key>
  <string>ORBIT</string>
  <key>CFBundleDisplayName</key>
  <string>ORBIT ${VERSION}</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleShortVersionString</key>
  <string>${VERSION}</string>
  <key>CFBundleVersion</key>
  <string>${VERSION}</string>
  <key>LSMinimumSystemVersion</key>
  <string>13.0</string>
  <key>NSHighResolutionCapable</key>
  <true/>
</dict>
</plist>
EOF

# Generate self-bootstrapping ORBIT.app launcher binary
cat > "$APP_DIR/Contents/MacOS/ORBIT" <<'LAUNCHER'
#!/usr/bin/env bash
set -euo pipefail

export PATH="$HOME/.local/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:${PATH:-}"

APP_CONTENTS="$(cd "$(dirname "$0")/.." && pwd)"
PAYLOAD="$APP_CONTENTS/Resources/payload"
LOG_DIR="$HOME/.local/share/sys-optimizer/logs"
mkdir -p "$LOG_DIR"
APP_LOG="$LOG_DIR/orbit-app.log"

# First-run / upgrade bootstrap: install when missing OR when the
# installed version differs from this payload (install.sh verifies
# the signed manifest first and backs up the previous install).
PAYLOAD_VERSION="__ORBIT_VERSION__"
INSTALLED_VERSION="$(cat "$HOME/.local/share/sys-optimizer/installed-version.txt" 2>/dev/null || echo none)"
if [[ ! -x "$HOME/.local/bin/orbit-ui" || ! -x "$HOME/.local/bin/sysopt" || "$INSTALLED_VERSION" != "$PAYLOAD_VERSION" ]]; then
  if command -v osascript >/dev/null 2>&1; then
    osascript -e "display notification \"Setting up ORBIT $PAYLOAD_VERSION background optimizer & web dashboard...\" with title \"ORBIT $PAYLOAD_VERSION\"" >/dev/null 2>&1 || true
  fi
  ORBIT_VERSION="$PAYLOAD_VERSION" bash "$PAYLOAD/scripts/install.sh" >> "$APP_LOG" 2>&1 || {
    if command -v osascript >/dev/null 2>&1; then
      osascript -e "display dialog \"ORBIT setup encountered an error. Check ~/.local/share/sys-optimizer/logs/orbit-app.log\" buttons {\"OK\"} default button 1 with title \"ORBIT $PAYLOAD_VERSION\"" >/dev/null 2>&1 || true
    fi
    exit 1
  }
fi

# If orbit-ui is already listening on 47821, just open the browser; otherwise start orbit-ui
if command -v lsof >/dev/null 2>&1 && lsof -iTCP:47821 -sTCP:LISTEN -n -P >/dev/null 2>&1; then
  open "http://127.0.0.1:47821/"
  exit 0
fi

exec "$HOME/.local/bin/orbit-ui" >> "$APP_LOG" 2>&1
LAUNCHER

sed -i '' "s/__ORBIT_VERSION__/${VERSION}/g" "$APP_DIR/Contents/MacOS/ORBIT" 2>/dev/null || sed -i "s/__ORBIT_VERSION__/${VERSION}/g" "$APP_DIR/Contents/MacOS/ORBIT"
chmod 755 "$APP_DIR/Contents/MacOS/ORBIT"
chmod 755 "$APP_DIR/Contents/Resources/payload/scripts/"*.sh \
          "$APP_DIR/Contents/Resources/payload/bin/"*

# Add /Applications symlink & clean README note in DMG
ln -s /Applications "$STAGE_DIR/Applications"
cat > "$STAGE_DIR/HOW TO RUN.txt" <<'TXT'
ORBIT ${VERSION} for macOS (Zero-Sudo)
===============================

1. Drag ORBIT.app to Applications (or double-click ORBIT.app directly).
2. On first launch, macOS Gatekeeper may ask to confirm an unsigned open-source app:
   Right-click ORBIT.app -> Open -> Open (only needed once).
3. ORBIT will automatically:
   - Install sysopt & orbit-ui into ~/.local/bin
   - Start the 300s background LaunchAgent (com.user.sys-optimizer)
   - Open your live ORBIT Web Dashboard at http://127.0.0.1:47821/

Prefer Terminal? Run:
  curl -fsSL https://raw.githubusercontent.com/AryanChauhan4547/orbit-mac/v${VERSION}/scripts/quick-install.sh | bash
TXT

# Ad-hoc sign ORBIT.app so Apple Silicon / macOS validates bundle integrity cleanly
if command -v codesign >/dev/null 2>&1; then
  codesign --force --deep --sign - "$APP_DIR"
fi

# Build compressed macOS DMG
hdiutil create -volname "ORBIT ${VERSION}" -srcfolder "$STAGE_DIR" -ov -format UDZO "$DMG_PATH" >/dev/null
rm -rf "$STAGE_DIR"

(cd "$DIST_DIR" && shasum -a 256 "$DMG_NAME" > SHA256SUMS.txt)
echo "BUILT_DMG=$DMG_PATH"
ls -lh "$DMG_PATH" "$DIST_DIR/SHA256SUMS.txt"
