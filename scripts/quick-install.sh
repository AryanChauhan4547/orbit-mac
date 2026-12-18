#!/usr/bin/env bash
set -euo pipefail

# One-line remote installer for ORBIT (signed release only):
#   curl -fsSL https://raw.githubusercontent.com/AryanChauhan4547/orbit-mac/v2.5.4/scripts/quick-install.sh | bash
# Pins a signed release tag (never floating main) and installs only
# after install.sh verifies the Ed25519-signed payload manifest
# (per-file SHA-256) inside the checkout. Fail-closed.

ORBIT_VERSION="${ORBIT_VERSION:-2.5.4}"
REPO_URL="${ORBIT_REPO_URL:-https://github.com/AryanChauhan4547/orbit-mac.git}"
SRC_DIR="${ORBIT_SRC_DIR:-$HOME/.local/share/orbit-mac-src}"

echo "=== ORBIT $ORBIT_VERSION One-Line Installer (signed release) ==="
if ! command -v git >/dev/null 2>&1; then
  echo "ERROR: git is required. Install Xcode Command Line Tools with: xcode-select --install" >&2
  exit 1
fi

if [[ -d "$SRC_DIR/.git" ]]; then
  echo "Updating existing checkout at $SRC_DIR to signed tag v$ORBIT_VERSION..."
  git -C "$SRC_DIR" fetch --depth 1 origin "tag" "v$ORBIT_VERSION"
  git -C "$SRC_DIR" checkout -f "v$ORBIT_VERSION"
else
  if [[ -e "$SRC_DIR" && ! -f "$SRC_DIR/.orbit-src-marker" ]]; then
    echo "ERROR: $SRC_DIR exists and is not an Orbit checkout; refusing to delete." >&2; exit 1
  fi
  rm -rf "$SRC_DIR"
  mkdir -p "$(dirname "$SRC_DIR")"
  echo "Cloning ORBIT v$ORBIT_VERSION into $SRC_DIR..."
  git clone --depth 1 --branch "v$ORBIT_VERSION" "$REPO_URL" "$SRC_DIR"
  touch "$SRC_DIR/.orbit-src-marker"
fi

# install.sh verifies orbit-manifest.json (Ed25519 + SHA-256) before
# overwriting anything; a tampered tree aborts with no partial install.
ORBIT_VERSION="$ORBIT_VERSION" bash "$SRC_DIR/scripts/install.sh"
