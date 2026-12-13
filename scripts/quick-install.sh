#!/usr/bin/env bash
set -euo pipefail

# One-line remote installer for ORBIT 2.1:
#   curl -fsSL https://raw.githubusercontent.com/AryanChauhan4547/orbit-mac/main/scripts/quick-install.sh | bash

REPO_URL="${ORBIT_REPO_URL:-https://github.com/AryanChauhan4547/orbit-mac.git}"
SRC_DIR="${ORBIT_SRC_DIR:-$HOME/.local/share/orbit-mac-src}"

echo "=== ORBIT 2.1 One-Line Installer ==="
if ! command -v git >/dev/null 2>&1; then
  echo "ERROR: git is required. Install Xcode Command Line Tools with: xcode-select --install" >&2
  exit 1
fi

if [[ -d "$SRC_DIR/.git" ]]; then
  echo "Updating existing checkout at $SRC_DIR..."
  git -C "$SRC_DIR" fetch --depth 1 origin main
  git -C "$SRC_DIR" reset --hard origin/main
else
  rm -rf "$SRC_DIR"
  mkdir -p "$(dirname "$SRC_DIR")"
  echo "Cloning ORBIT 2.1 into $SRC_DIR..."
  git clone --depth 1 "$REPO_URL" "$SRC_DIR"
fi

bash "$SRC_DIR/scripts/install.sh"
