#!/usr/bin/env bash
set -euo pipefail

# ORBIT installer (zero-sudo). Version is parameterised to avoid drift:
#   ORBIT_VERSION=2.5.0 ./scripts/install.sh
ORBIT_VERSION="${ORBIT_VERSION:-2.5.0}"

DRY_RUN=0
NO_LAUNCHD=0
ROLLBACK=0
ROLLBACK_DIR=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run) DRY_RUN=1; shift ;;
    --no-launchd) NO_LAUNCHD=1; shift ;;
    --rollback)
      ROLLBACK=1; shift
      if [[ $# -gt 0 && "$1" != --* ]]; then ROLLBACK_DIR="$1"; shift; fi
      ;;
    -h|--help)
      cat <<EOF
ORBIT $ORBIT_VERSION Installer for macOS (Zero-Sudo, Single 300s LaunchAgent)

Usage: ./scripts/install.sh [OPTIONS]
  --dry-run          Preview installation actions without writing files
  --no-launchd       Install without calling launchctl
  --rollback [DIR]   Restore previous install from backup DIR
                     (default: ~/.local/share/sys-optimizer/backups/previous-install)
                     Verifies backup hashes first; never touches user
                     data (history.db, config, backups) or other files.
  -h, --help         Show this help

Before overwriting, an existing install is backed up with a SHA-256
manifest and the backup is hash-verified; if verification fails the
install aborts before overwriting anything. After copying, installed
files are hash-verified against the source; on mismatch the previous
install is restored automatically.
EOF
      exit 0
      ;;
    *)
      echo "install.sh: unknown option '$1'" >&2
      exit 2
      ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

LOCAL_BIN="$HOME/.local/bin"
LOCAL_LIB="$HOME/.local/lib/sys_optimizer"
OPT_SHARE="$HOME/.local/share/sys-optimizer"
UI_SHARE="$HOME/.local/share/orbit-ui"
CONF_DIR="$HOME/.config"
CONF_FILE="$CONF_DIR/sys-optimizer.conf"
LA_DIR="$HOME/Library/LaunchAgents"
PLIST_DEST="$LA_DIR/com.user.sys-optimizer.plist"
WATCHDOG_DEST="$LA_DIR/com.user.sys-optimizer.watchdog.plist"
VENV_DIR="$OPT_SHARE/venv"
BACKUPS_ROOT="$OPT_SHARE/backups"
PREVIOUS_LINK="$BACKUPS_ROOT/previous-install"

BIN_FILES=(sys-auto-optimize orbit-ui orbit-verify-gates)

sha256_file() {  # $1 = file; prints hex digest (macOS shasum / Linux sha256sum)
  if command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  elif command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    echo "ERROR: neither shasum nor sha256sum available for hash verification" >&2
    return 1
  fi
}

# Write manifest.sha256 inside $1 covering every regular file below it
# (relative paths, manifest itself excluded).
write_manifest() {
  local root="$1" f rel
  : > "$root/manifest.sha256.tmp"
  while IFS= read -r f; do
    rel="${f#"$root"/}"
    [[ "$rel" == "manifest.sha256" || "$rel" == "manifest.sha256.tmp" ]] && continue
    printf '%s  %s\n' "$(sha256_file "$f")" "$rel" >> "$root/manifest.sha256.tmp"
  done < <(find "$root" -type f | sort)  # Orbit filenames contain no newlines
  mv "$root/manifest.sha256.tmp" "$root/manifest.sha256"
}

# Verify every hash in $1/manifest.sha256. Returns non-zero on any mismatch.
verify_manifest() {
  local root="$1" hash rel actual
  [[ -f "$root/manifest.sha256" ]] || { echo "ERROR: no manifest in $root" >&2; return 1; }
  while read -r hash rel; do
    [[ -n "${hash:-}" && -n "${rel:-}" ]] || continue
    if [[ ! -f "$root/$rel" ]]; then
      echo "ERROR: backup file missing: $rel" >&2; return 1
    fi
    actual="$(sha256_file "$root/$rel")"
    if [[ "$actual" != "$hash" ]]; then
      echo "ERROR: hash mismatch for $rel (expected $hash, got $actual)" >&2
      return 1
    fi
  done < "$root/manifest.sha256"
}

# Snapshot the current Orbit install (modules, binaries, UI, plists) into
# $1. User data (history.db, config, backups) is deliberately NOT part of
# an install backup and is never restored over.
snapshot_install() {
  local dest="$1" b
  mkdir -p "$dest/lib" "$dest/bin" "$dest/ui" "$dest/launchagents"
  if [[ -d "$LOCAL_LIB" ]]; then
    cp -p "$LOCAL_LIB/"*.py "$dest/lib/" 2>/dev/null || true
  fi
  for b in "${BIN_FILES[@]}"; do
    [[ -f "$LOCAL_BIN/$b" ]] && cp -p "$LOCAL_BIN/$b" "$dest/bin/$b"
  done
  [[ -f "$UI_SHARE/server.py" ]] && cp -p "$UI_SHARE/server.py" "$dest/ui/server.py"
  [[ -f "$UI_SHARE/index.html" ]] && cp -p "$UI_SHARE/index.html" "$dest/ui/index.html"
  [[ -f "$PLIST_DEST" ]] && cp -p "$PLIST_DEST" "$dest/launchagents/com.user.sys-optimizer.plist"
  [[ -f "$WATCHDOG_DEST" ]] && cp -p "$WATCHDOG_DEST" "$dest/launchagents/com.user.sys-optimizer.watchdog.plist"
  if [[ -f "$OPT_SHARE/installed-version.txt" ]]; then
    cp -p "$OPT_SHARE/installed-version.txt" "$dest/installed-version.txt"
  fi
  write_manifest "$dest"
}

# Restore a verified snapshot from $1. Only Orbit-managed paths are
# touched; config/history/backups/other user files are preserved.
restore_snapshot() {
  local src="$1" b
  mkdir -p "$LOCAL_BIN" "$LOCAL_LIB" "$UI_SHARE" "$LA_DIR"
  rm -f "$LOCAL_LIB/"*.py
  cp -p "$src/lib/"*.py "$LOCAL_LIB/" 2>/dev/null || true
  for b in "${BIN_FILES[@]}"; do
    if [[ -f "$src/bin/$b" ]]; then
      cp -p "$src/bin/$b" "$LOCAL_BIN/$b"; chmod 755 "$LOCAL_BIN/$b"
    else
      rm -f "$LOCAL_BIN/$b"
    fi
  done
  if [[ -f "$LOCAL_BIN/sys-auto-optimize" ]]; then
    ln -sfn "$LOCAL_BIN/sys-auto-optimize" "$LOCAL_BIN/sysopt"
    ln -sfn "$LOCAL_BIN/sys-auto-optimize" "$LOCAL_BIN/orbit"
  fi
  [[ -f "$src/ui/server.py" ]] && cp -p "$src/ui/server.py" "$UI_SHARE/server.py"
  [[ -f "$src/ui/index.html" ]] && cp -p "$src/ui/index.html" "$UI_SHARE/index.html"
  if [[ -f "$src/launchagents/com.user.sys-optimizer.plist" ]]; then
    cp -p "$src/launchagents/com.user.sys-optimizer.plist" "$PLIST_DEST"
  fi
  if [[ -f "$src/launchagents/com.user.sys-optimizer.watchdog.plist" ]]; then
    cp -p "$src/launchagents/com.user.sys-optimizer.watchdog.plist" "$WATCHDOG_DEST"
  fi
  if [[ -f "$src/installed-version.txt" ]]; then
    mkdir -p "$OPT_SHARE"
    cp -p "$src/installed-version.txt" "$OPT_SHARE/installed-version.txt"
  fi
}

bootstrap_launchd() {
  [[ "$NO_LAUNCHD" -eq 1 ]] && { echo "Skipped launchctl bootstrap (--no-launchd)."; return 0; }
  command -v launchctl >/dev/null 2>&1 || { echo "launchctl not found; skipping bootstrap."; return 0; }
  local uid_num; uid_num="$(id -u)"
  launchctl bootout "gui/${uid_num}/com.user.sys-optimizer" 2>/dev/null || true
  sleep 1
  [[ -f "$PLIST_DEST" ]] && launchctl bootstrap "gui/${uid_num}" "$PLIST_DEST"
  echo "Bootstrapped LaunchAgent: com.user.sys-optimizer (300s interval, Nice 15)"
  launchctl bootout "gui/${uid_num}/com.user.sys-optimizer.watchdog" 2>/dev/null || true
  if [[ -f "$WATCHDOG_DEST" ]]; then
    launchctl bootstrap "gui/${uid_num}" "$WATCHDOG_DEST" || true
    echo "Bootstrapped Watchdog LaunchAgent: com.user.sys-optimizer.watchdog (300s, alert if log silent >15 min)"
  fi
}

# ------------------------------------------------------------------ rollback
if [[ "$ROLLBACK" -eq 1 ]]; then
  TARGET="${ROLLBACK_DIR:-$PREVIOUS_LINK}"
  # Resolve symlink for the safety check / messages.
  if [[ -L "$TARGET" ]]; then TARGET="$(cd "$TARGET" && pwd)"; fi
  case "$TARGET" in
    "$BACKUPS_ROOT"/*) ;;
    *) echo "ERROR: rollback dir must be under $BACKUPS_ROOT (got $TARGET)" >&2; exit 1 ;;
  esac
  [[ -d "$TARGET" ]] || { echo "ERROR: no previous install backup at $TARGET" >&2; exit 1; }
  echo "ORBIT $ORBIT_VERSION rollback — verifying backup hashes in $TARGET"
  verify_manifest "$TARGET" || { echo "ERROR: backup verification failed; nothing restored." >&2; exit 1; }
  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "[dry-run] Backup verified. Would restore Orbit modules/binaries/UI/plists from $TARGET"
    echo "[dry-run] User data (history.db, config, backups) would be preserved."
    exit 0
  fi
  restore_snapshot "$TARGET"
  bootstrap_launchd
  echo "Rollback complete: restored previous Orbit install from $TARGET"
  echo "User data (history.db, config, backups) was preserved."
  exit 0
fi

# ------------------------------------------------------------------ install
# Detect Python 3.9+
PY_BIN=""
if [[ -n "${ORBIT_PYTHON:-}" && -x "${ORBIT_PYTHON}" ]]; then
  PY_BIN="$ORBIT_PYTHON"
elif command -v python3 >/dev/null 2>&1; then
  PY_BIN="$(command -v python3)"
elif [[ -x /usr/bin/python3 ]]; then
  PY_BIN="/usr/bin/python3"
else
  echo "ERROR: python3 (3.9+) is required but was not found in PATH." >&2
  exit 1
fi

PY_VER="$("$PY_BIN" -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}")')"
echo "ORBIT $ORBIT_VERSION Installer — Python $PY_VER ($PY_BIN)"

if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "[dry-run] Would back up existing install to $BACKUPS_ROOT/pre-install-<timestamp> with SHA-256 manifest and verify it before overwriting"
  echo "[dry-run] Would create directories under $HOME/.local and $HOME/.config"
  echo "[dry-run] Would create virtualenv at $VENV_DIR"
  echo "[dry-run] Would install sys_optimizer modules -> $LOCAL_LIB"
  echo "[dry-run] Would install orbit-ui -> $UI_SHARE"
  echo "[dry-run] Would install CLI binaries -> $LOCAL_BIN (plus sysopt & orbit symlinks)"
  echo "[dry-run] Would hash-verify installed files against source (auto-rollback on mismatch)"
  echo "[dry-run] Would install config -> $CONF_FILE (chmod 600, preserving existing)"
  echo "[dry-run] Would render LaunchAgent plist -> $PLIST_DEST"
  [[ "$NO_LAUNCHD" -eq 0 ]] && echo "[dry-run] Would validate plist and bootstrap com.user.sys-optimizer"
  exit 0
fi

mkdir -p "$LOCAL_BIN" "$LOCAL_LIB" "$OPT_SHARE/logs" "$OPT_SHARE/tmp" "$UI_SHARE" "$CONF_DIR" "$LA_DIR" "$BACKUPS_ROOT"
chmod 700 "$OPT_SHARE/logs" "$OPT_SHARE/tmp"

# Back up + hash-verify any existing install BEFORE overwriting anything.
BACKUP_DIR=""
if [[ -d "$LOCAL_LIB" ]] && compgen -G "$LOCAL_LIB/*.py" >/dev/null; then
  BACKUP_DIR="$BACKUPS_ROOT/pre-install-$(date +%Y%m%d-%H%M%S)"
  # Avoid collision on rapid re-runs within the same second.
  [[ -e "$BACKUP_DIR" ]] && BACKUP_DIR="${BACKUP_DIR}-$$"
  snapshot_install "$BACKUP_DIR"
  if ! verify_manifest "$BACKUP_DIR"; then
    echo "ERROR: pre-install backup failed hash verification; aborting before overwriting." >&2
    exit 1
  fi
  ln -sfn "$BACKUP_DIR" "$PREVIOUS_LINK"
  echo "Backed up existing install -> $BACKUP_DIR (SHA-256 manifest verified)"
  echo "Rollback with: ./scripts/install.sh --rollback"
fi

# Create stdlib-only virtualenv if absent. Orbit needs no pip packages,
# so --without-pip is primary (smaller, and works where ensurepip is
# unavailable); fall back to a full venv if that fails.
if [[ ! -x "$VENV_DIR/bin/python3" ]]; then
  if ! "$PY_BIN" -m venv --without-pip "$VENV_DIR" 2>/dev/null; then
    rm -rf "$VENV_DIR"
    "$PY_BIN" -m venv "$VENV_DIR"
  fi
fi

# Copy Python modules & UI
cp -p "$REPO_ROOT/src/sys_optimizer/"*.py "$LOCAL_LIB/"
cp -p "$REPO_ROOT/src/orbit_ui/server.py" "$UI_SHARE/server.py"
cp -p "$REPO_ROOT/src/orbit_ui/index.html" "$UI_SHARE/index.html"
chmod 755 "$UI_SHARE/server.py"

# Install CLI binaries & symlinks
for b in "${BIN_FILES[@]}"; do
  cp -p "$REPO_ROOT/bin/$b" "$LOCAL_BIN/$b"
  chmod 755 "$LOCAL_BIN/$b"
done
ln -sfn "$LOCAL_BIN/sys-auto-optimize" "$LOCAL_BIN/sysopt"
ln -sfn "$LOCAL_BIN/sys-auto-optimize" "$LOCAL_BIN/orbit"

# Hash-verify installed files against source; auto-rollback on mismatch.
verify_installed() {
  local f base
  for f in "$REPO_ROOT/src/sys_optimizer/"*.py; do
    base="$(basename "$f")"
    [[ "$(sha256_file "$f")" == "$(sha256_file "$LOCAL_LIB/$base")" ]] || return 1
  done
  for b in "${BIN_FILES[@]}"; do
    [[ "$(sha256_file "$REPO_ROOT/bin/$b")" == "$(sha256_file "$LOCAL_BIN/$b")" ]] || return 1
  done
  [[ "$(sha256_file "$REPO_ROOT/src/orbit_ui/server.py")" == "$(sha256_file "$UI_SHARE/server.py")" ]] || return 1
  [[ "$(sha256_file "$REPO_ROOT/src/orbit_ui/index.html")" == "$(sha256_file "$UI_SHARE/index.html")" ]] || return 1
}
if ! verify_installed; then
  echo "ERROR: installed files failed hash verification against source." >&2
  if [[ -n "$BACKUP_DIR" ]]; then
    echo "Restoring previous install from $BACKUP_DIR" >&2
    restore_snapshot "$BACKUP_DIR"
  fi
  exit 1
fi
echo "Installed files hash-verified against source."
printf '%s\n' "$ORBIT_VERSION" > "$OPT_SHARE/installed-version.txt"

# Install config with strict 0600 permissions ONLY if not already present
if [[ ! -f "$CONF_FILE" ]]; then
  cp -p "$REPO_ROOT/config/sys-optimizer.conf.example" "$CONF_FILE"
  chmod 600 "$CONF_FILE"
  echo "Created default config: $CONF_FILE (0600)"
else
  chmod 600 "$CONF_FILE"
  echo "Preserved existing config: $CONF_FILE"
fi

# Render LaunchAgent plist from template
USER_NAME="${USER:-$(id -un)}"
sed -e "s|__HOME__|$HOME|g" -e "s|__USER__|$USER_NAME|g" \
  "$REPO_ROOT/launchd/com.user.sys-optimizer.plist.template" > "$PLIST_DEST"
chmod 644 "$PLIST_DEST"

sed -e "s|__HOME__|$HOME|g" -e "s|__USER__|$USER_NAME|g" \
  "$REPO_ROOT/launchd/com.user.sys-optimizer.watchdog.plist.template" > "$WATCHDOG_DEST"
chmod 644 "$WATCHDOG_DEST"

if command -v plutil >/dev/null 2>&1; then
  plutil -lint "$PLIST_DEST"
  plutil -lint "$WATCHDOG_DEST"
fi

bootstrap_launchd
if [[ "$NO_LAUNCHD" -eq 0 ]]; then
  "$LOCAL_BIN/sysopt" --daily-selftest || true
fi

echo ""
echo "ORBIT $ORBIT_VERSION installation complete!"
echo "Make sure \$HOME/.local/bin is in your PATH, then try:"
echo "  orbit --status"
echo "  sysopt --status"
echo "  sysopt --dry-run-optimize"
echo "  orbit-ui"
