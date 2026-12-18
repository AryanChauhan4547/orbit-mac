#!/usr/bin/env bash
set -euo pipefail

DRY_RUN=0
NO_LAUNCHD=0

for arg in "$@"; do
  case "$arg" in
    --dry-run)
      DRY_RUN=1
      ;;
    --no-launchd)
      NO_LAUNCHD=1
      ;;
    -h|--help)
      cat <<'EOF'
ORBIT 2.2 Installer for macOS (Zero-Sudo, Single 300s LaunchAgent)

Usage: ./scripts/install.sh [OPTIONS]
  --dry-run      Preview installation actions without writing files
  --no-launchd   Install binaries, modules, venv, config, and plist without calling launchctl
  -h, --help     Show this help
EOF
      exit 0
      ;;
    *)
      echo "install.sh: unknown option '$arg'" >&2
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
echo "ORBIT 2.2 Installer — Python $PY_VER ($PY_BIN)"

if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "[dry-run] Would create directories under $HOME/.local and $HOME/.config"
  echo "[dry-run] Would create virtualenv at $VENV_DIR"
  echo "[dry-run] Would install sys_optimizer modules -> $LOCAL_LIB"
  echo "[dry-run] Would install orbit-ui -> $UI_SHARE"
  echo "[dry-run] Would install CLI binaries -> $LOCAL_BIN (plus sysopt & orbit symlinks)"
  echo "[dry-run] Would install config -> $CONF_FILE (chmod 600, preserving existing)"
  echo "[dry-run] Would render LaunchAgent plist -> $PLIST_DEST"
  [[ "$NO_LAUNCHD" -eq 0 ]] && echo "[dry-run] Would validate plist and bootstrap com.user.sys-optimizer"
  exit 0
fi

mkdir -p "$LOCAL_BIN" "$LOCAL_LIB" "$OPT_SHARE/logs" "$OPT_SHARE/tmp" "$UI_SHARE" "$CONF_DIR" "$LA_DIR"
chmod 700 "$OPT_SHARE/logs" "$OPT_SHARE/tmp"

# Create stdlib-only virtualenv if absent
if [[ ! -x "$VENV_DIR/bin/python3" ]]; then
  "$PY_BIN" -m venv "$VENV_DIR"
fi

# Back up any existing install before overwriting (timestamped, reversible)
if [[ -d "$LOCAL_LIB" ]] && compgen -G "$LOCAL_LIB/*.py" >/dev/null; then
  BACKUP_DIR="$OPT_SHARE/backups/pre-install-$(date +%Y%m%d-%H%M%S)"
  mkdir -p "$BACKUP_DIR/lib" "$BACKUP_DIR/bin"
  cp -p "$LOCAL_LIB/"*.py "$BACKUP_DIR/lib/" 2>/dev/null || true
  cp -p "$LOCAL_BIN/sys-auto-optimize" "$BACKUP_DIR/bin/" 2>/dev/null || true
  echo "Backed up existing install -> $BACKUP_DIR"
fi

# Copy Python modules & UI
cp -p "$REPO_ROOT/src/sys_optimizer/"*.py "$LOCAL_LIB/"
cp -p "$REPO_ROOT/src/orbit_ui/server.py" "$UI_SHARE/server.py"
cp -p "$REPO_ROOT/src/orbit_ui/index.html" "$UI_SHARE/index.html"
chmod 755 "$UI_SHARE/server.py"

# Install CLI binaries & symlinks
cp -p "$REPO_ROOT/bin/sys-auto-optimize" "$LOCAL_BIN/sys-auto-optimize"
cp -p "$REPO_ROOT/bin/orbit-ui" "$LOCAL_BIN/orbit-ui"
cp -p "$REPO_ROOT/bin/orbit-verify-gates" "$LOCAL_BIN/orbit-verify-gates"
chmod 755 "$LOCAL_BIN/sys-auto-optimize" "$LOCAL_BIN/orbit-ui" "$LOCAL_BIN/orbit-verify-gates"
ln -sfn "$LOCAL_BIN/sys-auto-optimize" "$LOCAL_BIN/sysopt"
ln -sfn "$LOCAL_BIN/sys-auto-optimize" "$LOCAL_BIN/orbit"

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

if [[ "$NO_LAUNCHD" -eq 0 ]]; then
  UID_NUM="$(id -u)"
  launchctl bootout "gui/${UID_NUM}/com.user.sys-optimizer" 2>/dev/null || true
  sleep 1
  launchctl bootstrap "gui/${UID_NUM}" "$PLIST_DEST"
  echo "Bootstrapped LaunchAgent: com.user.sys-optimizer (300s interval, Nice 15)"
  launchctl bootout "gui/${UID_NUM}/com.user.sys-optimizer.watchdog" 2>/dev/null || true
  launchctl bootstrap "gui/${UID_NUM}" "$WATCHDOG_DEST" || true
  echo "Bootstrapped Watchdog LaunchAgent: com.user.sys-optimizer.watchdog (300s, alert if log silent >15 min)"
  "$LOCAL_BIN/sysopt" --daily-selftest || true
else
  echo "Skipped launchctl bootstrap (--no-launchd)."
fi

echo ""
echo "ORBIT 2.2 installation complete!"
echo "Make sure \$HOME/.local/bin is in your PATH, then try:"
echo "  orbit --status"
 echo "  sysopt --status"
echo "  sysopt --dry-run-optimize"
echo "  orbit-ui"
