#!/usr/bin/env bash
set -euo pipefail

PURGE=0
NO_LAUNCHD=0
for arg in "$@"; do
  case "$arg" in
    --purge)
      PURGE=1
      ;;
    --no-launchd)
      NO_LAUNCHD=1
      ;;
    -h|--help)
      cat <<'EOF'
ORBIT 2.1 Uninstaller for macOS

Usage: ./scripts/uninstall.sh [OPTIONS]
  --purge       Also remove ~/.local/share/sys-optimizer (history.db & backups) and ~/.config/sys-optimizer.conf
  --no-launchd  Skip launchctl bootout (useful for CI and isolated temp-HOME tests)
  -h, --help    Show this help
EOF
      exit 0
      ;;
    *)
      echo "uninstall.sh: unknown option '$arg'" >&2
      exit 2
      ;;
  esac
done

UID_NUM="$(id -u)"
PLIST_DEST="$HOME/Library/LaunchAgents/com.user.sys-optimizer.plist"

if [[ "$NO_LAUNCHD" -eq 0 ]] && command -v launchctl >/dev/null 2>&1; then
  launchctl bootout "gui/${UID_NUM}/com.user.sys-optimizer" 2>/dev/null || true
fi

rm -f "$PLIST_DEST"
rm -f "$HOME/.local/bin/sys-auto-optimize" "$HOME/.local/bin/sysopt" "$HOME/.local/bin/orbit" \
      "$HOME/.local/bin/orbit-ui" "$HOME/.local/bin/orbit-verify-gates"
rm -rf "$HOME/.local/lib/sys_optimizer" "$HOME/.local/share/orbit-ui"

if [[ "$PURGE" -eq 1 ]]; then
  rm -rf "$HOME/.local/share/sys-optimizer" "$HOME/.cache/sys-optimizer"
  rm -f "$HOME/.config/sys-optimizer.conf" "$HOME/.config/sys-optimizer.runtime" \
        "$HOME/.config/sys-optimizer.emergency-disable"
  echo "ORBIT 2.1 fully uninstalled and purged (including history.db, backups, and config)."
else
  echo "ORBIT 2.1 uninstalled. Preserved ~/.local/share/sys-optimizer (history.db & backups) and ~/.config/sys-optimizer.conf."
  echo "Re-run with --purge to remove data and config."
fi
