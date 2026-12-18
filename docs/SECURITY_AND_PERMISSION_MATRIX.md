# ORBIT Security & Permission Matrix

## Design Principles
1. **Zero Privilege Escalation**: Every script and module runs strictly as the unprivileged local user (the local user). `sudo` is never invoked or queued.
2. **Read-Only Default**: Inspection commands use `sqlite3` URI `mode=ro&immutable=1` and Zsh `IS_MUTATING=0`, guaranteeing zero disk, lock, `.db`, `-wal`, or `-shm` mtime changes.
3. **Zero Packet Capture & Zero External Transmission**: Network inspection reads `netstat`, `ifconfig`, `route`, `scutil`, and `ipconfig` only. Copilot operates 100% locally (`external_calls=0`).
4. **Local Server Isolation (`--serve`)**: Binds exclusively to `127.0.0.1:0`, validates `Host` against `127.0.0.1[:port]` and `localhost[:port]` (`403 Forbidden` otherwise), rejects `POST`/`PUT`/`DELETE`/`PATCH` with `405 Method Not Allowed`, refuses LaunchAgent execution, and shuts down after `600s` idle.

## Protected Class C Boundaries (`core.py:PROTECTED_PATHS` & `TCC_LAUNCHAGENT_SKIP_DIRS`)
ORBIT never deletes, mutates, or automates actions inside:
- `~/Library/Caches/ms-playwright`
- `~/.colima`, `~/Library/Caches/colima`, `~/.local/share/lima` (VM sparse disks preserved; Colima only stopped cleanly via `colima stop` when zero active wrapped commands and zero running containers)
- `~/.local/pgdata`, `~/.local/pglogs` (only rotated in-place >10 MiB preserving inode), `~/Applications/Postgres.app`
- `/Applications/Antigravity.app`, `/Applications/Grok Build.app`
- `~/Library/Logs/Antigravity`, `~/Library/Logs/Cursor` (excluded from `total_reclaimable_bytes` and cleanup)
- `~/Documents/multi-ap` (only read-only `git status --porcelain=v1` / `count-objects` / `fsmonitor` probes)
- TCC-protected directories: `~/Desktop`, `~/Documents`, `~/Downloads` (scanned only when explicitly requested via `--dupes --path`), `~/Library/Mail`, `~/Library/Messages`, `~/Library/Safari`, `~/Library/Cookies`, `~/Library/HomeKit`.

## Non-Root Security & Privacy Visibility Matrix

| Domain / Check | Non-Root Capability | Boundary / Limitation |
|---|---|---|
| SIP / Gatekeeper / Firewall | `csrutil status`, `spctl --status`, `socketfilterfw --getglobalstate` & `--getstealthmode` | Read-only status only; toggling requires root/GUI auth |
| FileVault | `fdesetup status` | Read-only status (`FileVault is Off.` reported as advisory) |
| Integrity & Baseline | SHA-256 of `~/.local/bin/{sys-auto-optimize,sysopt,orbit,docker}`, `~/.local/lib/sys_optimizer/*.py`, LaunchAgent plist, `.zshenv`/`.zshrc` | Drift checked against SQLite `security_baselines` |
| Network Sockets & Flows | `netstat -anv -p tcp/udp`, `netstat -ibn`, `ifconfig`, `scutil`, `ipconfig getsummary en0` | `pfctl -s info` & `wdutil info` require root; Wi-Fi `SSID`/`BSSID` redacted by TCC |
| Privacy & TCC | `~/.ssh` & key modes, `ssh-add -l`, dotfile `lstat` modes (never reads file contents), AirDrop/sharing prefs | `/Library/Application Support/com.apple.TCC/TCC.db` is never opened |
| Persistence | User `~/Library/LaunchAgents`, `/Library/LaunchAgents`, `/Library/LaunchDaemons`, `launchctl list` | Read-only inventory & baseline diff |

## Plugin Sandbox (`plugins.py`)
- Plugins live under `~/.local/share/sys-optimizer/plugins/<id>/`.
- Validation rejects: non-matching `id`, symlinks anywhere on plugins root / plugin dir / `manifest.json` / script entrypoint, UID mismatch, group/world-writable (`0o022`) directories or files, `realpath` escapes outside the plugin dir, and any `permission_scope` other than `READ_ONLY`.
- Declarative plugins may only `lstat` non-TCC paths or run allowlisted read-only commands (`uname`, `sw_vers`, `uptime`, `vm_stat`, `sysctl -n`, `df`, `pmset -g`, `scutil`, `ifconfig`, `netstat`, `launchctl list`).
- Script plugins execute via `/usr/bin/env -i PATH=/usr/bin:/bin python3 -B -s -I <entrypoint>` with a `3.0s` timeout, `64 KiB` stdout cap, and exception isolation.
- Plugins are NEVER executed during 300s LaunchAgent background runs.
