# ORBIT Architecture (sys-auto-optimize v3.0.0)

## Overview
ORBIT (`sysopt` / `orbit`) is a local-first, stdlib-only Python (`3.9.6`) + Zsh system intelligence, observability, and guarded self-healing platform for macOS Apple Silicon (`arm64`) operating strictly in user-space (zero `sudo`, zero external network telemetry, zero external runtime dependencies).

## Entrypoints & Daemon
- **Zsh Pre-Parser & Lock Entrypoint**: `~/.local/bin/sys-auto-optimize`
  - Symlinks: `~/.local/bin/sysopt -> sys-auto-optimize` and `~/.local/bin/orbit -> sys-auto-optimize`.
  - Parses all flags before touching directories or locks, rejects unknown flags with exit code `2`, enforces `IS_MUTATING=0` vs `IS_MUTATING=1`, acquires `zsystem flock` on `~/.local/share/sys-optimizer.lock` only for mutating invocations, and launches `/usr/bin/python3 -B -s -m sys_optimizer.cli`.
- **Docker Idle Wrapper**: `~/.local/bin/docker`
  - Preserves fast-paths, tracks active wrapped `docker` PIDs + `lstart` in `~/.local/share/sys-optimizer/run/colima-active-cmds`, runs a single external-stop idle watcher, and reads `IDLE_SECONDS` in `<1ms` from `~/.config/sys-optimizer.runtime` (then `~/.config/sys-optimizer.conf`, fallback `90`).
- **Single Coordinator LaunchAgent**: `~/Library/LaunchAgents/com.user.sys-optimizer.plist`
  - `ProcessType=Background`, `LowPriorityIO=true`, `LowPriorityBackgroundIO=true`, `Nice=15`, `StartInterval=300`, `ExitTimeOut=30`, `LimitLoadToSessionType=["Aqua"]`.
  - Executes bare `sys-auto-optimize` every 300 seconds; avoids generating `dashboard.html` or running plugins on background ticks.

## Package Layout (`~/.local/lib/sys_optimizer/`)
28 Python files (`VERSION = "3.0.0"`, `SCHEMA_VERSION = 4`):
- **Core & Entry**: `__init__.py`, `__main__.py`, `core.py`, `cli.py`, `dashboard.py`
- **Telemetry & Resources**: `telemetry.py`, `resources.py`, `storage.py`, `power.py`
- **Security, Dev & Backups**: `security.py`, `dev_env.py`, `backup.py`
- **ORBIT Intelligence & Operations**: `network.py`, `apps_compat.py`, `hardware_env.py`, `incidents.py`, `timeline.py`, `predict.py`, `twin.py`, `governor.py`, `approvals.py`, `self_heal.py`, `plugins.py`, `copilot.py`, `perf_plus.py`, `intelligence.py`, `hardening.py`, `similarity.py`

## SQLite WAL Schema v4 (`~/.local/share/sys-optimizer/history.db`; v3 tables below, `migrate_db_to_v4` in core.py)
Opened in `WAL` mode with `PRAGMA wal_checkpoint(TRUNCATE)` on writer close, and `file:...?mode=ro&immutable=1` (`open_readonly_db`) for read-only commands.

- **v2 Tables**: `schema_meta`, `telemetry_samples`, `process_samples`, `mach_cpu_baseline`, `kv_cache`, `security_baselines`, `cleanup_events`, `backups`
- **v3 ORBIT Tables**:
  - `alerts`: Smart Alert Center lifecycle (`open`, `acked`, `resolved`), deduplication by `rule_id`, `900s` non-critical cooldown.
  - `incidents`: Parsed `DiagnosticReports` metadata (`epoch`, `ts_iso`, `kind`, `subject`, `path`, `summary`, `detail_json`).
  - `approvals`: Class B proposal queue (`pending`, `approved`, `rejected`, `executed`, `expired`).
  - `timeline_events`: Chronological cross-domain event log (`domain`, `kind`, `severity`, `summary`, `detail_json`).
  - `governor_state`: Active Governor profile (`id=1`), mode, reason, and overrides.
  - `effectiveness_log`: Pre/post metrics (`free_pct`, `vm_pressure`, `swap_used_bytes`, `cpu_load`, `reclaimable_bytes`, `elapsed_ms`) and `bytes_reclaimed` for executed fixes/cleanups.
  - `network_samples`: Per-run interface counters (`iface`, `rx_bytes`, `tx_bytes`, `rx_errs`, `tx_errs`, `active_flows`).
  - `twin_baselines`: Learned `p50`, `p90`, `min_val`, `max_val` envelope per metric key.

## Read-Only Guarantee
- All diagnostic CLI modes (`--status`, `--json`, `--doctor`, `--dashboard`/`--tui`, `--full-audit`, `--health`, `--performance`, `--storage`, `--battery`, `--thermal`, `--display`, `--peripherals`, `--sleep-wake`, `--network`, `--security` without `--accept-baseline`, `--privacy`, `--applications`, `--compatibility`, `--services`, `--developer`, `--docker`, `--postgres`, `--backups`, `--incidents`, `--timeline`, `--history`, `--recommend`, `--forecast`, `--profiles`, `--plugins`, `--copilot`/`--ask`, `--alerts` without `--ack`/`--resolve`, `--approvals` without `--approve`/`--reject`, `--effectiveness`, `--twin`/`--what-if`, `--serve`, plus any `--dry-run`) set `IS_MUTATING=0` in Zsh, never acquire `LOCK_FILE`, never create directories, and use `mode=ro&immutable=1` SQLite handles (zero mtime changes on `.db`, `-wal`, or `-shm`).
- `cli.py` uses lazy per-subcommand imports so hot read-only paths (`--status`, `--json`) avoid loading heavy UI/audit modules.

## 3-Tier Automation Policy (Class A / B / C)
- **Class A (Auto-Allowed)**: Read-only audits + allowlisted reversible actions (`stale_colima_artifacts`, `stale_lima_tmp`, `broken_local_bin_symlinks` quarantine, `oversized_pglogs` in-place 2 MiB tail, `orphan_process_sweep` for `chrome-headless-shell` / `wan-venv/bin/ffmpeg` with `ppid=1, etime>=1800, cpu<1%`, `gated_temp_log_cache_cleanup`). Backed by a `3/hour` circuit breaker per rule.
- **Class B (Approval-Gated)**: Queued in `approvals` (`pending`) and never auto-executed (`launchagent_reload`, `xcode_derived_data_prune`, `security_accept_baseline_proposal`, Governor profile shifts via approval). Executed only when explicitly approved via `sysopt --approvals --approve <id>`.
- **Class C (Hard-Blocked)**: Never executed and never queued (`sudo`, `csrutil`, `spctl --master-disable`, `fdesetup`, `pfctl`, destructive `rm -rf`, mutating `PROTECTED_PATHS`, reading `TCC.db` or TCC-protected user data).
