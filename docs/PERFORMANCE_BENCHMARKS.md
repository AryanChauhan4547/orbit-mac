v2.5.1 verification (2026-12-18 20:50 IST Mac): cycle state updated 15:20:56-58Z, history.db 3,469,312B, security_baseline 60,301B, lifecycle 5,199B, intelligence_state 2,031B; battery samples 53%->46% over ~51min active use; cycle interval ~306s; cli import RSS 14.3MB VM measured v2.5.0. Mac idle CPU/RAM/battery-drain/SSD/network per-app still unverified (no shell/entitlements). 7-day evaluation to ~2026-12-25.
# PERFORMANCE BENCHMARKS

Baseline 2026-12-18 19:53 IST: RAM 13.5/16GB, swap 950MB, p=1, disk 340.5G free, battery 80→74% day trend, history.db 3.285MiB, modules 25 files 1,026,041B, VM tests 75/75 in 0.749s, perf_plus import 0.034s RSS +~7MB over bare Python. Mac idle CPU/RAM/battery-drain unverified (no shell). Targets: CPU<0.1%, RAM<25MB, zero bg internet, <0.5pp battery/day — verdict after 7-day data.

v2.4.0 (2026-12-18 20:10-20:20 IST): Mac cycle state files updated within ~2s window (20:10:07-09 IST), history.db 3.45MB, security_baseline 60KB, lifecycle records present. VM import perf_plus+intelligence+hardening 0.093s RSS 18.9MB; +cli 0.104s RSS 22.5MB (vs v2.3.0 perf_plus import 0.034s/+7MB — more modules loaded, not a regression claim). Tests 251 in 2.26s vs 183 in 2.26s (more coverage, same wall time). Mac idle CPU/RAM/battery still unverified (no shell); 7-day evaluation continues to ~2026-12-25. No fabricated improvement %.

Gap-closure perf/autonomy (2026-12-18, VM synthetic, median of 7 fresh
processes; VM CPU contended so treat ms as indicative, module/RSS and
subprocess counts are exact): run-cycle import set 164 modules /
21.55MB RSS / ~173ms wall -> 142 modules / 20.59MB / ~116ms after
threading.Thread instead of concurrent.futures in build_snapshot and
lazy gzip/socket/struct (perf_plus) + lazy socket (dev_env); no
concurrent.futures/gzip/socket loaded on the cycle path. Run cycle
also skips `pmset -g assertions` (3->2 power subprocesses when
uncached), negative-caches unavailable system_profiler SPPower for
3600s (was retried every cycle; --battery/--health still force live),
and reads 2200 log lines only when the weekly summary is due
(0.05ms at the 200-line cap, 1.63ms at 10k lines, saved on ~2015 of
2016 cycles/week). Intelligence cycle at max state (46KB, 2016
storage samples) ~9-12ms VM, unchanged. Mac idle CPU/RAM/battery
still unverified (no shell); 7-day evaluation to ~2026-12-25.

Autonomy conversions (same pass): charging-profile + sleep/wake
recommendations now actually defer heavy scans (housekeeping, heavy
cleanup, Tier-A auto-clean, duplicate hashing, daily latency) when
thermal-unhealthy / low-battery / LPM / charging<80% / unknown
charging (fail-closed) / <10min post-wake / battery-drain anomaly on
battery; manual --clean and critical-disk override, kill switch
PERF_PLUS_HEAVY_DEFER=0, token defer_heavy_scans:<reason>.
Intelligence runaway-CPU/RAM-leak/battery-drain findings now actually
notify via the deduper (previously notify_fn was never passed and
only leak attempted it); still notify-only, never quit/kill.
Storage prediction <=7 days to full runs Tier-A auto-clean early
(force_due bypasses only the 6h clock; config/report/blocked gates,
budget, Trash+undo unchanged). Sleep/wake now receives the real
previous-cycle epoch (was always None/unavailable); drain samples
only recorded on battery, judged on the last 6h.
