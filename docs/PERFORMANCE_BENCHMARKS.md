# PERFORMANCE BENCHMARKS

Baseline 2026-12-18 19:53 IST: RAM 13.5/16GB, swap 950MB, p=1, disk 340.5G free, battery 80→74% day trend, history.db 3.285MiB, modules 25 files 1,026,041B, VM tests 75/75 in 0.749s, perf_plus import 0.034s RSS +~7MB over bare Python. Mac idle CPU/RAM/battery-drain unverified (no shell). Targets: CPU<0.1%, RAM<25MB, zero bg internet, <0.5pp battery/day — verdict after 7-day data.

v2.4.0 (2026-12-18 20:10-20:20 IST): Mac cycle state files updated within ~2s window (20:10:07-09 IST), history.db 3.45MB, security_baseline 60KB, lifecycle records present. VM import perf_plus+intelligence+hardening 0.093s RSS 18.9MB; +cli 0.104s RSS 22.5MB (vs v2.3.0 perf_plus import 0.034s/+7MB — more modules loaded, not a regression claim). Tests 251 in 2.26s vs 183 in 2.26s (more coverage, same wall time). Mac idle CPU/RAM/battery still unverified (no shell); 7-day evaluation continues to ~2026-12-25. No fabricated improvement %.
