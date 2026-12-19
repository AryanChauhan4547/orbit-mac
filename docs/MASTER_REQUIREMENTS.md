# MASTER REQUIREMENTS — ORBIT S+ Directive (2026-12-18)

Status counts v2.5.4 (generated from rows): main 32 = Implemented 16, Tested 10, In Progress 4, Blocked 2; hardening 12 = Tested 5, Implemented 5, In Progress 1, Blocked 1; combined 44 = Implemented 21, Tested 15, In Progress 5, Blocked 3. Requirement numbers 1, 2, 20 absent from directive numbering (traceability note). Similarity auto-remove is Intentionally Report-Only by design.

| Requirement | Status | Evidence / note |
|---|---|---|
| 3 Unified intelligence lifecycle Observe→…→Rollback | Implemented | intelligence.py lifecycle records; report-only cycle |
| 3 Learned baselines/adaptive thresholds/predictive | Tested | learned_baseline/adaptive_threshold hard-clamped, classify_workload, predict_ram/storage/battery labelled, tests/test_adaptive_ui.py |
| 4 RAM pressure/compressed/swap/culprit severity+reason+recommendation | Implemented | ram_guard + culprit_notification |
| 4 RAM leak/growth trend detection | Implemented | ram_growth_trend, 6h history |
| 4 Never purge caches / never interrupt active work | Tested | protected list tests; no purge code |
| 5 Protected apps never auto-close (Codex/ChatGPT/Cursor/Antigravity/Muse/AI/Apple) | Tested | ProtectedAppsTest |
| 5 Idle manageable apps graceful + unsaved/child/network checks | Tested | probe_app_quit_protection: frontmost/child/download/build/agent/network/unsaved, uncertain=notify, tests/test_app_protection.py 20 |
| 6 CPU per-process/runaway detection | Implemented | runaway_cpu notify-only |
| 6 GPU/thermal monitoring | In Progress | thermal in log; GPU unavailable without sudo/powermetrics — labelled unavailable |
| 7 Battery drain anomaly + energy analysis | Implemented | battery_drain_anomaly; Orbit self-measure partial |
| 7 Charging profiles/sleep-wake/health | Tested | power.py charging profile, wake-gap defer, battery health parsers, tests/test_v25_efficiency.py |
| 8 SSD safe cache/dev-cache/log rotation/APFS free floor | Implemented | Tier-A auto-clean, cross-check gate |
| 8 Storage growth prediction/large files/SSD health | Implemented | storage_growth_prediction; SMART invoke-only report |
| 9 Exact duplicates all types/folders/KB, keep-one | Tested | SHA-256, incident regression tests |
| 9 Image visual duplicates | Implemented | dHash, always report-only; legacy opt-in cannot move files |
| 9 Video/audio/document similarity auto-remove | Blocked | similarity never sole basis per directive; report-only by design |
| 9 Duplicate incremental index | Implemented | dup_index_lookup/update bounded |
| 10 Cross-check removal gate 12 checks | Tested | v2.5 gate into storage/self_heal/resources/dev_env/backup, tests/test_gate_coverage_v25.py; identity/keep/protected/in-use/second-scan/post-check/audit; backup=Trash+undo |
| 10 Incident regression (21 files) | Tested | IncidentRegressionTest + restore verified live 19:44 IST |
| 11 Security guard all categories baseline+diff | Implemented | v2.2.2, first run removes nothing |
| 11 Confidence tiers low/medium/high/verified | Tested | v2.5 per-item enforcement in security_guard_cycle, single-hard=notify-only, tests/test_security_confidence_v25.py |
| 11 Never disable SIP/Gatekeeper/XProtect/Firewall; not full AV | Implemented | documented limits, report-only status checks |
| 12 Network latency/jitter/loss/DNS diagnostics | Implemented | parse_ping_output + DNS measure; report/safe only |
| 12 Per-app bandwidth/bottleneck attribution | In Progress | hint only; no NE entitlement |
| 13 Ultra-lightweight targets CPU<0.1% RAM<25MB zero bg net | In Progress | v2.5 cli import RSS 21.1->14.3MB VM measured; Dec 19: run-cycle 20.2MB warm-cache but ~32.0MB cold/no-pycache installed-like (-B launcher, no installer precompile -- open partial); Mac idle unverified no shell |
| 14 Self-healing watchdog/config/DB/state/circuit breaker | Implemented | intelligence self-heal checks + watchdog |
| 15 Premium UI dashboard/TUI/web, real data labels | Implemented | adaptive card, history graphs, protection/security/duplicates/undo/modules, dark/light, de-fabricated metrics, button audit; Mac screenshot unverified |
| 16 Emergency stop + per-module kill switches + dry/report modes | Implemented | PERF_PLUS_EMERGENCY_STOP + module switches |
| 17 Baseline + 7-day measured evaluation | In Progress | baseline 2026-12-18; report due ~2026-12-25 goal |
| 18 Comprehensive tests synthetic + regression + false-positive | Tested | 401 pass v2.5.4 + 18 round-2 synthetic hardware-exercise = 419 pass / 0 fail / 0 skip isolated VM (temp dirs, NOT Mac hardware); fail-closed + signed-installer critical suite; macOS CI queue fixes (concurrency, macOS CI only) |
| 19 CI + DMG + sha256; sign/notarize | Blocked | CI macOS exists; signing blocked: no Apple Developer credentials |
| 21 Progress tracking docs | Implemented | this docs set |

Implemented != verified. Independently Verified only after Mac live + 7-day data.

## Final production hardening + acceptance gate (2026-12-18 19:56 IST)
| Requirement | Status | Evidence |
|---|---|---|
| Transaction journal + interrupted recovery | Tested | hardening.journal_recover, tests |
| Isolated quarantine vault no-exec + integrity + restore | Tested | quarantine_file/restore tests |
| Permission-aware coverage report | Implemented | coverage_report, complete-claim gate |
| Supply-chain sha256 + Ed25519 signed manifest verify | Tested | verify_release, openssl-signed payload verified, tamper rejected |
| Benchmark + regression detection | Implemented | benchmark_regression, run_benchmark |
| macOS compatibility + safe fallback | Implemented | macos_compatibility, safe mode |
| Notification dedup + severity | Tested | NotificationDeduper |
| Automatic safe mode critical failure | Implemented | safe_mode + cli gate pauses auto actions |
| Install/upgrade/rollback/uninstall integrity | Tested | synthetic install/rollback/uninstall tests v2.5; macOS CI smoke |
| Independent security/architecture review | Implemented | docs/INDEPENDENT_REVIEW.md (separate pass, same agent team — not external) |
| Long-duration 7-day stability | In Progress | goal, due ~2026-12-25 |
| Signing/notarization | Blocked | no Apple Developer credentials |
