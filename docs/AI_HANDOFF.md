v2.5.4 live on Mac Dec 19 (cycles completing; battery 53->37% active
use; Safari ~2.29 GB top RAM; dashboard.html stale Dec 10 at check).
Round-2 subtask C: 18 VM-synthetic hardware-exercise tests
(tests/test_hardware_exercise_synthetic_round2.py, 419 pass isolated),
benchmarks + docs audit in docs/PERFORMANCE_BENCHMARKS.md -- note the
-B/no-precompile cold-import finding (~32 MB run-cycle RSS installed-
like vs ~20 MB warm-cache). Rating 82/100, NOT 100/100. Blockers:
Apple signing/notarization, 7-day evaluation (~2026-12-25),
entitlements, Mac idle verdict, dashboard regeneration.
v2.5.2: fail-closed safety + signed manifest installer; see SAFETY_GAPS_REPORT in workspace. Publish only after macOS CI green. Rating 82/100 pending verified evidence.
v2.5.1: final verification done, see FINAL_VERIFICATION_REPORT in workspace; rating 82/100, blockers signing/7-day/entitlements/CI queue.
# AI HANDOFF

Read MASTER_REQUIREMENTS.md first. Rules: additive only, protected apps never auto-close, Trash+undo, cross-check gate, emergency stop PERF_PLUS_EMERGENCY_STOP=1, no fabricated metrics, goal 7-day report ~2026-12-25.
