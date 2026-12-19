# Physical Mac acceptance: exact-artifact evidence template

This worksheet records **future checks**, not proof that they were performed.
It complements `docs/ACCEPTANCE_EVIDENCE_MAP.md` and does not replace the
1,000 consecutive hosted rounds on one unchanged candidate. No release is
authorized by a completed worksheet alone. If a required check is failed,
skipped, unobservable, unsupported, or lacks evidence, mark it accordingly.

## Candidate, environment and provenance

- Candidate version and exact 40-character source commit: __________
- Immutable build/run URL and date (UTC): __________
- Installer filename, size in bytes and SHA-256: __________
- Manifest filename, SHA-256, inventory and pinned verifier revision: __________
- Production signature verification result and redacted evidence ID: __________
- Developer ID signing, applicable entitlements, notarization and Gatekeeper
  outcomes, each with tool/version, timestamp and evidence ID: __________
- Authorized, isolated Apple Silicon test account; Mac model, architecture,
  macOS version/build and UTC observation window: __________
- Baseline artifact/version/hash and matched workload, power state and OS: __________

Verify the tested, installed, measured and distributed artifacts match these
identities. Never publish signing secrets or treat a test signer as production.
Unobserved/not applicable is not a pass. Obtain permissions before accessing
a real Mac or taking action, and use disposable fixture data.

## Physical checks

For each row record UTC, expected and actual result, mode, status and an
evidence reference (screenshot, redacted log or immutable receipt). Status:
**auto-verified**, **no-op control**, **attempted/unverified**, **assisted or
approval required**, **platform restricted**, **failed**, or **unobserved**.
Record initial setup, approvals, manual interventions and their time separately
from autonomous operation.

| Check | Expected result | Observed / status / evidence |
|---|---|---|
| Artifact & installation | Signature and inventory match the exact candidate; installer and resulting files verified | __________ |
| First launch & UI | CLI and dashboard open, controls and unavailable states behave correctly; timestamped screenshots | __________ |
| Activity Monitor | Timestamped CPU, Memory, Energy, Disk and Network views of the authorized process list and Orbit process tree, including short-lived workers where observed; record gaps and redacted evidence | __________ |
| Recurring execution | Observe the same LaunchAgent heartbeat at configured cadence, including logout/login and restart followed by GUI login; manual launches do not prove scheduling | __________ |
| Sleep/wake | Distinguish sleep, wake, missed cycles, and resumed automatic operation | __________ |
| Upgrade and uninstall | Clean update and uninstall; seeded configuration/history are preserved according to policy | __________ |
| Authorized fixture action | Record eligibility, authorization, requested action, actual result, journal and before/after measurements | __________ |
| Undo and recovery | Verify independent retained copy and non-overwriting restore for supported fixture; record partial and interrupted outcomes | __________ |
| Protected/denied controls | Protected active work and uncertain or denied cases remain untouched; no silent permission escalation | __________ |
| Permissions and sandbox | Record actual permission prompts, decision, restrictions and supported plugin-sandbox exercise separately | __________ |

Moving a file into same-volume Trash is not proof of reclaimed disk space. A
quit request is not proof of process exit or memory reclaimed. A missing/stale
measurement is not zero. A rollback request is not successful rollback until
the relevant state is independently checked.

## Process-tree and performance evidence

Record raw, timestamped samples for the **complete verified Orbit process
tree**, including short-lived children and missed/failed observations. For each
process sample record phase, PID identity, UTC, CPU-time delta and elapsed time
(for one-core CPU %), RSS bytes and observation outcome. Summed RSS may count
shared memory more than once; label it accordingly. Record memory pressure,
swap, disk I/O, energy/battery and network only where actually observable,
including source, unit and measurement scope. Unsupported counters remain
unavailable. Use identical real-device workload, operating conditions and power
state with a pinned baseline, and report sample count, median, p95 and peak,
plus errors/gaps. Do not present VM import RSS, estimated footprint, or an
uncontrolled comparison as an observed Mac performance improvement.

## Seven-day evidence and coverage

Use existing bounded local observations when available, not an extra daemon.
Record per-version first/last valid UTC, actual observed and expected five-minute
intervals, idle versus matched-workload samples, median/p95/peak, and gaps due
to sleep, errors, rotation or collection. A seven-day conclusion requires at
least seven days of real observation and an explicitly evaluated coverage
policy; missing intervals are not zeros. A 200-entry log is partial coverage,
not a complete seven-day report. If bounded retention cannot support the claim,
mark it blocked. Share only redacted references, with no secrets or unrelated
user data.

## Evidence entry template

`UTC | candidate SHA/artifact digest | check | expected | observed | mode |`
`status | before/after units | journal/rollback | evidence reference | gaps`

Final score and release decisions remain separate: evidence must support each
criterion; synthetic tests, CI checks and physical checks are labeled and
never substituted for one another.
