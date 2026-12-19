# Orbit acceptance evidence map

The historical point of comparison is published v2.5.5 at
`283c8712197c07cdd33e9b7ac1e8b51c757a95d6`. **82/100 is a prior
reported rating, not an independent rating of the current candidate.**
Historical automation/manual-work estimates are coverage estimates, not
controlled speed, memory, or battery improvements. The project histories and
blank evidence worksheets are requirements/context, not verification artifacts.

## Original objectives and required proof

| # | Objective | Evidence or unresolved gate |
|---|---|---|
| 1 | Verify that Orbit really runs | Match the installed binary, launch schedule, timestamps and errors to the candidate. Historical release checks do not certify the current install. |
| 2 | S+ research and implemented techniques | Record source, applicable license, what was adopted and what was rejected. The full historical repository list was not supplied; do not invent it. |
| 3 | Measurable performance and system footprint | Compare identical workloads, power state, OS and hardware. Measure the complete process tree, idle and peaks, swap, disk I/O, battery/energy and network. VM import RSS is not Mac idle RAM. |
| 4 | Safe recurring SSD cleanup | Distinguish eligible, staged, failed and actually reclaimed space; protect user data, enforce budgets, retain undo. Same-volume Trash staging is not automatically free disk space. |
| 5 | Preserve features and user data | Back up and verify rollback. Keep config, history, compatible log layout, protected apps and existing safe controls. No silent removal. |
| 6 | Previous vs. new side-by-side | Measure before and after with the same units and workload. Higher disk free is favorable; unknown, unobserved and unchanged are distinct. |
| 7 | Repository and installable Mac artifact | One exact source SHA, signed manifest and artifact checksum; authenticate packaged bytes, installer and rollback. Production signature and real candidate asset remain separate gates. |
| 8 | Dashboard / UI | Verify local launch, actual controls, availability/freshness and Apple Silicon screenshots; no invented or stale metrics. |
| 9 | RAM pressure and safe aggressive mode | Capture memory pressure, swap trend and culprit before action. Verify the outcome instead of treating disappearance from a top list as proof of exit. |
| 10 | Protect active work | No closing active/protected AI tools, dev workloads, unsaved applications, essential services or user-protected processes. Uncertain is report-only. |
| 11 | Activity Monitor evidence | Record timestamped actual process list, separate CPU and memory captures, under authorized access. No reconstruction from the partial historical list. |
| 12 | Seven-day measured evaluation | Use actual coverage, idle vs. workload, sample count, version bands, median/p95/peak and missing time. Dec 18 baseline; evaluate on or after Dec 25 only with sufficient observations. |
| 13 | Duplicate coverage and protection | Include small files and supported accessible scopes; keep one verified byte-identical copy with identity checks. Similarity stays report-only, never auto-removal. |
| 14 | Historical Trash recovery and new regressions | Historical recovery count was reported, not repeated here. Prove safe no-overwrite recovery and honest partial outcomes with synthetic files before hardware exercise. |
| 15 | Universal cross-check | Validate scope, identity/hash, original/retained/staged paths, file in use, stop state, durable journal, post-check and rollback before calling it successful. |
| 16 | Security Guard and authorization | Low confidence records; uncertain alerts/approval; independently verified authorized cases can be contained reversibly. Confidential files are not quarantine targets. |
| 17 | Test, real workflow, and distribution | Fail on any failed/skipped/unavailable required check; verify exact signed candidate and separately actual Mac install, undo, dashboard, reboot and permissions. |

## Current evidence and blockers

- Read-only release audit verified the published v2.5.5 manifest and disk image,
  and matched all 92 image files to the tagged Git tree. That historical image
  is an ISO installer image, not evidence of a notarized native app.
- Focused synthetic tests confirm specific cleanup, recovery, installer,
  dashboard, and DNS-pause repairs. They do not prove real Mac automation.
  The unchanged full candidate suite has been rejecting the changed payload
  against the old production manifest; synthetic signing is not a substitute.
- For every autonomous action, record **problem → safe authorization → action
  → measured before/after → verification → recovery/rollback if appropriate**.
  A warning, scheduled attempt, or successful command return is not the same
  as an observed improvement. Report-only and platform/approval limits remain
  visible.
- Real Mac process-tree and battery measurements, full process list, dashboard
  screen and controls, synthetic Mac plugin/no-permission exercise, qualified
  external audit, Apple Developer ID/notarization and supported entitlement
  proof remain outstanding. Do not bypass macOS protection or obtain a
  maintainer signing key from user files.
- **1,000 consecutive complete verification rounds** apply to one exact
  final candidate; any required failure, skip, missing output, or changed
  source resets the streak to zero. Separate the staged Linux proof, hosted
  macOS coverage, physical Mac checks, and release provenance. No tag or
  release before the applicable gates. Current full acceptance **0/1,000**.

Final scoring is separate: performance 20, data protection 20, resource
efficiency 15, security/privacy 15, automation 10, stability/compatibility 10,
UI/usability 5, distribution/updates 5. Award points only from linked dated
evidence; do not round a partial score up to 100.
