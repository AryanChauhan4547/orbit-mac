# Weekly evidence sources: scope and safe extension

This is a source audit and future design, not a completed Mac measurement. It
applies to the inspected `88f5403a47cb173a328d74de8558645f6c1f48e2` tree.
See `PHYSICAL_MAC_ACCEPTANCE.md` for the independent real-device worksheet.

## Existing sources

- The compatibility text log is capped at 200 nonblank lines by default.
  Weekly coverage reads at most 2,200 lines but normally receives at most 200,
  so this log alone cannot cover 2,016 five-minute bins. It has local timestamps
  and no candidate identity. Existing reports correctly call that partial.
- SQLite `telemetry_samples` stores timestamped snapshot fields with default
  retention of 30 days and 10,000 rows. This is potentially enough *capacity*
  for 2,016 distinct samples. It is not proof of seven days of automatic cycles:
  manual `--collect`, `--self-heal`, and other snapshots also populate it, and
  the rows have no build identity, explicit origin, unique cycle key, or cycle
  completion receipt. Lower configured retention or multiple rows per bin can
  leave much less coverage. A real device may have sleep, errors, changes of
  version, or missing data. There is no honest basis for retroactively adding
  identity or completion to old samples.
- `timeline_events` records free-form snapshot kind, but is separately pruned,
  has no sample foreign key or candidate identity, and cannot safely establish
  a one-to-one scheduled completion by matching an epoch. `process_samples`
  stores at most the top 15 coalitions and is not an Orbit process-tree footprint.
- The JSONL lifecycle rotates by truncating to the last half after 1 MiB and
  does not guarantee seven full days or authenticated build attribution. The
  intelligence state's 2,016 storage samples contain only time/used-space
  pairs, not a complete cycle audit. Neither is a replacement.

`tests/test_weekly_source_retention.py` exercises only generated, in-memory
SQLite data: 2,016 observations survive default pruning; a one-day window or
row-cap pressure reduces distinct timestamps. Capacity is not coverage.

## Safe extension to evaluate separately

- Add a compact, bounded, local-only **cycle evidence receipt** for new runs,
  preserving all old logs, schema and legacy readers. Record UTC, a unique cycle
  identifier, exact candidate/build identity, invocation origin (scheduled,
  manual or unknown), observation availability, and separately whether a cycle
  completed and whether each action's result was verified. A launch request,
  snapshot row, or command return is not success. Record unknown when a value
  is unobservable; do not infer it from missing or old data.
- Use transactionally persisted records with explicit errors; inspect actual
  retention limits before evaluating coverage. Bound disk, retention and report
  work without an additional daemon. Protect data access and exclude user
  content, credentials and unnecessary paths. A local receipt is operational
  evidence, not a cryptographic attestation of an uncompromised host.
- Count distinct UTC five-minute bins only within the requested window; keep
  duplicates, conflicting origins, clock rollback, upgrades, long stalls,
  sleep/wake, missing bins, failed commits and corrupt/unavailable storage
  visible. An observed bin is not five minutes of measured continuous uptime.
  Attribute a version only where observed identity supports it. Coverage,
  actual sample span, and measured benefit are three different things.
- Build a separate offline fixture for full/partial intervals; repeated and
  conflicting rows; explicit manual/unknown origin; two builds; sleep gaps;
  out-of-order or future timestamps; clock rollback; disk-full/rollback; and
  retention shorter than seven days. Assert that no scenario fabricates a full
  week, release identity, process-tree metric or improvement. Test migration
  and compatibility with old logs. An actual report still needs authorized,
  matching physical Mac observations and the independent release gates.

## Acceptance examples for a future receipt reader

These are requirements for new code, **not claims about a collector today**.
Each fixture uses disposable records only. Define one UTC window with 2,016
five-minute bins and one expected physical evidence context: candidate and
manifest identity, device/installation identity, and observation-session ID.
Independent hosted CI run IDs remain separate from this physical context. A
seven-day claim also needs an observed start boundary at or before the window;
2,016 isolated points alone do not prove seven days of continuous operation.

| Offline case | Expected future-reader outcome |
|---|---|
| One committed, eligible scheduled receipt per bin for the exact context; explicitly recorded window boundaries | 2,016 eligible bins, subject to physical provenance review; no automatic claim of performance improvement or continuous uptime |
| 24 bins absent due to synthetic sleep/offline gap | 1,992 eligible bins, partial; the missing periods and battery/CPU metrics remain unknown, not zero |
| An arbitrary number of manual/unknown-origin records in an otherwise empty window | Zero eligible scheduled bins; label origin as unverified, not launchd |
| Manual duplicate in each of 2,016 already occupied bins | At most 2,016 bins; preserve duplicate/other-origin diagnostics rather than inflating coverage |
| First 1,008 bins for build A, remaining 1,008 for build B | Build A has 1,008 eligible bins; do not stitch build B into A's report |
| Same build split between two devices or two observation sessions | Each distinct context is partial; never stitch independent runs merely because hashes match |
| Same cycle ID repeated with identical receipt, then with conflicting build/origin/outcome | Identical duplicates count at most once; conflicting identity or outcome is excluded pending verification, not selected arbitrarily |
| Claimed launchd environment variable without independently observed job evidence | `origin_claimed` only; no verified scheduled-operation assertion |
| Snapshot persisted but cycle fails later; or DB commit/readback fails | Snapshot remains an observation where available; cycle completion/persistence stays unverified |
| Out-of-order/future timestamps, wall-clock rollback, reboot or unknown monotonic epoch | Report uncertainty and gaps; do not order separate monotonic epochs as though they share a clock |
| Retention limit, corrupt record, duplicate-ID flood, exhausted budget or I/O failure | Mark coverage incomplete/unavailable with a reason; never silently truncate and then assert full coverage |
| Unavailable CPU, RAM, energy or action verification | Preserve unknown per metric; eligible bins do not prove full process-tree coverage or any measurable benefit |

Record claimed versus verified scheduler origin separately. The current
`is_launched_by_launchd()` reads an environment variable, which is not itself
independent OS verification. The current writer's close path can suppress
SQLite commit errors; any new persistence claim needs a verified transaction
outcome and independent readback, without weakening normal fail-closed safety.
No fixture can substitute for actual LaunchAgent, physical-Mac or user-approved
permission testing.

### Expired Orbit cache records

A new `kv_prune:N` action is a count of expired rows in Orbit's own SQLite cache,
not reclaimed memory, SSD space, or a performance gain. It requires a committed
deletion and an observed count after commit, at the same expiry cutoff. A
caller-owned pending transaction, failed commit, or unavailable readback does not
earn a count. The cycle records the row observations separately from host effects.
Historical actions/records remain unchanged; their presence cannot prove a gain.
