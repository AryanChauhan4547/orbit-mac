# Orbit acceptance: verification only

This workflow never signs, tags, publishes, or creates a DMG. Dispatch it on
the trusted `main` workflow with the exact 40-character candidate source SHA
and version. Do not dispatch it until a maintainer has supplied a matching
production-signed payload manifest. The verifier comes from a separately
pinned commit, not from the candidate. No signing keys are accepted.

Twenty dependent batches perform 50 consecutive rounds each on hosted macOS.
Every round starts from a fresh archive of the same candidate and private
temporary HOME. Checks include syntax, the complete discovered unit suite
(required inventory and no skips), and an install/CLI/uninstall smoke with
launchd disabled. Only logs and receipts are uploaded as Actions artifacts.
Those receipts verify the same source, production manifest, test inventory,
workflow run, round ordering and log hashes all the way through round 1,000.

On failure, canceled/missing evidence, or a changed candidate, the required
streak is zero. Diagnose and fix the issue, then start a new dispatch at round
one; never replay only the failed jobs. Host runner evidence does not replace
physical Mac/watchdog/workload tests, Apple signing/notarization, or validation
of the final signed DMG bytes. It grants no publication authority.

Offline infrastructure fixture command (does not run any acceptance round):
`python3 -B -m unittest discover -s tests -p 'test_orbit_acceptance_gate.py' -v`.
