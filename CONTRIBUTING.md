# Contributing to ORBIT

Thank you for your interest in contributing to ORBIT! Every contribution must preserve ORBIT's core engineering pillars: **zero sudo, zero permanent UI daemons, strict safety boundaries, and truthful reporting**.

## Local Development Setup

ORBIT uses only the Python standard library (Python 3.9–3.14 on macOS 13+). No third-party packages are required.

```bash
git clone https://github.com/AryanChauhan4547/orbit-mac.git
cd orbit-mac
```

## Running Tests Safely (Isolated Temp HOME)

Always run tests against an isolated temporary `HOME` so your real macOS environment and `~/.local/share/sys-optimizer/history.db` are never touched:

```bash
python3 -W error::SyntaxWarning -m py_compile src/sys_optimizer/*.py src/orbit_ui/*.py tests/*.py
zsh -n bin/sys-auto-optimize
bash -n scripts/install.sh
bash -n scripts/uninstall.sh

TMP_HOME="$(mktemp -d)"
HOME="$TMP_HOME" python3 -m unittest discover -s tests -p "test_*.py" -v
rm -rf "$TMP_HOME"
```

## Non-Negotiable Architecture Guardrails

1. **Zero Sudo & Zero New Daemons:** Every scheduled feature must execute inside the existing 300s user LaunchAgent (`com.user.sys-optimizer`, `Nice = 15`, `ProcessType = Background`).
2. **SQLite Schema V4 Compatibility:** Reuse existing V4 tables (`telemetry_samples`, `network_samples`, `governor_transitions`, `cleanup_events`, `effectiveness_log`, `benchmark_runs`, `kv_cache`) unless an explicitly reviewed migration is approved.
3. **Strict Hard Denylist:** Any new cache cleanup scope must enforce canonical `os.path.realpath` containment, symlink rejection, `..` traversal rejection, UID ownership verification, open-file (`lsof`) checks, TOCTOU `os.lstat` re-verification before `os.unlink`, and hard file/byte caps.
4. **Advisory-Only User Apps:** Never kill, suspend, or signal Safari, WebKit, or any user application.
5. **Read-Only Local UI:** `src/orbit_ui/server.py` must bind strictly to `127.0.0.1`, open SQLite with `mode=ro` + `PRAGMA query_only = ON`, and require `X-Orbit-Token` on all `POST` endpoints.
6. **Honest Evidence:** Never fabricate metrics, deletions, or effectiveness logs. Every PR should include unit tests covering both normal paths and safety/failure boundaries.
