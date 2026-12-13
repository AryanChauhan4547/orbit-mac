# Security Policy

## Safety & Threat-Model Architecture

ORBIT is designed with defense-in-depth for local macOS systems:

- **Zero Elevated Privileges:** ORBIT never invokes `sudo`, never installs root LaunchDaemons, and never modifies SIP, Gatekeeper, TCC, FileVault, system DNS, Wi-Fi configuration, or VPN connections.
- **Hard Filesystem Denylist:** Autonomous housekeeping is restricted to an explicit allowlist of regenerable user caches and rejects any path intersecting personal directories (`Documents`, `Desktop`, `Downloads`, `Movies`, `Pictures`, `Music`), developer data (`.colima`, `pgdata`, `Postgres.app`, `ms-playwright`, `.git`, `node_modules`, `.venv`), browser data (`Safari`, `WebKit`, `Cookies`), `Keychains`, `.ssh`, `.zshrc`, or `.zshenv`.
- **TOCTOU & Symlink Protection:** Every candidate file is verified via `os.lstat`, canonical `os.path.realpath` containment, UID ownership, age TTL, open-handle inspection, and a pre-unlink `os.lstat` recheck.
- **Configuration Permissions:** `~/.config/sys-optimizer.conf` is enforced at `0600` (owner read/write only) and validated strictly against allowlisted value ranges.
- **Resource & Failure Containment:** A `128 MiB` self-RSS budget, a 3-failure circuit breaker with 1-hour cooldown, and an instant sentinel switch (`~/.config/sys-optimizer.emergency-disable`) protect the host against runaway automation.
- **Local Web UI Hardening:** `orbit-ui` binds exclusively to `127.0.0.1`, opens SQLite in `mode=ro` with `PRAGMA query_only = ON`, and enforces a per-session random `X-Orbit-Token` CSRF header on every `POST` route.

## Reporting a Vulnerability

If you discover a security issue (such as a symlink escape, path traversal, privilege boundary flaw, or CSRF bypass), please **do not open a public issue**.

Instead, report it privately via GitHub Security Advisories on `AryanChauhan4547/orbit-mac` with:
1. A clear description of the vulnerability and affected file/function.
2. Minimal reproduction steps on macOS.
3. Suggested remediation if available.

We aim to acknowledge reports within 48 hours and release a verified fix promptly.
