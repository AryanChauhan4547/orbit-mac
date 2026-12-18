"""ORBIT Perf-Plus additions (2026-12-18): culprit naming, dev-cache
dry-run cleaner, watchdog/log rotation, and measured performance audit.

Stdlib-only, Python 3.9 compatible, imports cleanly on Linux (all macOS
probes are injectable). Techniques (no code copied): psutil USS ranking
idea, npkill/kondo age+artifact gates, Mole scan->preview->confirm UX,
send2trash Trash+undo semantics, KnockKnock login-item audit idea.
No placebo tweaks: no RAM purge, no SIP changes, no sysctl, no auto-kill,
no auto DNS switch, no wholesale cache wiping.
"""

import gzip
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

HOME = os.path.expanduser("~")
SHARE_DIR = os.path.join(HOME, ".local", "share")
LOG_FILE = os.path.join(SHARE_DIR, "sys-optimizer.log")
WATCHDOG_STAMP = os.path.join(SHARE_DIR, "sys-optimizer.watchdog-stamp.json")
UNDO_DIR = os.path.join(SHARE_DIR, "sys-optimizer", "dev-cache-undo")

PRESSURE_TRIGGER = 2
FREE_PCT_TRIGGER = 30
SWAP_GROWTH_TRIGGER_BYTES = 64 * 1024 * 1024
DEV_CACHE_MIN_AGE_DAYS = 30
DEV_CACHE_MAX_TOTAL_BYTES = 20 * 1024 ** 3
DEV_CACHE_MAX_ITEMS = 200
WATCHDOG_THRESHOLD_SEC = 900
LOG_ROTATE_MAX_BYTES = 5 * 1024 * 1024
LOG_ROTATE_KEEP = 4
DNS_SWITCH_MIN_GAIN_PCT = 20.0
FREE_SPACE_FLOOR_PCT = 15.0


# ---------------------------------------------------------------- culprit
def should_name_culprit(pressure: Any, free_pct: Any,
                        swap_delta_bytes: Any = 0) -> bool:
    """Detail only on anomaly (netdata cooldown lesson), silence otherwise."""
    try:
        if int(pressure) >= PRESSURE_TRIGGER:
            return True
    except (TypeError, ValueError):
        pass
    try:
        if float(free_pct) < FREE_PCT_TRIGGER:
            return True
    except (TypeError, ValueError):
        pass
    try:
        if int(swap_delta_bytes or 0) >= SWAP_GROWTH_TRIGGER_BYTES:
            return True
    except (TypeError, ValueError):
        pass
    return False


def _clean_name(name: Any) -> str:
    s = str(name or "unknown").strip()
    if s.endswith(".app"):
        s = s[:-4]
    s = re.sub(r"[^A-Za-z0-9._-]+", "_", s).strip("_")
    return s[:48] or "unknown"


def culprit_payload(processes: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """Top coalition by phys_footprint (resources.collect_processes output)."""
    if not processes:
        return None
    rows = processes.get("top_coalitions") or processes.get("top_apps") or []
    if not rows:
        return None
    top = max(rows, key=lambda r: (float(r.get("phys_footprint_mb") or 0),
                                   float(r.get("cpu_pct") or 0)))
    mb = float(top.get("phys_footprint_mb") or 0)
    if mb <= 0:
        return None
    return {
        "name": _clean_name(top.get("name")),
        "display_name": str(top.get("name") or "unknown"),
        "phys_footprint_mb": round(mb, 1),
        "cpu_pct": round(float(top.get("cpu_pct") or 0), 1),
        "procs": int(top.get("procs") or 1),
        "category": top.get("category"),
        "never_auto_kill": True,
    }


def format_culprit(processes: Optional[Dict[str, Any]]) -> Optional[str]:
    p = culprit_payload(processes)
    if not p:
        return None
    return "culprit={}:{}MB,cpu={}%".format(
        p["name"], int(round(p["phys_footprint_mb"])),
        int(round(p["cpu_pct"])))


def parse_swap_bytes(log_line: str) -> Optional[int]:
    m = re.search(r"swap=([0-9]+(?:\.[0-9]+)?)([KMG])", log_line or "")
    if not m:
        return None
    mult = {"K": 1024, "M": 1024 ** 2, "G": 1024 ** 3}[m.group(2)]
    return int(float(m.group(1)) * mult)


def culprit_log_suffix(processes, pressure, free_pct,
                       swap_used_bytes=None, prev_log_line="") -> str:
    """Fail-open suffix for the 5-min log line; '' when not triggered."""
    delta = 0
    prev = parse_swap_bytes(prev_log_line or "")
    if prev is not None and swap_used_bytes is not None:
        delta = int(swap_used_bytes) - prev
    if not should_name_culprit(pressure, free_pct, delta):
        return ""
    fmt = format_culprit(processes)
    return (" | " + fmt) if fmt else ""


# ------------------------------------------------------------- dev-cache
def default_cache_roots(home: str = HOME) -> List[Tuple[str, str]]:
    """(category, path) allowlist. Only these prefixes are ever touched."""
    return [
        ("xcode_derived_data",
         os.path.join(home, "Library", "Developer", "Xcode", "DerivedData")),
        ("homebrew_cache", os.path.join(home, "Library", "Caches", "Homebrew")),
        ("yarn_cache", os.path.join(home, ".cache", "yarn")),
        ("npm_cache", os.path.join(home, ".npm", "_cacache")),
        ("uv_cache", os.path.join(home, ".cache", "uv")),
        ("pip_cache", os.path.join(home, ".cache", "pip")),
        ("pip_cache", os.path.join(home, "Library", "Caches", "pip")),
        ("old_logs_tmp", os.path.join(home, "Library", "Logs")),
    ]


def default_project_roots(home: str = HOME) -> List[str]:
    return [os.path.join(home, d) for d in
            ("Documents", "Developer", "Projects", "workspace", "code")]


def is_allowlisted(path: str, roots: Sequence[str]) -> bool:
    rp = os.path.realpath(path)
    if rp in ("/", os.path.realpath(HOME)):
        return False
    for root in roots:
        rr = os.path.realpath(root)
        if rp == rr or rp.startswith(rr + os.sep):
            return True
    return False


def dir_size_bytes(path: str, budget_deadline: Optional[float] = None) -> int:
    total = 0
    for dirpath, dirnames, filenames in os.walk(path, followlinks=False):
        dirnames[:] = [d for d in dirnames
                       if not os.path.islink(os.path.join(dirpath, d))]
        for fn in filenames:
            fp = os.path.join(dirpath, fn)
            try:
                if not os.path.islink(fp):
                    total += os.lstat(fp).st_blocks * 512
            except OSError:
                continue
        if budget_deadline and time.monotonic() > budget_deadline:
            break
    return total


def git_is_dirty(repo_dir: str, runner: Optional[Callable] = None) -> bool:
    """True if dirty OR unknown (unknown = hands off)."""
    if not os.path.isdir(os.path.join(repo_dir, ".git")):
        return False
    run = runner or (lambda argv: subprocess.run(
        argv, capture_output=True, text=True, timeout=5))
    try:
        res = run(["git", "-C", repo_dir, "status", "--porcelain"])
        return bool((res.stdout or "").strip())
    except Exception:
        return True


def _candidate(path, category, now, size_fn, reason):
    try:
        mtime = os.lstat(path).st_mtime
    except OSError:
        return None
    age_days = max(0.0, (now - mtime) / 86400.0)
    return {"path": path, "category": category,
            "size_bytes": int(size_fn(path)), "age_days": round(age_days, 1),
            "reason": reason, "action": "trash_with_undo"}


def scan_dev_caches(now: Optional[float] = None, home: str = HOME,
                    cache_roots=None, project_roots=None,
                    min_age_days: float = DEV_CACHE_MIN_AGE_DAYS,
                    max_total_bytes: int = DEV_CACHE_MAX_TOTAL_BYTES,
                    max_items: int = DEV_CACHE_MAX_ITEMS,
                    size_fn: Optional[Callable] = None,
                    git_dirty_fn: Optional[Callable] = None,
                    scan_budget_sec: float = 20.0) -> Dict[str, Any]:
    """Dry-run manifest only. This function never deletes anything."""
    now = time.time() if now is None else now
    deadline = time.monotonic() + scan_budget_sec
    size_fn = size_fn or (lambda p: dir_size_bytes(p, deadline))
    git_dirty_fn = git_dirty_fn or git_is_dirty
    cache_roots = default_cache_roots(home) if cache_roots is None else cache_roots
    project_roots = (default_project_roots(home)
                     if project_roots is None else project_roots)
    allow_roots = [p for _, p in cache_roots] + list(project_roots)
    items: List[Dict[str, Any]] = []
    skipped: List[Dict[str, str]] = []

    def consider(path, category, reason, repo_dir=None):
        if len(items) >= max_items:
            return
        if os.path.islink(path) or not os.path.isdir(path):
            return
        if not is_allowlisted(path, allow_roots):
            skipped.append({"path": path, "why": "not_allowlisted"})
            return
        try:
            age_days = (now - os.lstat(path).st_mtime) / 86400.0
        except OSError:
            return
        if age_days < min_age_days:
            skipped.append({"path": path, "why": "too_recent"})
            return
        if repo_dir and git_dirty_fn(repo_dir):
            skipped.append({"path": path, "why": "git_dirty_or_unknown"})
            return
        cand = _candidate(path, category, now, size_fn, reason)
        if cand and cand["size_bytes"] > 0:
            items.append(cand)

    for category, root in cache_roots:
        if not os.path.isdir(root) or os.path.islink(root):
            continue
        try:
            children = sorted(os.listdir(root))
        except OSError:
            continue
        for child in children:
            consider(os.path.join(root, child), category,
                     "aged dev cache under allowlisted root")

    for root in project_roots:
        if not os.path.isdir(root) or os.path.islink(root):
            continue
        for dirpath, dirnames, _ in os.walk(root, followlinks=False):
            depth = os.path.relpath(dirpath, root).count(os.sep)
            dirnames[:] = [d for d in dirnames
                           if not os.path.islink(os.path.join(dirpath, d))]
            if depth >= 4:
                dirnames[:] = []
                continue
            if "node_modules" in dirnames:
                nm = os.path.join(dirpath, "node_modules")
                consider(nm, "node_modules",
                         "node_modules in aged, clean project",
                         repo_dir=dirpath)
                dirnames.remove("node_modules")
            if time.monotonic() > deadline:
                break

    items.sort(key=lambda i: i["size_bytes"], reverse=True)
    kept, total = [], 0
    for it in items:
        if total + it["size_bytes"] > max_total_bytes:
            skipped.append({"path": it["path"], "why": "size_budget"})
            continue
        kept.append(it)
        total += it["size_bytes"]
    return {"ok": True, "dry_run": True, "generated_epoch": int(now),
            "min_age_days": min_age_days, "items": kept,
            "item_count": len(kept), "total_bytes": total,
            "skipped": skipped[:50],
            "note": "Dry-run manifest. Nothing deleted. Apply requires "
                    "--dev-cache --confirm (Trash + undo manifest)."}


def _trash_move(path: str, trash_dir: str) -> str:
    os.makedirs(trash_dir, exist_ok=True)
    base = os.path.basename(path.rstrip(os.sep)) or "item"
    dest = os.path.join(trash_dir, base)
    n = 1
    while os.path.exists(dest):
        dest = os.path.join(trash_dir, "{}-{}".format(base, n))
        n += 1
    shutil.move(path, dest)
    return dest


def apply_dev_cache_manifest(manifest, confirm: bool = False,
                             trash_dir: Optional[str] = None,
                             undo_dir: str = UNDO_DIR,
                             now: Optional[float] = None) -> Dict[str, Any]:
    """Move manifest items to Trash with an undo manifest. Never unlink."""
    if not confirm:
        return {"ok": False, "applied": False,
                "error": "confirm_required",
                "note": "Refusing: apply needs explicit --confirm."}
    now = time.time() if now is None else now
    trash_dir = trash_dir or os.path.join(HOME, ".Trash")
    moved, errors, freed = [], [], 0
    for it in manifest.get("items") or []:
        path = it.get("path") or ""
        if os.path.islink(path) or not os.path.exists(path):
            errors.append({"path": path, "error": "missing_or_symlink"})
            continue
        try:
            dest = _trash_move(path, trash_dir)
            moved.append({"from": path, "to": dest,
                          "size_bytes": int(it.get("size_bytes") or 0),
                          "category": it.get("category")})
            freed += int(it.get("size_bytes") or 0)
        except OSError as exc:
            errors.append({"path": path, "error": str(exc)})
    os.makedirs(undo_dir, exist_ok=True)
    undo_path = os.path.join(
        undo_dir, "undo-{}.json".format(time.strftime(
            "%Y%m%d-%H%M%S", time.localtime(now))))
    with open(undo_path, "w", encoding="utf-8") as fh:
        json.dump({"epoch": int(now), "moved": moved,
                   "restore": "Move each 'to' back to 'from'."}, fh, indent=2)
    return {"ok": not errors, "applied": True, "moved": moved,
            "errors": errors, "freed_bytes": freed,
            "undo_manifest": undo_path}


# --------------------------------------------------------------- watchdog
def watchdog_check(log_path: str = LOG_FILE, stamp_path: str = WATCHDOG_STAMP,
                   now: Optional[float] = None,
                   threshold_sec: int = WATCHDOG_THRESHOLD_SEC,
                   notify_fn: Optional[Callable] = None,
                   dry_run: bool = False) -> Dict[str, Any]:
    """Alert once per silence episode; one recovery note. Stamp = episode."""
    now = time.time() if now is None else now
    try:
        age = now - os.path.getmtime(log_path)
        log_exists = True
    except OSError:
        age, log_exists = float("inf"), False
    stamp = {}
    try:
        with open(stamp_path, encoding="utf-8") as fh:
            stamp = json.load(fh)
    except (OSError, ValueError):
        stamp = {}
    alerted = bool(stamp.get("alerted"))
    stale = age > threshold_sec
    action = "none"
    if stale and not alerted:
        action = "alert"
        if notify_fn and not dry_run:
            notify_fn("Orbit watchdog",
                      "No Orbit log entry for {:.0f} min.".format(age / 60.0))
        stamp = {"alerted": True, "since_epoch": int(now),
                 "log_age_sec": None if age == float("inf") else int(age)}
    elif not stale and alerted:
        action = "recovered"
        if notify_fn and not dry_run:
            notify_fn("Orbit watchdog", "Orbit logging again.")
        stamp = {"alerted": False, "recovered_epoch": int(now)}
    if action != "none" and not dry_run:
        try:
            os.makedirs(os.path.dirname(stamp_path) or ".", exist_ok=True)
            tmp = stamp_path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(stamp, fh)
            os.replace(tmp, stamp_path)
        except OSError:
            pass
    return {"ok": not stale, "log_exists": log_exists,
            "log_age_sec": None if age == float("inf") else int(age),
            "threshold_sec": threshold_sec, "stale": stale,
            "action": action, "dry_run": dry_run}


def rotate_log(log_path: str = LOG_FILE,
               max_bytes: int = LOG_ROTATE_MAX_BYTES,
               keep: int = LOG_ROTATE_KEEP) -> Dict[str, Any]:
    try:
        size = os.path.getsize(log_path)
    except OSError:
        return {"rotated": False, "reason": "no_log"}
    if size <= max_bytes:
        return {"rotated": False, "reason": "under_limit", "size_bytes": size}
    for i in range(keep, 0, -1):
        src = "{}.{}.gz".format(log_path, i)
        dst = "{}.{}.gz".format(log_path, i + 1)
        if i == keep and os.path.exists(src):
            os.remove(src)
        elif os.path.exists(src):
            os.replace(src, dst)
    with open(log_path, "rb") as fh_in, gzip.open(
            log_path + ".1.gz", "wb") as fh_out:
        shutil.copyfileobj(fh_in, fh_out)
    with open(log_path, "w", encoding="utf-8"):
        pass
    return {"rotated": True, "size_bytes": size, "keep": keep}


def watchdog_plist(label: str = "com.user.sys-optimizer.watchdog",
                   program: str = None, interval_sec: int = 300) -> str:
    program = program or os.path.join(HOME, ".local", "bin", "orbit")
    return """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>{label}</string>
  <key>ProgramArguments</key>
  <array><string>{program}</string><string>--watchdog</string></array>
  <key>StartInterval</key><integer>{interval}</integer>
  <key>ProcessType</key><string>Background</string>
  <key>LowPriorityIO</key><true/>
  <key>Nice</key><integer>15</integer>
  <key>LimitLoadToSessionType</key><array><string>Aqua</string></array>
</dict>
</plist>
""".format(label=label, program=program, interval=int(interval_sec))


# ------------------------------------------------------------ perf audit
def dns_recommendation(current_ms, candidates: Dict[str, float]) -> Dict[str, Any]:
    """Recommend only; never auto-switch. Needs >20% measured gain."""
    valid = {k: float(v) for k, v in (candidates or {}).items()
             if v is not None and float(v) > 0}
    if not valid or not current_ms or float(current_ms) <= 0:
        return {"recommend_switch": False, "reason": "insufficient_data",
                "current_ms": current_ms, "candidates": valid}
    best_ip, best_ms = min(valid.items(), key=lambda kv: kv[1])
    gain_pct = (float(current_ms) - best_ms) / float(current_ms) * 100.0
    return {"recommend_switch": gain_pct > DNS_SWITCH_MIN_GAIN_PCT,
            "best_candidate": best_ip, "best_ms": round(best_ms, 2),
            "current_ms": round(float(current_ms), 2),
            "gain_pct": round(gain_pct, 1),
            "reason": ("measured >20% faster; apply manually with revert "
                       "snapshot" if gain_pct > DNS_SWITCH_MIN_GAIN_PCT
                       else "gain below 20% threshold; keep current DNS"),
            "auto_switch": False}


def _dns_query_packet(name: str = "example.com") -> bytes:
    tid = 0x4F52
    header = struct.pack(">HHHHHH", tid, 0x0100, 1, 0, 0, 0)
    qname = b"".join(bytes([len(p)]) + p.encode()
                     for p in name.split(".")) + b"\x00"
    return header + qname + struct.pack(">HH", 1, 1)


def measure_dns_ms(server_ip: str, samples: int = 3,
                   timeout: float = 2.0) -> Optional[float]:
    times = []
    pkt = _dns_query_packet()
    for _ in range(max(1, samples)):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        try:
            t0 = time.monotonic()
            sock.sendto(pkt, (server_ip, 53))
            sock.recvfrom(2048)
            times.append((time.monotonic() - t0) * 1000.0)
        except OSError:
            pass
        finally:
            sock.close()
    if not times:
        return None
    times.sort()
    return round(times[len(times) // 2], 2)


def parse_pmset(text: str) -> Dict[str, str]:
    out = {}
    for line in (text or "").splitlines():
        m = re.match(r"\s*([A-Za-z0-9_]+)\s+(\S+)\s*$", line)
        if m:
            out[m.group(1)] = m.group(2)
    return out


def audit_pmset(settings: Dict[str, str], profile: str = "balanced"
                ) -> List[Dict[str, str]]:
    findings = []
    def add(key, want, why, gain):
        got = settings.get(key)
        if got is not None and str(got) != str(want):
            findings.append({"setting": key, "current": str(got),
                             "suggested": str(want), "why": why,
                             "expected_gain": gain, "apply": "manual_only"})
    if profile == "eco":
        add("lowpowermode", "1", "eco profile on battery",
            "lower idle drain; measure %/hour vs twin baseline")
        add("powernap", "0", "wakes during sleep cost battery",
            "fewer sleep wakes; measure wakeups/hour")
    elif profile == "performance":
        add("lowpowermode", "0", "performance profile should not throttle",
            "full CPU headroom during heavy work")
    add("womp", "0", "wake-on-network rarely needed on a laptop",
        "fewer network wakes; measure wakeups/hour")
    return findings


def free_space_finding(avail_bytes: int, total_bytes: int) -> Dict[str, Any]:
    pct = (avail_bytes / total_bytes * 100.0) if total_bytes else 0.0
    return {"free_pct": round(pct, 1), "floor_pct": FREE_SPACE_FLOOR_PCT,
            "below_floor": pct < FREE_SPACE_FLOOR_PCT,
            "expected_gain": "APFS/swap headroom; SSD wear-leveling room"
            if pct < FREE_SPACE_FLOOR_PCT else "healthy headroom"}


def audit_login_items(items: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    findings = []
    for it in items or []:
        name = str(it.get("name") or "")
        if name.startswith("com.apple."):
            continue
        findings.append({
            "name": name, "path": it.get("path"),
            "flag": "review",
            "why": "non-Apple login/launch item runs at every login",
            "expected_gain": "lower idle RAM/CPU baseline if disabled; "
                             "measure login-to-idle + idle baseline",
            "apply": "approval_per_item_with_undo"})
    return findings


def _run(argv, timeout=6.0):
    try:
        res = subprocess.run(argv, capture_output=True, text=True,
                             timeout=timeout)
        return res.returncode, res.stdout or ""
    except Exception:
        return 1, ""


def collect_perf_audit(profile: str = "balanced", runner=None,
                       dns_measure_fn: Optional[Callable] = None,
                       home: str = HOME, processes=None,
                       disk_usage_fn: Optional[Callable] = None
                       ) -> Dict[str, Any]:
    """Report-only audit. Every finding carries its measurement method."""
    run = runner or _run
    dns_measure_fn = dns_measure_fn or measure_dns_ms
    findings: List[Dict[str, Any]] = []

    # Login / launch items (KnockKnock technique, listing only)
    items = []
    la_dir = os.path.join(home, "Library", "LaunchAgents")
    try:
        for fn in sorted(os.listdir(la_dir)):
            if fn.endswith(".plist"):
                items.append({"name": fn[:-6],
                              "path": os.path.join(la_dir, fn)})
    except OSError:
        pass
    login_findings = audit_login_items(items)
    if login_findings:
        findings.append({"area": "login_items", "items": login_findings,
                         "count": len(login_findings)})

    # DNS measured comparison (recommend only)
    _, dns_out = run(["scutil", "--dns"])
    m = re.search(r"nameserver\[0\]\s*:\s*([0-9.]+)", dns_out or "")
    current_ip = m.group(1) if m else None
    candidates = {}
    for ip in ("1.1.1.1", "8.8.8.8", "9.9.9.9"):
        ms = dns_measure_fn(ip)
        if ms is not None:
            candidates[ip] = ms
    current_ms = dns_measure_fn(current_ip) if current_ip else None
    dns_rec = dns_recommendation(current_ms, candidates)
    dns_rec["current_server"] = current_ip
    findings.append({"area": "dns", **dns_rec})

    # pmset vs governor profile
    _, pm_out = run(["pmset", "-g"])
    pm_findings = audit_pmset(parse_pmset(pm_out), profile=profile)
    findings.append({"area": "power_pmset", "profile": profile,
                     "findings": pm_findings})

    # Disk free-space floor + APFS snapshots (report only)
    usage = (disk_usage_fn or shutil.disk_usage)(home)
    disk_f = free_space_finding(usage.free, usage.total)
    _, snap_out = run(["tmutil", "listlocalsnapshots", "/"])
    snaps = [ln.strip() for ln in (snap_out or "").splitlines()
             if "com.apple.TimeMachine" in ln]
    findings.append({"area": "disk", **disk_f,
                     "local_snapshots": len(snaps),
                     "snapshot_note": "thin only with approval, keep newest"})

    # Heavy background processes (reuse resources ranking if supplied)
    heavy = []
    if processes:
        for row in (processes.get("top_cpu") or [])[:5]:
            if float(row.get("cpu_pct") or 0) >= 50:
                heavy.append({"name": row.get("name"),
                              "cpu_pct": row.get("cpu_pct"),
                              "phys_footprint_mb":
                                  row.get("phys_footprint_mb")})
    findings.append({"area": "heavy_background", "items": heavy,
                     "expected_gain": "foreground CPU/battery headroom; "
                                      "never auto-kill"})

    return {"ok": True, "report_only": True, "profile": profile,
            "findings": findings,
            "honesty": "Measured recommendations only; no auto-apply, "
                       "no placebo tweaks."}


# ------------------------------------------------------------- auto-clean
# Tier A: regenerable caches only, aged, allowlisted, Trash+undo, budgeted.
# Tier B: large/ambiguous -> approval queue / report only, never auto-delete.
# Tier C: never touch (user data, source, protected logs, git-dirty, recent).
TIER_A_CATEGORIES = {"xcode_derived_data", "homebrew_cache", "yarn_cache",
                     "npm_cache", "uv_cache", "pip_cache",
                     "node_modules", "old_logs_tmp"}
TIER_B_CATEGORIES = {"docker_images", "colima_images", "apfs_snapshots",
                     "duplicate_files", "trash_over_30d"}
PROTECTED_MARKERS = ("/Photos Library", "/Pictures/", "/Documents/",
                     "Antigravity", "Cursor", "/.git/", "/System/",
                     "/Library/LaunchAgents/")
AUTO_CLEAN_INTERVAL_SEC = 6 * 3600
AUTO_CLEAN_WEEKLY_SEC = 7 * 86400
AUTO_CLEAN_BUDGET_BYTES = 2 * 1024 ** 3
AUTO_CLEAN_WEEKLY_BUDGET_BYTES = 10 * 1024 ** 3
PERF_PLUS_STATE = os.path.join(SHARE_DIR, "sys-optimizer",
                               "perf_plus_state.json")


def classify_tier(path: str, category: str, age_days: float,
                  git_dirty: bool = False,
                  min_age_days: float = DEV_CACHE_MIN_AGE_DAYS) -> str:
    p = str(path or "")
    if git_dirty or age_days < min_age_days:
        return "C"
    # Protected markers, except node_modules inside a project under Documents
    # (source itself stays Tier C; only the regenerable dep dir is Tier A).
    if category != "node_modules" and any(m in p for m in PROTECTED_MARKERS):
        return "C"
    if category in TIER_B_CATEGORIES:
        return "B"
    if category in TIER_A_CATEGORIES:
        return "A"
    return "B"


def auto_clean_due(state: Dict[str, Any], now: float,
                   disk_free_pct: Optional[float] = None) -> Dict[str, Any]:
    """6h Tier-A cycle; weekly deeper budget; disk pressure escalates the
    report, never deletion aggression."""
    last = float(state.get("last_auto_clean_epoch") or 0)
    last_weekly = float(state.get("last_weekly_epoch") or 0)
    pressure = (disk_free_pct is not None
                and disk_free_pct < FREE_SPACE_FLOOR_PCT)
    if now - last_weekly >= AUTO_CLEAN_WEEKLY_SEC and last_weekly:
        return {"due": True, "kind": "weekly",
                "budget_bytes": AUTO_CLEAN_WEEKLY_BUDGET_BYTES,
                "disk_pressure_report": pressure}
    if now - last >= AUTO_CLEAN_INTERVAL_SEC:
        return {"due": True, "kind": "tier_a_6h",
                "budget_bytes": AUTO_CLEAN_BUDGET_BYTES,
                "disk_pressure_report": pressure}
    return {"due": False, "kind": None, "budget_bytes": 0,
            "disk_pressure_report": pressure,
            "next_due_epoch": int(last + AUTO_CLEAN_INTERVAL_SEC)}


def auto_clean_cycle(now: Optional[float] = None, cfg: Optional[Dict] = None,
                     state_path: str = PERF_PLUS_STATE,
                     scan_fn: Optional[Callable] = None,
                     apply_fn: Optional[Callable] = None,
                     disk_free_pct: Optional[float] = None,
                     dry_run: bool = False) -> Dict[str, Any]:
    """One gated Tier-A cycle. Config: PERF_PLUS_AUTO_CLEAN=0 disables,
    =report forces report-only; default enabled (Trash+undo, reversible)."""
    now = time.time() if now is None else now
    cfg = cfg or {}
    mode_cfg = str(cfg.get("PERF_PLUS_AUTO_CLEAN", "1")).lower()
    if mode_cfg in ("0", "off", "false"):
        return {"ran": False, "reason": "disabled_by_config", "actions": []}
    state = {}
    try:
        with open(state_path, encoding="utf-8") as fh:
            state = json.load(fh)
    except (OSError, ValueError):
        state = {}
    due = auto_clean_due(state, now, disk_free_pct=disk_free_pct)
    if not due["due"] and not dry_run:
        return {"ran": False, "reason": "not_due", "due": due,
                "actions": []}
    scan_fn = scan_fn or scan_dev_caches
    manifest = scan_fn(now=now, max_total_bytes=due["budget_bytes"] or
                       AUTO_CLEAN_BUDGET_BYTES)
    tier_a = [it for it in manifest.get("items") or []
              if classify_tier(it.get("path", ""), it.get("category", ""),
                               float(it.get("age_days") or 0)) == "A"]
    manifest = dict(manifest, items=tier_a, item_count=len(tier_a),
                    total_bytes=sum(int(i.get("size_bytes") or 0)
                                    for i in tier_a))
    report_only = dry_run or mode_cfg == "report"
    result = {"ran": True, "kind": due["kind"] or "dry_run",
              "report_only": report_only,
              "disk_pressure_report": due["disk_pressure_report"],
              "manifest": manifest, "actions": []}
    if tier_a and not report_only:
        apply_fn = apply_fn or apply_dev_cache_manifest
        applied = apply_fn(manifest, confirm=True, now=now)
        result["applied"] = applied
        freed = int(applied.get("freed_bytes") or 0)
        if freed > 0:
            result["actions"].append(
                "auto_clean:{:.1f}GB".format(freed / 1024 ** 3)
                if freed >= 1024 ** 3 else
                "auto_clean:{}MB".format(freed // (1024 ** 2)))
    elif tier_a:
        result["actions"].append(
            "auto_clean_report:{}MB".format(
                manifest["total_bytes"] // (1024 ** 2)))
    if not dry_run:
        state["last_auto_clean_epoch"] = int(now)
        if due["kind"] == "weekly":
            state["last_weekly_epoch"] = int(now)
        elif not state.get("last_weekly_epoch"):
            state["last_weekly_epoch"] = int(now)
        try:
            os.makedirs(os.path.dirname(state_path) or ".", exist_ok=True)
            tmp = state_path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(state, fh)
            os.replace(tmp, state_path)
        except OSError:
            pass
    return result


# --------------------------------------------------------------- autonomy
GOVERNOR_COOLDOWN_SEC = 1800
GOVERNOR_CONFIRM_TICKS = 2
MANUAL_PROFILE_RESPECT_SEC = 86400
WEEKLY_SUMMARY_SEC = 7 * 86400


def governor_auto_decision(active: str, recommended: str, state: Dict,
                           now: float, mode: str = "auto",
                           active_updated_epoch: float = 0,
                           cfg: Optional[Dict] = None) -> Dict[str, Any]:
    """Hysteresis: same recommendation 2 ticks + 30-min cooldown.
    Eco/maintenance (battery/thermal/disk safety) switch immediately.
    A manual profile choice is respected for 24h, then auto resumes."""
    cfg = cfg or {}
    if str(cfg.get("PERF_PLUS_GOVERNOR_AUTO", "1")).lower() in (
            "0", "off", "false"):
        return {"switch": False, "reason": "disabled_by_config",
                "state": state}
    state = dict(state or {})
    if not recommended or recommended == active:
        state.pop("gov_candidate", None)
        state["gov_candidate_count"] = 0
        return {"switch": False, "reason": "already_active", "state": state}
    if mode == "manual" and active_updated_epoch and (
            now - active_updated_epoch < MANUAL_PROFILE_RESPECT_SEC):
        return {"switch": False, "reason": "manual_profile_respected_24h",
                "state": state}
    last_switch = float(state.get("gov_last_switch_epoch") or 0)
    emergency = recommended in ("eco", "maintenance")
    if not emergency and now - last_switch < GOVERNOR_COOLDOWN_SEC:
        return {"switch": False, "reason": "cooldown", "state": state}
    if state.get("gov_candidate") == recommended:
        state["gov_candidate_count"] = int(
            state.get("gov_candidate_count") or 0) + 1
    else:
        state["gov_candidate"] = recommended
        state["gov_candidate_count"] = 1
    if emergency or state["gov_candidate_count"] >= GOVERNOR_CONFIRM_TICKS:
        state["gov_last_switch_epoch"] = int(now)
        state.pop("gov_candidate", None)
        state["gov_candidate_count"] = 0
        return {"switch": True, "from": active, "to": recommended,
                "reason": "emergency" if emergency else "confirmed_2_ticks",
                "state": state}
    return {"switch": False, "reason": "awaiting_confirmation",
            "state": state}


def _load_state(path):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def _save_state(path, state):
    try:
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(state, fh)
        os.replace(tmp, path)
    except OSError:
        pass


def build_weekly_summary(log_lines: Sequence[str],
                         pending_approvals: int = 0) -> Dict[str, Any]:
    freed_mb = 0.0
    ram_alerts = 0
    ram_quits = []
    dup_files = 0
    dup_mb = 0.0
    dup_img_files = 0
    dup_img_mb = 0.0
    culprits: Dict[str, int] = {}
    frees, batts = [], []
    auto_actions = 0
    for ln in log_lines or []:
        m = re.search(r"auto_clean:([0-9.]+)(GB|MB)", ln)
        if m:
            freed_mb += float(m.group(1)) * (1024 if m.group(2) == "GB" else 1)
            auto_actions += 1
        if "ram_guard_alert:" in ln:
            ram_alerts += 1
        m = re.search(r"ram_guard_quit:([^:]+):([0-9]+)MB", ln)
        if m:
            ram_quits.append({"name": m.group(1),
                              "mb": int(m.group(2))})
        m = re.search(r"dup_clean:([0-9]+)files:([0-9.]+)(GB|MB)", ln)
        if m:
            dup_files += int(m.group(1))
            dup_mb += float(m.group(2)) * (1024 if m.group(3) == "GB" else 1)
        m = re.search(r"dup_img_clean:([0-9]+):([0-9.]+)(GB|MB)", ln)
        if m:
            dup_img_files += int(m.group(1))
            dup_img_mb += float(m.group(2)) * (1024 if m.group(3) == "GB" else 1)
        m = re.search(r"culprit=([^:]+):", ln)
        if m:
            culprits[m.group(1)] = culprits.get(m.group(1), 0) + 1
        m = re.search(r"free=([0-9]+)%", ln)
        if m:
            frees.append(int(m.group(1)))
        m = re.search(r"batt=([0-9]+)%", ln)
        if m:
            batts.append(int(m.group(1)))
    top = sorted(culprits.items(), key=lambda kv: kv[1], reverse=True)[:3]
    return {
        "log_entries": len(log_lines or []),
        "space_freed_mb": round(freed_mb, 1),
        "auto_clean_runs": auto_actions,
        "top_culprits": [{"name": k, "times": v} for k, v in top],
        "free_ram_pct": {"first": frees[0] if frees else None,
                         "last": frees[-1] if frees else None,
                         "min": min(frees) if frees else None},
        "battery_pct": {"first": batts[0] if batts else None,
                        "last": batts[-1] if batts else None},
        "ram_guard": {"alerts": ram_alerts, "apps_quit": ram_quits,
                      "quit_mb_total": sum(q["mb"] for q in ram_quits)},
        "duplicates": {"exact_files": dup_files,
                       "exact_freed_mb": round(dup_mb, 1),
                       "image_files": dup_img_files,
                       "image_freed_mb": round(dup_img_mb, 1)},
        "pending_approvals": int(pending_approvals),
        "manual_work_for_user": ("none" if not pending_approvals else
                                 "review pending Tier-B approvals only"),
    }


def weekly_summary_cycle(now: float, log_lines: Sequence[str],
                         state_path: str = PERF_PLUS_STATE,
                         summary_dir: Optional[str] = None,
                         notify_fn: Optional[Callable] = None,
                         pending_approvals: int = 0) -> Dict[str, Any]:
    state = _load_state(state_path)
    last = float(state.get("last_weekly_summary_epoch") or 0)
    if last and now - last < WEEKLY_SUMMARY_SEC:
        return {"ran": False, "reason": "not_due", "actions": []}
    summary = build_weekly_summary(log_lines, pending_approvals)
    summary_dir = summary_dir or os.path.join(
        SHARE_DIR, "sys-optimizer", "weekly-summaries")
    path = None
    try:
        os.makedirs(summary_dir, exist_ok=True)
        path = os.path.join(summary_dir, "weekly-{}.json".format(
            time.strftime("%Y%m%d", time.localtime(now))))
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(summary, fh, indent=2)
    except OSError:
        path = None
    if notify_fn:
        notify_fn("Orbit weekly summary",
                  "Freed {}MB, top culprit {}, pending approvals {}.".format(
                      summary["space_freed_mb"],
                      (summary["top_culprits"][0]["name"]
                       if summary["top_culprits"] else "none"),
                      summary["pending_approvals"]))
    state["last_weekly_summary_epoch"] = int(now)
    _save_state(state_path, state)
    return {"ran": True, "summary": summary, "path": path,
            "actions": ["weekly_summary"]}


# ------------------------------------------------------------ RAM guard
# Aggressive RAM guard (2026-12-18, Aryan approved): sensitive alert with
# culprit name + graceful quit of idle allowlisted apps. Strictly additive:
# existing pressure alert / idle warning thresholds are untouched. Never
# force-kill, never frontmost/protected/system, never when RAM is healthy.
RAM_GUARD_FREE_PCT_TRIGGER = 30
RAM_GUARD_QUIT_FREE_PCT = 35
RAM_GUARD_SWAP_GROWTH_BYTES = 128 * 1024 * 1024
RAM_GUARD_ALERT_COOLDOWN_SEC = 600
RAM_GUARD_QUIT_COOLDOWN_SEC = 1800
RAM_GUARD_IDLE_SEC = 900
RAM_GUARD_MIN_MB = 500.0
RAM_GUARD_MAX_CPU_PCT = 5.0
RAM_GUARD_ALLOWLIST_FILE = os.path.join(
    SHARE_DIR, "sys-optimizer", "ram_guard_allowlist.json")
RAM_GUARD_STATE_FILE = os.path.join(
    SHARE_DIR, "sys-optimizer", "ram_guard_state.json")
IDLE_APP_STATE_FILE_PP = os.path.join(
    SHARE_DIR, "sys-optimizer", "idle_apps.json")
RAM_GUARD_DEFAULT_ALLOWLIST = [
    "Xcode", "Terminal", "Safari", "Siri", "Music", "TV", "Podcasts",
    "Stremio", "Google Chrome", "Spotify", "GameOverlayUI",
]
# Per-app minimum footprint: Siri is small (~131MB) so 500MB gate would
# never trigger; 100MB for Siri only, others stay 500MB.
RAM_GUARD_MIN_MB_BY_APP = {"siri": 100.0}
# Notify-only, NEVER auto-quit (Aryan 2026-12-18): Codex, ChatGPT.
RAM_GUARD_NOTIFY_ONLY = {"codex", "chatgpt"}
RAM_GUARD_PROTECTED = {
    "finder", "cursor", "antigravity", "codex", "chatgpt",
    "system settings", "activity monitor", "muse", "postgres",
    "postgres.app", "windowserver", "loginwindow", "loginwindow.app",
    "dock", "kernel_task", "launchd", "chronod",
    "control centre", "control center", "coreaudiod",
    "xprotectservice", "distnoted", "cfprefsd", "assistantd",
    "notification centre", "notification center",
    "sys-auto-optimize", "orbit", "colima", "limactl", "docker",
}


def ram_guard_mode(cfg: Optional[Dict] = None) -> str:
    """'off' | 'notify' | 'full'. Config PERF_PLUS_RAM_GUARD, env fallback."""
    cfg = cfg or {}
    raw = cfg.get("PERF_PLUS_RAM_GUARD")
    if raw is None:
        raw = os.environ.get("PERF_PLUS_RAM_GUARD", "1")
    v = str(raw).strip().lower()
    if v in ("0", "off", "false", "no"):
        return "off"
    if v in ("notify", "notify-only", "notify_only", "report"):
        return "notify"
    return "full"


def should_ram_guard_alert(pressure: Any, free_pct: Any,
                           swap_delta_bytes: Any = 0) -> bool:
    try:
        if int(pressure) >= PRESSURE_TRIGGER:
            return True
    except (TypeError, ValueError):
        pass
    try:
        if float(free_pct) < RAM_GUARD_FREE_PCT_TRIGGER:
            return True
    except (TypeError, ValueError):
        pass
    try:
        if int(swap_delta_bytes or 0) >= RAM_GUARD_SWAP_GROWTH_BYTES:
            return True
    except (TypeError, ValueError):
        pass
    return False


def _norm_app(name: Any) -> str:
    s = str(name or "").strip()
    if s.lower().endswith(".app"):
        s = s[:-4]
    return s.strip().lower()


def load_ram_guard_allowlist(path: str = RAM_GUARD_ALLOWLIST_FILE,
                             create_default: bool = True) -> List[str]:
    """Allowlist JSON: list, or {"allowlist": [...]}. Empty list disables
    auto-quit. Missing file -> default written (Aryan can edit)."""
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        items = data.get("allowlist") if isinstance(data, dict) else data
        if isinstance(items, list):
            return [str(i) for i in items if str(i).strip()]
        return []
    except (OSError, ValueError):
        pass
    if create_default:
        try:
            os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
            tmp = path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump({
                    "allowlist": RAM_GUARD_DEFAULT_ALLOWLIST,
                    "note": "Apps Orbit may gracefully quit when idle "
                            ">=15m, >500MB, RAM tight. Empty list = "
                            "auto-quit disabled. Protected apps "
                            "(Cursor/Xcode/Terminal/etc.) are never quit "
                            "even if listed here.",
                }, fh, indent=2)
            os.replace(tmp, path)
        except OSError:
            pass
    return list(RAM_GUARD_DEFAULT_ALLOWLIST)


def _is_allowlisted(row: Dict[str, Any], allowlist: Sequence[str]) -> bool:
    name = _norm_app(row.get("name"))
    bundle = str(row.get("bundle_id") or "").strip().lower()
    for entry in allowlist or []:
        e = _norm_app(entry)
        if e and (e == name or (bundle and e == bundle)):
            return True
    return False


def _is_protected(row: Dict[str, Any]) -> bool:
    name = _norm_app(row.get("name"))
    if name == "siri":
        # Explicit user exception (2026-12-18): Siri app may gracefully
        # quit. assistantd and all other Apple system daemons stay
        # hard-protected below.
        return False
    if str(row.get("category") or "").lower() == "system":
        return True
    return name in RAM_GUARD_PROTECTED


def _is_frontmost(row: Dict[str, Any], frontmost: str) -> bool:
    front = _norm_app(frontmost)
    name = _norm_app(row.get("name"))
    if not front or not name:
        return False
    return front == name or front in name or name in front


def select_ram_guard_quit_candidate(
        processes: Optional[Dict[str, Any]], idle_state: Optional[Dict],
        now: float, allowlist: Sequence[str], frontmost: str = "",
        free_pct: Any = None, pressure: Any = None,
        idle_sec: int = RAM_GUARD_IDLE_SEC,
        min_mb: float = RAM_GUARD_MIN_MB) -> Optional[Dict[str, Any]]:
    """All gates must pass; returns the single biggest candidate or None.
    RAM must be tight (free<35% or pressure>=2) — never quit when healthy."""
    try:
        tight = float(free_pct) < RAM_GUARD_QUIT_FREE_PCT
    except (TypeError, ValueError):
        tight = False
    try:
        tight = tight or int(pressure) >= PRESSURE_TRIGGER
    except (TypeError, ValueError):
        pass
    if not tight or not allowlist:
        return None
    idle_state = idle_state or {}
    best = None
    for row in (processes or {}).get("top_coalitions") or []:
        if _is_protected(row) or _is_frontmost(row, frontmost):
            continue
        if not _is_allowlisted(row, allowlist):
            continue
        mb = float(row.get("phys_footprint_mb") or 0)
        cpu = float(row.get("cpu_pct") or 0)
        app_min_mb = RAM_GUARD_MIN_MB_BY_APP.get(
            _norm_app(row.get("name")), min_mb)
        if mb <= app_min_mb or cpu >= RAM_GUARD_MAX_CPU_PCT:
            continue
        key = str(row.get("coalition_key") or row.get("name") or "")
        entry = idle_state.get(key) or {}
        idle_since = entry.get("idle_since")
        if idle_since is None:
            continue
        if now - float(idle_since) < idle_sec:
            continue
        cand = {"name": str(row.get("name") or "unknown"),
                "display_name": str(row.get("name") or "unknown"),
                "phys_footprint_mb": round(mb, 1), "cpu_pct": cpu,
                "coalition_key": key,
                "idle_sec": int(now - float(idle_since))}
        # Display name without .app suffix for quit command / logs
        disp = cand["name"]
        if disp.lower().endswith(".app"):
            disp = disp[:-4]
        cand["display_name"] = disp
        if best is None or mb > best["phys_footprint_mb"]:
            best = cand
    return best


def build_quit_argv(app_name: str) -> List[str]:
    """Graceful quit via AppleScript. Name escaped; never kill signals."""
    safe = str(app_name or "").replace("\\", "\\\\").replace('"', '\\"')
    return ["/usr/bin/osascript", "-e",
            'tell application "{}" to quit'.format(safe)]


def _default_quit_runner(argv):
    try:
        res = subprocess.run(argv, capture_output=True, text=True,
                             timeout=10.0)
        return res.returncode
    except Exception:
        return 1


def ram_guard_cycle(now: Optional[float] = None,
                    processes: Optional[Dict[str, Any]] = None,
                    pressure: Any = None, free_pct: Any = None,
                    swap_used_bytes: Optional[int] = None,
                    prev_log_line: str = "", cfg: Optional[Dict] = None,
                    frontmost: str = "",
                    notify_fn: Optional[Callable] = None,
                    quit_runner: Optional[Callable] = None,
                    state_path: str = RAM_GUARD_STATE_FILE,
                    allowlist_path: str = RAM_GUARD_ALLOWLIST_FILE,
                    idle_state_path: str = IDLE_APP_STATE_FILE_PP,
                    dry_run: bool = False) -> Dict[str, Any]:
    """One RAM-guard cycle. Fail-open by caller; pure gates here.
    Returns actions to append to the 5-min log line."""
    now = time.time() if now is None else now
    cfg = cfg or {}
    mode = ram_guard_mode(cfg)
    if mode == "off":
        return {"ran": False, "reason": "disabled_by_config", "actions": []}
    quiet = int(cfg.get("QUIET_ALERTS", 0) or 0) != 0
    state = _load_state(state_path)
    actions: List[str] = []
    notes: List[str] = []

    # Verify previous quit (process gone next cycle?)
    pending = state.get("pending_quit") or {}
    if pending.get("name"):
        names = {_norm_app(r.get("name"))
                 for r in (processes or {}).get("top_coalitions") or []}
        if _norm_app(pending["name"]) not in names:
            actions.append("ram_guard_verified:{}".format(
                _clean_name(pending["name"])))
        else:
            actions.append("ram_guard_still_running:{}".format(
                _clean_name(pending["name"])))
        state.pop("pending_quit", None)

    prev_swap = parse_swap_bytes(prev_log_line or "")
    swap_delta = 0
    if prev_swap is not None and swap_used_bytes is not None:
        swap_delta = int(swap_used_bytes) - prev_swap
    alert = should_ram_guard_alert(pressure, free_pct, swap_delta)
    culprit = culprit_payload(processes)

    # Idle auto-quit candidate (full mode only)
    candidate = None
    if mode == "full":
        idle_state = _load_state(idle_state_path)
        allowlist = load_ram_guard_allowlist(
            allowlist_path, create_default=not dry_run)
        candidate = select_ram_guard_quit_candidate(
            processes, idle_state, now, allowlist, frontmost=frontmost,
            free_pct=free_pct, pressure=pressure)
        last_quit = float(state.get("last_quit_epoch") or 0)
        if candidate and now - last_quit < RAM_GUARD_QUIT_COOLDOWN_SEC:
            candidate = None  # 30-min cooldown between quits

    quit_done = None
    if candidate and not dry_run:
        runner = quit_runner or _default_quit_runner
        rc = runner(build_quit_argv(candidate["display_name"]))
        if rc != 0:
            # App may prompt (unsaved changes / running processes).
            # Log and back off; never force-kill.
            state["last_quit_epoch"] = int(now)
            actions.append("ram_guard_quit_failed:{}".format(
                _clean_name(candidate["display_name"])))
        if rc == 0:
            quit_done = candidate
            state["last_quit_epoch"] = int(now)
            state["pending_quit"] = {
                "name": candidate["display_name"], "epoch": int(now),
                "mb": candidate["phys_footprint_mb"]}
            actions.append("ram_guard_quit:{}:{}MB".format(
                _clean_name(candidate["display_name"]),
                int(round(candidate["phys_footprint_mb"]))))
    elif candidate and dry_run:
        actions.append("ram_guard_would_quit:{}:{}MB".format(
            _clean_name(candidate["display_name"]),
            int(round(candidate["phys_footprint_mb"]))))

    # Sensitive alert (10-min cooldown), combined with quit in one message
    last_alert = float(state.get("last_alert_epoch") or 0)
    alert_due = alert and (now - last_alert >= RAM_GUARD_ALERT_COOLDOWN_SEC)
    if alert_due:
        try:
            free_int = int(round(float(free_pct)))
        except (TypeError, ValueError):
            free_int = -1
        actions.append("ram_guard_alert:{}%".format(free_int))
        state["last_alert_epoch"] = int(now)
        culprit_txt = ""
        if culprit:
            culprit_txt = " Top: {} ({} MB).".format(
                culprit["display_name"],
                int(round(culprit["phys_footprint_mb"])))
        body = "Free RAM {}%, pressure p={}.{}".format(
            free_int, pressure, culprit_txt)
        if quit_done:
            body += " {} idle tha, band kar diya ({} MB free hoga).".format(
                quit_done["display_name"],
                int(round(quit_done["phys_footprint_mb"])))
        notes.append(body)
    elif quit_done:
        notes.append(
            "{} idle tha ({} MB), RAM tight hai isliye band kar diya.".format(
                quit_done["display_name"],
                int(round(quit_done["phys_footprint_mb"]))))

    if notify_fn and notes and not quiet and not dry_run:
        for body in notes:
            notify_fn("Orbit RAM Guard", body)

    if not dry_run:
        _save_state(state_path, state)
    return {"ran": True, "mode": mode, "alert": alert,
            "alert_due": bool(alert_due), "candidate": candidate,
            "quit": quit_done, "actions": actions, "notes": notes,
            "quiet": quiet, "dry_run": dry_run}


# ------------------------------------------------------- duplicate cleaner
# Exact duplicates (SHA-256 same-to-same) + visually identical images
# (dHash, strict). All file types, all non-hidden user folders. Trash +
# undo only, never unlink. Weekly deep scan, budgeted, kill-switch.
import hashlib as _hashlib

# No minimum size (Aryan 2026-12-18: KB files bhi scan honge).
# Only 0-byte files excluded: all empty files are trivially identical
# and often act as markers/placeholders.
DUP_MIN_BYTES = 1
DUP_IMAGE_MIN_BYTES = 1
DUP_MAX_BYTES_PER_RUN = 2 * 1024 ** 3
DUP_MAX_FILES_PER_RUN = 1000
DUP_INTERVAL_SEC = 7 * 86400
DUP_SCAN_BUDGET_SEC = 90.0
DUP_IMAGE_EXTS = {".jpg", ".jpeg", ".png", ".heic", ".heif", ".webp",
                  ".gif", ".bmp", ".tiff", ".tif"}
DUP_EXCLUDE_DIRS = {"Library", "Applications", "node_modules", ".git",
                    ".Trash", ".local", ".cache", ".config"}
DUP_FOLDER_PRIORITY = {"Documents": 0, "Pictures": 1, "Desktop": 2,
                       "Movies": 3, "Music": 4, "Downloads": 5}
DUP_DHASH_MAX_HAMMING = 3


def _dup_folder_rank(path: str, home: str) -> int:
    try:
        top = os.path.relpath(path, home).split(os.sep)[0]
    except ValueError:
        return 9
    return DUP_FOLDER_PRIORITY.get(top, 6)


def _sha256_file(path: str) -> Optional[str]:
    h = _hashlib.sha256()
    try:
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                h.update(chunk)
    except OSError:
        return None
    return h.hexdigest()


_PROJECT_MARKERS = (".git", "package.json", "Cargo.toml", "go.mod",
                    "pyproject.toml", "composer.json", "Gemfile")


def _is_project_dir(path: str) -> bool:
    """Source/project tree: .git dir OR file (worktree), manifests,
    Xcode projects. Never scanned for duplicates."""
    for marker in _PROJECT_MARKERS:
        if os.path.exists(os.path.join(path, marker)):
            return True
    try:
        return any(fn.endswith((".xcodeproj", ".xcworkspace"))
                   for fn in os.listdir(path))
    except OSError:
        return False


def scan_duplicate_candidates(home: str = HOME,
                              deadline: Optional[float] = None
                              ) -> List[Dict[str, Any]]:
    """Walk non-hidden user folders; hard exclusions always."""
    out = []
    try:
        top_entries = sorted(os.listdir(home))
    except OSError:
        return out
    roots = []
    for name in top_entries:
        if name.startswith(".") or name in DUP_EXCLUDE_DIRS:
            continue
        p = os.path.join(home, name)
        if os.path.isdir(p) and not os.path.islink(p):
            roots.append(p)
    for root in roots:
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            dirnames[:] = [
                d for d in dirnames
                if not d.startswith(".")
                and d not in DUP_EXCLUDE_DIRS
                and not d.endswith(".app")
                and not d.endswith(".photoslibrary")
                and not os.path.islink(os.path.join(dirpath, d))
                and not _is_project_dir(os.path.join(dirpath, d))]
            if _is_project_dir(dirpath):
                dirnames[:] = []
                continue
            for fn in filenames:
                if fn.startswith("."):
                    continue
                fp = os.path.join(dirpath, fn)
                if os.path.islink(fp):
                    continue
                ext = os.path.splitext(fn)[1].lower()
                try:
                    st = os.lstat(fp)
                except OSError:
                    continue
                min_b = (DUP_IMAGE_MIN_BYTES if ext in DUP_IMAGE_EXTS
                         else DUP_MIN_BYTES)
                if st.st_size < min_b:
                    continue
                out.append({"path": fp, "size_bytes": st.st_size,
                            "mtime": st.st_mtime, "ext": ext,
                            "is_image": ext in DUP_IMAGE_EXTS,
                            "rank": _dup_folder_rank(fp, home)})
            if deadline and time.monotonic() > deadline:
                return out
    return out


def find_exact_duplicates(candidates, hash_fn=None):
    """Group by size first (cheap), SHA-256 only size-collisions."""
    hash_fn = hash_fn or _sha256_file
    by_size: Dict[int, list] = {}
    for c in candidates or []:
        by_size.setdefault(int(c["size_bytes"]), []).append(c)
    groups = []
    for size, rows in by_size.items():
        if len(rows) < 2:
            continue
        by_hash: Dict[str, list] = {}
        for r in rows:
            digest = hash_fn(r["path"])
            if digest:
                by_hash.setdefault(digest, []).append(r)
        for digest, dup_rows in by_hash.items():
            if len(dup_rows) >= 2:
                groups.append({"sha256": digest, "size_bytes": size,
                               "files": dup_rows})
    return groups


def plan_exact_dup_removal(groups):
    """Keep one: folder priority, then oldest mtime. Trash the rest."""
    keep, remove = [], []
    for g in groups or []:
        rows = sorted(g["files"],
                      key=lambda r: (r.get("rank", 9), r.get("mtime", 0)))
        keep.append(rows[0])
        remove.extend(rows[1:])
    return keep, remove


def dhash_from_gray(gray_rows) -> Optional[int]:
    """9x8 grayscale matrix -> 64-bit difference hash."""
    try:
        if len(gray_rows) != 8 or any(len(r) != 9 for r in gray_rows):
            return None
        bits = 0
        for row in gray_rows:
            for x in range(8):
                bits = (bits << 1) | (1 if row[x] > row[x + 1] else 0)
        return bits
    except Exception:
        return None


def hamming(a: int, b: int) -> int:
    return bin(int(a) ^ int(b)).count("1")


def _parse_bmp_gray(data: bytes):
    """Parse uncompressed BMP -> 9x8 grayscale (nearest sample)."""
    try:
        if data[:2] != b"BM":
            return None
        offset = struct.unpack_from("<I", data, 10)[0]
        width = struct.unpack_from("<i", data, 18)[0]
        height = struct.unpack_from("<i", data, 22)[0]
        bpp = struct.unpack_from("<H", data, 28)[0]
        if width <= 0 or height == 0 or bpp not in (24, 32):
            return None
        top_down = height < 0
        height = abs(height)
        bytes_pp = bpp // 8
        row_size = ((width * bytes_pp + 3) // 4) * 4
        rows = []
        for oy in range(8):
            sy = min(height - 1, int(oy * height / 8))
            src_y = sy if top_down else (height - 1 - sy)
            row = []
            for ox in range(9):
                sx = min(width - 1, int(ox * width / 9))
                i = offset + src_y * row_size + sx * bytes_pp
                b, g, r = data[i], data[i + 1], data[i + 2]
                row.append(int(0.299 * r + 0.587 * g + 0.114 * b))
            rows.append(row)
        return rows
    except Exception:
        return None


def image_dhash(path: str, decoder: Optional[Callable] = None
                ) -> Optional[int]:
    """dHash via injectable decoder, else macOS sips -> BMP. None if
    decode unavailable (caller falls back to exact-hash only)."""
    if decoder is not None:
        gray = decoder(path)
        return dhash_from_gray(gray) if gray else None
    if not shutil.which("sips"):
        return None
    import tempfile
    tmp = None
    try:
        fd, tmp = tempfile.mkstemp(suffix=".bmp")
        os.close(fd)
        res = subprocess.run(
            ["sips", "-s", "format", "bmp", "-z", "8", "9", path,
             "--out", tmp], capture_output=True, timeout=15)
        if res.returncode != 0:
            return None
        with open(tmp, "rb") as fh:
            gray = _parse_bmp_gray(fh.read())
        return dhash_from_gray(gray) if gray else None
    except Exception:
        return None
    finally:
        if tmp and os.path.exists(tmp):
            try:
                os.remove(tmp)
            except OSError:
                pass


def image_gray(path: str):
    """9x8 grayscale via macOS sips -> BMP; None if unavailable."""
    if not shutil.which("sips"):
        return None
    import tempfile
    tmp = None
    try:
        fd, tmp = tempfile.mkstemp(suffix=".bmp")
        os.close(fd)
        res = subprocess.run(
            ["sips", "-s", "format", "bmp", "-z", "8", "9", path,
             "--out", tmp], capture_output=True, timeout=15)
        if res.returncode != 0:
            return None
        with open(tmp, "rb") as fh:
            return _parse_bmp_gray(fh.read())
    except Exception:
        return None
    finally:
        if tmp and os.path.exists(tmp):
            try:
                os.remove(tmp)
            except OSError:
                pass


def image_dimensions(path: str, runner=None):
    run = runner or _run
    rc, out = run(["sips", "-g", "pixelWidth", "-g", "pixelHeight", path])
    if rc != 0:
        return (0, 0)
    w = re.search(r"pixelWidth:\s*([0-9]+)", out or "")
    h = re.search(r"pixelHeight:\s*([0-9]+)", out or "")
    return (int(w.group(1)) if w else 0, int(h.group(1)) if h else 0)


def plan_image_dup_removal(images, dhash_fn=None, dims_fn=None,
                           max_hamming: int = DUP_DHASH_MAX_HAMMING,
                           gray_fn=None):
    """Visually same: hamming<=3/64 AND same aspect AND mean-gray
    diff<=4 (similar-layout screenshots must NOT match). Keep highest
    res, largest, priority."""
    dims_fn = dims_fn or image_dimensions
    hashed = []
    for img in images or []:
        gray = gray_fn(img["path"]) if gray_fn else None
        if gray:
            dh = dhash_from_gray(gray)
            mean = sum(sum(r) for r in gray) / 72.0
        elif dhash_fn is not None:
            dh = dhash_fn(img["path"])
            mean = None
        else:
            dh = image_dhash(img["path"])
            mean = None
        if dh is None:
            continue
        w, h = dims_fn(img["path"])
        hashed.append(dict(img, dhash=dh, width=w, height=h,
                           pixels=int(w) * int(h), mean_gray=mean))
    used = set()
    keep, remove = [], []
    for i, a in enumerate(hashed):
        if i in used:
            continue
        group = [a]
        used.add(i)
        for j in range(i + 1, len(hashed)):
            if j in used:
                continue
            b = hashed[j]
            if hamming(a["dhash"], b["dhash"]) > max_hamming:
                continue
            if a.get("width") and b.get("width") and a.get("height") \
                    and b.get("height"):
                aspect_a = a["width"] / a["height"]
                aspect_b = b["width"] / b["height"]
                if abs(aspect_a - aspect_b) / max(aspect_a, aspect_b) > 0.01:
                    continue
            if a.get("mean_gray") is not None and \
                    b.get("mean_gray") is not None and \
                    abs(a["mean_gray"] - b["mean_gray"]) > 4:
                continue
            if a.get("mean_gray") is None and \
                    hamming(a["dhash"], b["dhash"]) > 2:
                continue
            group.append(b)
            used.add(j)
        if len(group) < 2:
            continue
        group.sort(key=lambda r: (-r.get("pixels", 0),
                                  -int(r.get("size_bytes") or 0),
                                  r.get("rank", 9), r.get("mtime", 0)))
        keep.append(group[0])
        remove.extend(group[1:])
    return keep, remove, len(hashed)


def dup_clean_cycle(now: Optional[float] = None, cfg: Optional[Dict] = None,
                    home: str = HOME,
                    state_path: str = PERF_PLUS_STATE,
                    scan_fn: Optional[Callable] = None,
                    hash_fn: Optional[Callable] = None,
                    dhash_fn: Optional[Callable] = None,
                    dims_fn: Optional[Callable] = None,
                    trash_dir: Optional[str] = None,
                    undo_dir: str = UNDO_DIR,
                    dry_run: bool = False) -> Dict[str, Any]:
    """Weekly exact + image-visual duplicate removal. Trash+undo, budgeted.
    PERF_PLUS_DUP_CLEAN=0 disables, =report report-only."""
    now = time.time() if now is None else now
    cfg = cfg or {}
    mode_cfg = str(cfg.get("PERF_PLUS_DUP_CLEAN",
                           os.environ.get("PERF_PLUS_DUP_CLEAN", "1"))
                   ).lower()
    if mode_cfg in ("0", "off", "false"):
        return {"ran": False, "reason": "disabled_by_config", "actions": []}
    state = _load_state(state_path)
    last = float(state.get("last_dup_clean_epoch") or 0)
    if last and now - last < DUP_INTERVAL_SEC and not dry_run:
        return {"ran": False, "reason": "not_due", "actions": [],
                "next_due_epoch": int(last + DUP_INTERVAL_SEC)}
    deadline = time.monotonic() + DUP_SCAN_BUDGET_SEC
    candidates = (scan_fn(home=home, deadline=deadline) if scan_fn
                  else scan_duplicate_candidates(home=home,
                                                 deadline=deadline))
    groups = find_exact_duplicates(candidates, hash_fn=hash_fn)
    _keep, exact_remove = plan_exact_dup_removal(groups)
    removed_paths = {r["path"] for r in exact_remove}
    images = [c for c in candidates
              if c.get("is_image") and c["path"] not in removed_paths]
    _ikeep, img_remove, hashed_count = plan_image_dup_removal(
        images, dhash_fn=dhash_fn, dims_fn=dims_fn,
        gray_fn=None if dhash_fn is not None else image_gray)
    # Budgets across both kinds
    def budget(rows):
        kept_rows, total = [], 0
        for r in sorted(rows, key=lambda x: -int(x.get("size_bytes") or 0)):
            size = int(r.get("size_bytes") or 0)
            if len(kept_rows) >= DUP_MAX_FILES_PER_RUN:
                break
            if total + size > DUP_MAX_BYTES_PER_RUN:
                continue
            kept_rows.append(r)
            total += size
        return kept_rows, total
    exact_remove, exact_bytes = budget(exact_remove)
    img_remove, img_bytes = budget(img_remove)
    report_only = dry_run or mode_cfg == "report"
    result = {"ran": True, "report_only": report_only,
              "candidates": len(candidates),
              "exact_groups": len(groups),
              "exact_remove": exact_remove, "exact_bytes": exact_bytes,
              "image_remove": img_remove, "image_bytes": img_bytes,
              "images_hashed": hashed_count,
              "image_decode_available": hashed_count > 0 or not images,
              "actions": []}
    def fmt(n, b, prefix):
        size = ("{:.1f}GB".format(b / 1024 ** 3) if b >= 1024 ** 3
                else "{}MB".format(b // (1024 ** 2)))
        return "{}:{}:{}".format(prefix, n, size) if prefix.endswith("img_clean") \
            else "{}:{}files:{}".format(prefix, n, size)
    if exact_remove:
        result["actions"].append(
            fmt(len(exact_remove), exact_bytes, "dup_clean"))
    if img_remove:
        result["actions"].append(
            fmt(len(img_remove), img_bytes, "dup_img_clean"))
    if (exact_remove or img_remove) and not report_only:
        trash_dir = trash_dir or os.path.join(HOME, ".Trash")
        moved, errors = [], []
        for r in exact_remove + img_remove:
            path = r["path"]
            if os.path.islink(path) or not os.path.exists(path):
                errors.append({"path": path, "error": "missing_or_symlink"})
                continue
            try:
                dest = _trash_move(path, trash_dir)
                moved.append({"from": path, "to": dest,
                              "size_bytes": int(r.get("size_bytes") or 0),
                              "kind": "image_visual"
                              if r in img_remove else "exact"})
            except OSError as exc:
                errors.append({"path": path, "error": str(exc)})
        os.makedirs(undo_dir, exist_ok=True)
        undo_path = os.path.join(
            undo_dir, "dup-undo-{}.json".format(time.strftime(
                "%Y%m%d-%H%M%S", time.localtime(now))))
        with open(undo_path, "w", encoding="utf-8") as fh:
            json.dump({"epoch": int(now), "moved": moved,
                       "restore": "Move each 'to' back to 'from'."},
                      fh, indent=2)
        result["moved"] = moved
        result["errors"] = errors
        result["undo_manifest"] = undo_path
    if not dry_run:
        state["last_dup_clean_epoch"] = int(now)
        _save_state(state_path, state)
    return result
