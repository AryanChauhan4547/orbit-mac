"""ORBIT Intelligence additions (2026-12-18, S+ milestone).

Strictly additive, stdlib-only, offline-first, fail-open. Implements:
emergency stop, action lifecycle records (Observe->Analyze->Predict->
Cross-check->Act->Measure->Verify->Rollback), RAM growth/leak trend,
runaway CPU detection, battery drain anomaly, storage growth prediction,
network jitter/loss diagnostics (report-only), self-healing checks
(config validation, DB integrity, corrupted-state fallback, circuit
breaker), security confidence tiers, duplicate incremental index, and a
dashboard data section that labels observed/estimated/unavailable.
No placebo actions: this module observes, predicts and reports; removal
still goes through perf_plus cross-check gate only.
"""

import json
import os
import re
import sqlite3
import statistics
import time
from typing import Any, Callable, Dict, List, Optional, Sequence

HOME = os.path.expanduser("~")
SHARE_DIR = os.path.join(HOME, ".local", "share", "sys-optimizer")
LIFECYCLE_FILE = os.path.join(SHARE_DIR, "lifecycle.jsonl")
INTEL_STATE = os.path.join(SHARE_DIR, "intelligence_state.json")
DUP_INDEX_FILE = os.path.join(SHARE_DIR, "dup_index.json")
LIFECYCLE_MAX_BYTES = 1024 * 1024


# ------------------------------------------------------------ emergency stop
def emergency_stop_active(cfg: Optional[Dict] = None,
                          env: Optional[Dict] = None) -> bool:
    """PERF_PLUS_EMERGENCY_STOP=1 (env or cfg) pauses all auto actions."""
    env = os.environ if env is None else env
    if str(env.get("PERF_PLUS_EMERGENCY_STOP", "")).strip() == "1":
        return True
    if cfg and str(cfg.get("PERF_PLUS_EMERGENCY_STOP", "")).strip() == "1":
        return True
    return False


# ------------------------------------------------------------ lifecycle log
LIFECYCLE_STAGES = ("observe", "analyze", "predict", "crosscheck", "act",
                    "measure", "verify", "rollback")


def lifecycle_record(action: str, stages: Dict[str, Any],
                     now: Optional[float] = None) -> Dict[str, Any]:
    rec = {"epoch": int(now or time.time()), "action": str(action)}
    for stage in LIFECYCLE_STAGES:
        if stage in stages:
            rec[stage] = stages[stage]
    return rec


def append_lifecycle(rec: Dict[str, Any], path: str = LIFECYCLE_FILE,
                     max_bytes: int = LIFECYCLE_MAX_BYTES) -> bool:
    """Bounded append-only JSONL; rotates by truncation to last half."""
    try:
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        if os.path.isfile(path) and os.path.getsize(path) > max_bytes:
            with open(path, encoding="utf-8", errors="ignore") as fh:
                lines = fh.readlines()
            keep = lines[len(lines) // 2:]
            tmp = path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                fh.writelines(keep)
            os.replace(tmp, path)
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, separators=(",", ":")) + "\n")
        return True
    except OSError:
        return False


# ------------------------------------------------------------ trend analysis
def _slope_per_hour(samples: Sequence[Sequence[float]]) -> Optional[float]:
    """Least-squares slope (units/hour) for [(epoch, value), ...]."""
    pts = [(float(t), float(v)) for t, v in samples if v is not None]
    if len(pts) < 3:
        return None
    t0 = pts[0][0]
    xs = [(t - t0) / 3600.0 for t, _ in pts]
    ys = [v for _, v in pts]
    if max(xs) <= 0:
        return None
    mx, my = statistics.fmean(xs), statistics.fmean(ys)
    den = sum((x - mx) ** 2 for x in xs)
    if den == 0:
        return None
    return sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / den


def ram_growth_trend(samples: Sequence[Sequence[float]],
                     leak_mb_per_hour: float = 100.0) -> Dict[str, Any]:
    """samples: [(epoch, phys_footprint_mb)] for one app."""
    slope = _slope_per_hour(samples)
    if slope is None:
        return {"status": "insufficient_data", "slope_mb_per_hour": None}
    first = float(samples[0][1]); last = float(samples[-1][1])
    growing = slope >= leak_mb_per_hour and last > first * 1.2
    return {"status": "possible_leak" if growing else "stable",
            "slope_mb_per_hour": round(slope, 1),
            "first_mb": first, "last_mb": last,
            "severity": "high" if slope >= 300 else
                        "medium" if growing else "low"}


def culprit_notification(name: str, mb: float, reason: str,
                         severity: str, recommendation: str) -> Dict[str, str]:
    return {"title": "Orbit: {} memory pressure".format(severity),
            "body": "{} using {:.0f}MB. Reason: {}. Recommended: {}"
                    .format(name, mb, reason, recommendation)}


def runaway_cpu(processes: Optional[Dict[str, Any]],
                cpu_threshold: float = 150.0,
                sustained_samples: int = 3) -> List[Dict[str, Any]]:
    """Processes above threshold; caller supplies sustained history count
    via row['sustained'] when available."""
    out = []
    rows = (processes or {}).get("top_coalitions") or \
        (processes or {}).get("top_apps") or []
    for row in rows:
        cpu = float(row.get("cpu_pct") or 0)
        if cpu >= cpu_threshold and \
                int(row.get("sustained") or sustained_samples) >= sustained_samples:
            out.append({"name": row.get("name"), "cpu_pct": cpu,
                        "category": row.get("category"),
                        "action": "notify_only"})
    return out


def battery_drain_anomaly(samples: Sequence[Sequence[float]],
                          baseline_pct_per_hour: float = 8.0) -> Dict[str, Any]:
    """samples: [(epoch, battery_pct)] while on battery."""
    slope = _slope_per_hour(samples)
    if slope is None:
        return {"status": "insufficient_data", "drain_pct_per_hour": None}
    drain = -slope
    return {"status": "anomaly" if drain > baseline_pct_per_hour * 1.5
            else "normal",
            "drain_pct_per_hour": round(drain, 2),
            "baseline_pct_per_hour": baseline_pct_per_hour}


def storage_growth_prediction(samples: Sequence[Sequence[float]],
                              free_gb_now: float) -> Dict[str, Any]:
    """samples: [(epoch, used_gb)]; predicts days until disk full."""
    slope = _slope_per_hour(samples)
    if slope is None or slope <= 0:
        return {"status": "stable_or_insufficient",
                "growth_gb_per_day": None if slope is None
                else round(slope * 24, 3),
                "days_until_full": None}
    per_day = slope * 24
    return {"status": "growing", "growth_gb_per_day": round(per_day, 3),
            "days_until_full": round(free_gb_now / per_day, 1)
            if per_day > 0 else None}


# ------------------------------------------------------------ network diag
def parse_ping_output(text: str) -> Dict[str, Any]:
    """Parse macOS ping summary; report-only diagnostics."""
    loss = re.search(r"(\d+(?:\.\d+)?)% packet loss", text or "")
    rtt = re.search(r"min/avg/max/(?:stddev|mdev) = "
                    r"([\d.]+)/([\d.]+)/([\d.]+)/([\d.]+)", text or "")
    if not loss and not rtt:
        return {"status": "unavailable"}
    out: Dict[str, Any] = {"status": "observed",
                           "packet_loss_pct": float(loss.group(1))
                           if loss else None}
    if rtt:
        out.update({"rtt_min_ms": float(rtt.group(1)),
                    "rtt_avg_ms": float(rtt.group(2)),
                    "rtt_max_ms": float(rtt.group(3)),
                    "jitter_ms": float(rtt.group(4))})
    loss_pct = out["packet_loss_pct"] or 0
    jitter = out.get("jitter_ms") or 0
    out["bottleneck_hint"] = (
        "packet_loss" if loss_pct >= 5 else
        "jitter_wifi_or_isp" if jitter >= 20 else
        "latency" if (out.get("rtt_avg_ms") or 0) >= 150 else "healthy")
    return out


# ------------------------------------------------------------ self-healing
def validate_config(cfg: Dict[str, Any],
                    known_keys: Optional[Sequence[str]] = None) -> Dict[str, Any]:
    problems = []
    for key, value in (cfg or {}).items():
        if known_keys is not None and key not in known_keys:
            problems.append("unknown_key:{}".format(key))
        if isinstance(value, str) and "\x00" in value:
            problems.append("nul_byte:{}".format(key))
    return {"ok": not problems, "problems": problems}


def db_integrity_check(db_path: str) -> Dict[str, Any]:
    if not os.path.isfile(db_path):
        return {"status": "missing", "ok": False}
    try:
        conn = sqlite3.connect("file:{}?mode=ro".format(db_path), uri=True)
        try:
            row = conn.execute("PRAGMA quick_check").fetchone()
        finally:
            conn.close()
        ok = bool(row) and str(row[0]).lower() == "ok"
        return {"status": "ok" if ok else "corrupt", "ok": ok,
                "detail": str(row[0]) if row else None}
    except sqlite3.Error as exc:
        return {"status": "error", "ok": False, "detail": str(exc)}


def load_state_safe(path: str, default: Optional[Dict] = None) -> Dict[str, Any]:
    """Corrupted state falls back to default, never crashes the loop."""
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else dict(default or {})
    except (OSError, ValueError):
        return dict(default or {})


def circuit_breaker(state: Dict[str, Any], key: str, now: float,
                    max_failures: int = 3,
                    cooldown_sec: float = 3600) -> Dict[str, Any]:
    """Repeated failure prevention: open breaker skips the action."""
    entry = dict(state.get(key) or {})
    failures = int(entry.get("failures") or 0)
    last = float(entry.get("last_failure") or 0)
    if failures >= max_failures and now - last < cooldown_sec:
        return {"allowed": False, "reason": "circuit_open",
                "retry_after_sec": int(cooldown_sec - (now - last))}
    return {"allowed": True, "reason": "closed"}


def circuit_record(state: Dict[str, Any], key: str, success: bool,
                   now: float) -> Dict[str, Any]:
    new = dict(state)
    if success:
        new[key] = {"failures": 0, "last_failure": 0}
    else:
        entry = dict(new.get(key) or {})
        new[key] = {"failures": int(entry.get("failures") or 0) + 1,
                    "last_failure": now}
    return new


# ------------------------------------------------------------ security tiers
def security_confidence(signals: Sequence[str]) -> Dict[str, Any]:
    """Confidence tiers: low record, medium notify, high approval,
    verified quarantine. Single weak signal never quarantines."""
    hard = {"miner_pattern", "reverse_shell", "credential_access",
            "tmp_persistence", "unsigned_plus_network"}
    medium = {"new_launch_agent", "new_listening_port", "dns_change",
              "hosts_change", "proxy_change", "new_browser_extension",
              "shell_profile_change", "ssh_keys_change"}
    sig = set(signals or [])
    hard_hits = sig & hard
    med_hits = sig & medium
    if len(hard_hits) >= 2 or (hard_hits and med_hits):
        tier, action = "verified", "quarantine"
    elif hard_hits or len(med_hits) >= 2:
        tier, action = "high", "approval"
    elif med_hits:
        tier, action = "medium", "notify"
    else:
        tier, action = "low", "record"
    return {"tier": tier, "action": action,
            "hard_signals": sorted(hard_hits),
            "medium_signals": sorted(med_hits)}


# ------------------------------------------------------------ dup index
def dup_index_lookup(index: Dict[str, Any], path: str, size: int,
                     mtime: float) -> Optional[str]:
    entry = (index or {}).get(path)
    if entry and entry.get("size") == size and \
            abs(float(entry.get("mtime") or 0) - mtime) < 1.0:
        return entry.get("sha256")
    return None


def dup_index_update(index: Dict[str, Any], path: str, size: int,
                     mtime: float, sha256: str,
                     max_entries: int = 20000) -> Dict[str, Any]:
    new = dict(index or {})
    new[path] = {"size": size, "mtime": mtime, "sha256": sha256}
    if len(new) > max_entries:  # bounded: drop oldest-inserted
        for key in list(new.keys())[:len(new) - max_entries]:
            del new[key]
    return new


# ------------------------------------------------------------ dashboard data
def dashboard_section(state: Dict[str, Any]) -> Dict[str, Any]:
    """Real data only; every value labelled observed/estimated/unavailable."""
    def labelled(key, kind="observed"):
        value = (state or {}).get(key)
        return {"value": value,
                "kind": kind if value is not None else "unavailable"}
    return {
        "security_alerts": labelled("security_alerts"),
        "duplicate_results": labelled("duplicate_results"),
        "undo_center": labelled("undo_manifests"),
        "action_explanations": labelled("recent_actions"),
        "storage_growth": labelled("storage_prediction", "estimated"),
        "battery_drain": labelled("battery_drain", "estimated"),
        "network": labelled("network_diag"),
    }


# ------------------------------------------------------------ cycle hook
def intelligence_cycle(now: Optional[float] = None,
                       cfg: Optional[Dict] = None,
                       telemetry: Optional[Dict] = None,
                       processes: Optional[Dict] = None,
                       state_path: str = INTEL_STATE,
                       lifecycle_path: str = LIFECYCLE_FILE,
                       notify_fn: Optional[Callable] = None) -> Dict[str, Any]:
    """Fail-open 5-min hook: observe/predict/report only, no removal."""
    now = now or time.time()
    if emergency_stop_active(cfg):
        return {"actions": ["emergency_stop"], "paused": True}
    state = load_state_safe(state_path)
    actions: List[str] = []
    tel = telemetry or {}

    # RAM growth history per top app (bounded samples)
    history = dict(state.get("ram_history") or {})
    rows = (processes or {}).get("top_coalitions") or \
        (processes or {}).get("top_apps") or []
    for row in rows[:5]:
        name = str(row.get("name") or "unknown")
        mb = float(row.get("phys_footprint_mb") or 0)
        if mb <= 0:
            continue
        samples = list(history.get(name) or [])
        samples.append([now, mb])
        history[name] = samples[-72:]  # ~6h at 5-min cycles
        trend = ram_growth_trend(history[name])
        if trend["status"] == "possible_leak":
            actions.append("ram_leak_suspect:{}".format(name))
            if notify_fn:
                note = culprit_notification(
                    name, mb,
                    "growing {:.0f}MB/hour".format(
                        trend["slope_mb_per_hour"] or 0),
                    trend["severity"],
                    "restart {} when convenient".format(name))
                notify_fn(note["title"], note["body"])
    state["ram_history"] = history

    for item in runaway_cpu(processes):
        actions.append("runaway_cpu:{}".format(item["name"]))

    # Battery + storage samples from telemetry when present
    batt = tel.get("battery_pct")
    if batt is not None:
        samples = list(state.get("battery_samples") or [])
        samples.append([now, float(batt)])
        state["battery_samples"] = samples[-288:]
        drain = battery_drain_anomaly(state["battery_samples"])
        if drain["status"] == "anomaly":
            actions.append("battery_drain_anomaly")
    disk_free = tel.get("disk_free_gb")
    disk_total = tel.get("disk_total_gb")
    if disk_free is not None and disk_total:
        samples = list(state.get("storage_samples") or [])
        samples.append([now, float(disk_total) - float(disk_free)])
        state["storage_samples"] = samples[-2016:]  # ~7 days
        state["storage_prediction"] = storage_growth_prediction(
            state["storage_samples"], float(disk_free))

    append_lifecycle(lifecycle_record(
        "intelligence_cycle",
        {"observe": {"apps": len(rows)},
         "analyze": {"actions": actions},
         "predict": state.get("storage_prediction"),
         "act": "report_only", "verify": "ok"}, now=now),
        path=lifecycle_path)
    try:
        os.makedirs(os.path.dirname(state_path) or ".", exist_ok=True)
        tmp = state_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(state, fh)
        os.replace(tmp, state_path)
    except OSError:
        pass
    return {"actions": actions, "paused": False}
