"""Adaptive Governor profiles and atomic runtime configuration sync for sys-auto-optimize and docker wrapper."""

import json
import os
import re
import stat
import sqlite3
import time
from typing import Any, Dict, List, Optional, Tuple

from sys_optimizer import core as _core
from sys_optimizer.core import HOME, atomic_write_text

RUNTIME_CONF = getattr(_core, "RUNTIME_CONF", os.path.join(HOME, ".config", "sys-optimizer.runtime"))

_PROFILES: Dict[str, Dict[str, Any]] = {
    "eco": {
        "name": "eco",
        "aliases": ["battery_saver"],
        "description": "Maximize battery endurance: short 30s Colima idle, 12h heavy pass interval, defer heavy scans on battery.",
        "idle_seconds": 30,
        "heavy_interval": 43200,
        "quiet_alerts": False,
        "auto_clean": True,
    },
    "balanced": {
        "name": "balanced",
        "aliases": ["normal"],
        "description": "Default adaptive profile: 90s Colima idle grace, 6h heavy pass cadence, balanced responsiveness.",
        "idle_seconds": 90,
        "heavy_interval": 21600,
        "quiet_alerts": False,
        "auto_clean": True,
    },
    "performance": {
        "name": "performance",
        "aliases": [],
        "description": "AC-optimized profile: 300s Colima warm grace, full telemetry cadence, normal 6h heavy cleanup.",
        "idle_seconds": 300,
        "heavy_interval": 21600,
        "quiet_alerts": False,
        "auto_clean": True,
    },
    "heavy_dev": {
        "name": "heavy_dev",
        "aliases": [],
        "description": "Protects active Docker/build sessions: 600s Colima idle grace and 8h heavy cleanup interval.",
        "idle_seconds": 600,
        "heavy_interval": 28800,
        "quiet_alerts": False,
        "auto_clean": True,
    },
    "maintenance": {
        "name": "maintenance",
        "aliases": [],
        "description": "Prioritizes safe space reclamation and log hygiene: 45s Colima idle and 1h heavy pass interval.",
        "idle_seconds": 45,
        "heavy_interval": 3600,
        "quiet_alerts": False,
        "auto_clean": True,
    },
    "diagnostic": {
        "name": "diagnostic",
        "aliases": [],
        "description": "Observation posture: 120s Colima idle, 6h interval, suppresses automatic cleanups for forensics.",
        "idle_seconds": 120,
        "heavy_interval": 21600,
        "quiet_alerts": False,
        "auto_clean": False,
    },
    "silent": {
        "name": "silent",
        "aliases": [],
        "description": "Quiet presentation/focus mode: suppresses desktop notifications while keeping 60s Colima idle guard.",
        "idle_seconds": 60,
        "heavy_interval": 43200,
        "quiet_alerts": True,
        "auto_clean": True,
    },
}

_ALIAS_MAP: Dict[str, str] = {}
for _pname, _pdata in _PROFILES.items():
    _ALIAS_MAP[_pname] = _pname
    for _al in _pdata["aliases"]:
        _ALIAS_MAP[_al] = _pname


def _ro_query(conn: Optional[sqlite3.Connection], sql: str, params: Tuple[Any, ...] = ()) -> List[sqlite3.Row]:
    if conn is None:
        return []
    try:
        return conn.execute(sql, params).fetchall()
    except sqlite3.Error:
        return []


def _resolve_profile_name(name: str) -> Optional[str]:
    if not name:
        return None
    norm = name.strip().lower().replace("-", "_")
    return _ALIAS_MAP.get(norm)


def list_profiles() -> List[Dict[str, Any]]:
    """List all supported Governor profiles and accepted aliases."""
    return [dict(v) for v in _PROFILES.values()]


def _read_runtime_conf(path: str = RUNTIME_CONF) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    if not os.path.isfile(path):
        return out
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            for ln in f:
                m = re.match(r"^\s*([A-Z0-9_]+)\s*=\s*['\"]?([^'\"\n#]+?)['\"]?\s*$", ln)
                if m:
                    out[m.group(1)] = m.group(2).strip()
    except OSError:
        pass
    return out


def recommend_profile(live: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Recommend an adaptive Governor profile from live telemetry or snapshot."""
    if not live:
        return {
            "profile": "balanced",
            "reason": "No live telemetry supplied; defaulting to balanced",
            "settings": dict(_PROFILES["balanced"]),
        }

    tel = live.get("telemetry") if "telemetry" in live else live
    disk = tel.get("disk") or {}
    pwr = tel.get("power") or {}
    sysload = tel.get("sysload") or {}
    mem = tel.get("memory") or {}
    cpu = tel.get("cpu") or {}
    col = live.get("colima") or (live.get("services") or {}).get("colima") or {}

    on_batt = bool(pwr.get("on_battery", False))
    batt_pct = pwr.get("battery_pct")
    lpm = int(pwr.get("low_power_mode") or 0)
    therm_ok = bool(sysload.get("thermal_healthy", True))
    vm_p = int(mem.get("vm_pressure_level") or 1)
    ncpu = max(1, int(cpu.get("hw_ncpu") or 8))
    load_1m = float(cpu.get("load_1m") or 0.0)

    if disk.get("critical"):
        prof = "maintenance"
        reason = f"APFS disk space critical ({disk.get('avail_gib')} GiB free)"
    elif not therm_ok or lpm == 1 or (on_batt and batt_pct is not None and batt_pct <= 30):
        prof = "eco"
        reason = "Thermal elevation, Low Power Mode, or battery <= 30%"
    elif col.get("running") and int(col.get("active_docker_cmds") or 0) > 0:
        prof = "heavy_dev"
        reason = "Active Docker/Colima workload detected"
    elif not on_batt and (load_1m / ncpu >= 0.85 or vm_p == 1 and col.get("running")):
        prof = "performance"
        reason = "AC power with active developer/container workload"
    else:
        prof = "balanced"
        reason = "Healthy thermal, memory, and disk posture"

    return {
        "profile": prof,
        "reason": reason,
        "settings": dict(_PROFILES[prof]),
    }


def _profile_values(name):
    spec = _PROFILES[name]
    return {"GOVERNOR_PROFILE": name, "IDLE_SECONDS": spec["idle_seconds"],
            "HEAVY_INTERVAL": spec["heavy_interval"], "QUIET_ALERTS": int(spec["quiet_alerts"]),
            "AUTO_CLEAN": int(spec["auto_clean"])}


def _runtime_image(path, max_bytes=65536):
    """Bounded snapshot of this application's regular runtime file; never follow links."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as file:
        st = os.fstat(file.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
            raise OSError("runtime file unavailable")
        data = file.read(max_bytes + 1)
        if len(data) != st.st_size or os.fstat(file.fileno()).st_mtime_ns != st.st_mtime_ns:
            raise OSError("runtime file changed")
        current = os.stat(path, follow_symlinks=False)
        if (current.st_dev, current.st_ino) != (st.st_dev, st.st_ino):
            raise OSError("runtime file replaced")
        return (st.st_dev, st.st_ino, st.st_mtime_ns, stat.S_IMODE(st.st_mode), data)


def switch_policy_block_reason(cfg, requested_profile=None, conf_path=None, env=None):
    """Only restrict profile writes: current owner off/emergency overrides a planned switch."""
    switches = frozenset(("ORBIT_GOVERNOR_ENABLED", "PERF_PLUS_GOVERNOR_AUTO"))
    emergency = frozenset(("ORBIT_EMERGENCY_DISABLE", "PERF_PLUS_EMERGENCY_STOP"))
    keys = switches | emergency | {"AUTO_CLEAN"}
    enabling_clean = bool(requested_profile in _PROFILES and _PROFILES[requested_profile]["auto_clean"])
    def flag(v):
        if type(v) is bool:
            return v
        if type(v) is int and v in (0, 1):
            return bool(v)
        if isinstance(v, str):
            v = v.strip().lower()
            if v in ("1","on","true","yes"):
                return True
            if v in ("0","off","false","no"):
                return False
        return None
    def blocked(key,val):
        if key in switches and flag(val) is not True:
            return "disabled_or_unknown"
        if key in emergency and flag(val) is not False:
            return "emergency_setting_active_or_unknown"
        if key == "AUTO_CLEAN" and enabling_clean and flag(val) is not True:
            return "explicit_cleanup_off_or_unknown"
        return None
    env = os.environ if env is None else env
    # The effective cfg may reflect an existing diagnostic *runtime* value.
    # Only explicit base/env cleanup preference can veto leaving that profile.
    for source, relevant in ((cfg, switches | emergency), (env, keys)):
        for key in relevant:
            if key in source:
                reason = blocked(key, source[key])
                if reason:
                    return reason
    try:
        img = _runtime_image(_core.CONF_FILE if conf_path is None else conf_path)
        if img is None:
            return None
        seen = set()
        from sys_optimizer.cleanup_policy import preference_text
        for line in preference_text(img[4]).splitlines():
            keymatch = re.match(r"\s*(?:export\s+)?([A-Z_0-9]+)\b", line)
            if not keymatch or keymatch.group(1) not in keys:
                continue
            key = keymatch.group(1)
            if key == "AUTO_CLEAN" and not enabling_clean:
                continue
            val = re.fullmatch(r"""\s*[A-Z0-9_]+\s*=\s*(?:(["'])([a-zA-Z0-9]+)\1|([a-zA-Z0-9]+))\s*(?:#.*)?""", line)
            reason = blocked(key, (val.group(2) or val.group(3)) if val and key not in seen else None)
            if reason:
                return reason
            seen.add(key)
        return None
    except (OSError,ValueError):
        return "disabled_or_unknown"


def switch_policy_allowed(cfg, conf_path=None, env=None):
    return switch_policy_block_reason(cfg, conf_path=conf_path, env=env) is None


def _runtime_observation():
    try:
        image = _runtime_image(RUNTIME_CONF)
        if image is None:
            return "not_configured", None
        raw = _core.load_runtime_config(RUNTIME_CONF)
        name = _resolve_profile_name(raw.get("GOVERNOR_PROFILE") or "")
        if name:
            wanted = _profile_values(name)
            consumed = _core.load_config(runtime_path=RUNTIME_CONF)
            if (all(raw.get(k) == str(v) and consumed.get(k) == v for k, v in wanted.items())
                    and _runtime_image(RUNTIME_CONF) == image):
                return "observed", name
        return "unverified", None
    except (OSError, ValueError, TypeError):
        return "unavailable", None


def get_active_profile(ro_conn=None, live=None):
    """Never promote an intended DB value or a live recommendation to observed runtime."""
    row = None
    db_status = "unavailable"
    try:
        if ro_conn is not None:
            row = ro_conn.execute("SELECT active_profile, mode, updated_epoch, reason, overrides_json "
                                  "FROM governor_state WHERE id=1").fetchone()
            db_status = "observed" if row else "absent"
    except sqlite3.Error:
        pass
    recorded = _resolve_profile_name(row[0]) if row and isinstance(row[0], str) else None
    default_record = bool(row and recorded == "balanced" and row[1] == "auto" and row[3] == "m3_reconcile")
    status, active = _runtime_observation()
    if status == "observed":
        consistency = ("matched" if recorded == active else "drift" if recorded is not None
                       else "runtime_only" if db_status == "absent" else "database_unavailable")
    elif status == "not_configured" and (default_record or db_status == "absent"):
        consistency = "not_configured"
    elif status == "not_configured" and recorded:
        consistency = "drift"
    else:
        consistency = "unverified"
    try:
        overrides = json.loads(row[4] or "{}") if row else {}
        epoch = int(row[2]) if row else 0
    except (ValueError, TypeError):
        overrides, epoch, consistency = {}, 0, "unverified"
    settings = dict(_PROFILES[active]) if active else {}
    return {"active_profile": active, "profile": active, "recorded_profile": recorded,
            "runtime_status": status, "database_status": db_status, "consistency": consistency,
            "mode": (row[1] if row else "auto"), "source": ("runtime_conf" if active else status),
            "updated_epoch": epoch, "reason": row[3] if row else status,
            "description": settings.get("description"), "idle_seconds": settings.get("idle_seconds"),
            "heavy_interval": settings.get("heavy_interval"), "overrides": overrides, "settings": settings,
            "runtime_conf_path": RUNTIME_CONF, "runtime_conf_present": status not in ("not_configured", "unavailable"),
            "recommended": recommend_profile(live) if live is not None else None}


def _receipt_matches(db, expected, event_id, event):
    row = db.execute("SELECT active_profile,mode,updated_epoch,reason FROM governor_state WHERE id=1").fetchone()
    evt = db.execute("SELECT epoch,ts_iso,domain,kind,severity,summary,detail_json "
                     "FROM timeline_events WHERE id=?", (event_id,)).fetchone()
    return bool(row and tuple(row) == expected and evt and tuple(evt) == event)


def _undo_runtime_if_same(before, published, requested):
    """Best effort only on the app-owned image we actually observed, under the writer lock."""
    try:
        current = _runtime_image(RUNTIME_CONF)
        if current == before:
            return "previous_image_observed"
        if published is None or current != published or current[4] != requested:
            return "unconfirmed_or_changed"
        if before is None:
            os.unlink(RUNTIME_CONF)
        else:
            atomic_write_text(RUNTIME_CONF, before[4].decode("utf-8"), mode=before[3])
        final = _runtime_image(RUNTIME_CONF)
        if ((before is None and final is None) or
                (before is not None and final is not None and before[3:] == final[3:])):
            return "previous_image_observed"
    except (OSError, ValueError):
        pass
    return "unconfirmed_or_changed"


def set_profile(rw_conn, profile_name, reason="manual", dry_run=False, *, admission=None, user_selected=False):
    """Confirm consumed runtime and an independently committed row/event, not performance.

    SQLite and a configuration file do not share a crash-atomic transaction. Split
    observations are exposed on read; compensation is never inferred from a failed write.
    Never commit caller-owned work.
    """
    canonical = _resolve_profile_name(profile_name)
    if canonical is None:
        return {"ok": False, "error": "Unknown profile: {}".format(profile_name)}
    spec = dict(_PROFILES[canonical]); now = int(time.time())
    mode = "manual" if user_selected is True or reason == "manual" else "auto"
    values = _profile_values(canonical)
    content = ("# Managed atomically by ORBIT governor.py\n" +
               "".join('{}={}\n'.format(k, '"{}"'.format(v) if k == "GOVERNOR_PROFILE" else v)
                       for k, v in values.items()))
    raw = content.encode("utf-8")
    out = {"ok": False, "requested_profile": canonical, "dry_run": bool(dry_run), "mode": mode,
           "reason": reason, "runtime_conf_path": RUNTIME_CONF, "settings": spec,
           "database_receipt": "not_committed", "runtime_write": "not_attempted",
           "compensation": "not_needed"}
    if dry_run:
        return dict(out, ok=True, runtime_preview=content)
    if rw_conn is None or rw_conn.in_transaction:
        return dict(out, error="caller_transaction_active" if rw_conn is not None else "database_unavailable")
    tx = committed = attempted = False
    before = published = reader = None
    failure = "database_unavailable"
    try:
        from pathlib import Path
        loc = next(r[2] for r in rw_conn.execute("PRAGMA database_list") if r[1] == "main")
        if not loc:
            return dict(out, error="independent_database_unavailable")
        reader = sqlite3.connect(Path(loc).resolve().as_uri() + "?mode=ro", uri=True, timeout=1)
        reader.execute("PRAGMA query_only=ON")
        failure = "runtime_unavailable"
        before = _runtime_image(RUNTIME_CONF)
        if before:
            before[4].decode("utf-8")
        failure = "database_stage_failed"
        rw_conn.execute("BEGIN IMMEDIATE"); tx = True
        expected = (canonical, mode, now, reason)
        rw_conn.execute("INSERT INTO governor_state(id,active_profile,mode,updated_epoch,reason,overrides_json)"
                        " VALUES(1,?,?,?,?,'{}') ON CONFLICT(id) DO UPDATE SET"
                        " active_profile=excluded.active_profile,mode=excluded.mode,"
                        " updated_epoch=excluded.updated_epoch,reason=excluded.reason", expected)
        event = (now, time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)), "governor", "profile_change",
                 "info", "Governor profile set to '{}' ({})".format(canonical, reason),
                 json.dumps({"profile": canonical, "idle_seconds": spec["idle_seconds"]}, separators=(",", ":")))
        cursor = rw_conn.execute("INSERT INTO timeline_events(epoch,ts_iso,domain,kind,severity,summary,detail_json)"
                                 " VALUES(?,?,?,?,?,?,?)", event)
        eid = cursor.lastrowid
        if cursor.rowcount != 1 or not _receipt_matches(rw_conn, expected, eid, event):
            raise ValueError("receipt mismatch")
        failure = "admission_changed"
        if admission is not None and admission() is not True:
            raise ValueError("admission changed")
        failure = "runtime_changed"
        if _runtime_image(RUNTIME_CONF) != before:
            raise ValueError("source changed")
        attempted = True; out["runtime_write"] = "attempt_unconfirmed"; failure = "runtime_write_failed"
        atomic_write_text(RUNTIME_CONF, content, mode=before[3] if before is not None else 0o644)
        failure = "runtime_readback_failed"
        published = _runtime_image(RUNTIME_CONF)
        if not published or published[4] != raw or _runtime_observation() != ("observed", canonical):
            raise ValueError("config not observed")
        out["runtime_write"] = "observed"
        failure = "database_commit_failed"
        rw_conn.execute("COMMIT"); committed = True; tx = False
        out["database_receipt"] = "commit_returned_unverified"
        failure = "independent_readback_failed"
        if not _receipt_matches(reader, expected, eid, event):
            raise ValueError("committed row or event not observed")
        out["database_receipt"] = "independently_observed"
        if _runtime_image(RUNTIME_CONF) != published or _runtime_observation() != ("observed", canonical):
            failure = "runtime_changed_after_commit"
            raise ValueError("runtime changed")
        return dict(out, ok=True, active_profile=canonical, updated_epoch=now)
    except Exception:
        # A commit may raise after ending its transaction. Do not invent a rollback.
        if tx and not rw_conn.in_transaction:
            out["database_receipt"] = "transaction_outcome_unconfirmed"
        if tx and rw_conn.in_transaction:
            try:
                rw_conn.execute("ROLLBACK"); tx = False
            except sqlite3.Error:
                out["database_receipt"] = "rollback_unconfirmed"
        if attempted:
            out["compensation"] = ("not_attempted_after_commit_or_unknown" if committed or tx
                                   else _undo_runtime_if_same(before, published, raw))
        status, active = _runtime_observation()
        return dict(out, error=failure, active_profile=active, runtime_status=status)
    finally:
        if tx and rw_conn.in_transaction:
            try:
                rw_conn.execute("ROLLBACK")
            except sqlite3.Error:
                # The transaction belongs to this operation. Refuse to leave a
                # partial transaction for a generic caller to commit on close.
                rw_conn.close()
        if reader is not None:
            reader.close()


# ---------------------------------------------------------------------------
# ORBIT 2.0 M3: Adaptive Smoothness-First Governor & Admission Control
# ---------------------------------------------------------------------------

GOVERNOR_STATES = (
    "NORMAL",
    "RECOVERY",
    "CONSERVE",
    "LOW_POWER",
    "MEMORY_PROTECT",
    "THERMAL_PROTECT",
)

STATE_PRIORITY: Dict[str, int] = {
    "NORMAL": 10,
    "RECOVERY": 20,
    "CONSERVE": 70,
    "LOW_POWER": 80,
    "MEMORY_PROTECT": 90,
    "THERMAL_PROTECT": 100,
}

_THERMAL_RANK: Dict[str, int] = {
    "nominal": 0,
    "fair": 1,
    "serious": 2,
    "critical": 3,
}

MAX_DEFERRED_TASKS = 32
DEFAULT_DEFER_TTL_SEC = 21600
DEFAULT_MAX_RETRIES = 3
DEFAULT_STARVATION_SEC = 3600
DEFAULT_RECOVERY_MIN_OBS = 2
MAX_TASK_LEDGER_ENTRIES = 64
_KV_GOV_SM_KEY = "orbit_m3_governor_sm"
_KV_DEFER_QUEUE_KEY = "orbit_m3_deferred_tasks"
_KV_EXECUTED_TOKENS_KEY = "orbit_m3_executed_tokens"
_KV_TASK_LEDGER_KEY = "orbit_m3_task_ledger"
_KV_CIRCUIT_BREAKER_KEY = "orbit_m6_circuit_breaker"
TASK_STATES = ("pending", "admitted", "running", "completed", "failed", "expired", "uncertain")


def _parse_thermal_rank(tel: Dict[str, Any]) -> Optional[int]:
    sl = tel.get("sysload") or {}
    raw = sl.get("thermal_state") or sl.get("thermal")
    if isinstance(raw, str):
        norm = raw.strip().lower()
        for key, rank in _THERMAL_RANK.items():
            if key in norm:
                return rank
    if sl.get("thermal_healthy") is False:
        return 2
    if sl.get("thermal_healthy") is True:
        return 0
    return None


def extract_telemetry_signals(
    live: Optional[Dict[str, Any]],
    now_epoch: Optional[int] = None,
) -> Dict[str, Any]:
    """Extract normalized signals with explicit validity and provenance; never invent missing fields."""
    now = int(time.time()) if now_epoch is None else int(now_epoch)
    if not live or not isinstance(live, dict):
        return {
            "available": False,
            "stale": True,
            "validity": "missing",
            "age_sec": None,
            "missing_fields": ["cpu", "memory", "power", "thermal"],
            "provenance": {},
        }

    tel = live.get("telemetry") if isinstance(live.get("telemetry"), dict) else live
    epoch = tel.get("epoch") or live.get("epoch")
    age_sec: Optional[int] = None
    stale = False
    if isinstance(epoch, (int, float)) and epoch > 0:
        age_sec = max(0, now - int(epoch))
        stale = age_sec > 600
    elif epoch is not None:
        return {
            "available": False,
            "stale": True,
            "validity": "invalid",
            "age_sec": None,
            "missing_fields": ["epoch"],
            "provenance": {},
        }

    cpu = tel.get("cpu") or {}
    mem = tel.get("memory") or {}
    pwr = tel.get("power") or {}
    ncpu = cpu.get("hw_ncpu")
    load_1m = cpu.get("load_1m")
    load_ratio: Optional[float] = None
    if isinstance(load_1m, (int, float)) and isinstance(ncpu, int) and ncpu > 0 and load_1m >= 0:
        load_ratio = round(float(load_1m) / float(ncpu), 3)

    cpu_busy = cpu.get("busy_pct")
    if not isinstance(cpu_busy, (int, float)) or cpu_busy < 0 or cpu_busy > 100:
        cpu_busy = None

    vm_pressure = mem.get("vm_pressure_level")
    if not isinstance(vm_pressure, int) or vm_pressure not in (1, 2, 4):
        vm_pressure = None

    free_pct = mem.get("free_pct")
    if not isinstance(free_pct, (int, float)) or free_pct < 0 or free_pct > 100:
        free_pct = None

    on_battery = pwr.get("on_battery")
    if not isinstance(on_battery, bool):
        on_battery = None

    batt_pct = pwr.get("battery_pct")
    if not isinstance(batt_pct, (int, float)) or batt_pct < 0 or batt_pct > 100:
        batt_pct = None

    lpm = pwr.get("low_power_mode")
    low_power_mode = bool(lpm == 1) if lpm is not None else None

    therm_rank = _parse_thermal_rank(tel)
    missing_fields: List[str] = []
    provenance: Dict[str, str] = {}
    if load_ratio is None and cpu_busy is None:
        missing_fields.append("cpu")
    else:
        provenance["cpu"] = "sysctl_load/cpu_usage"
    if vm_pressure is None:
        missing_fields.append("memory")
    else:
        provenance["memory"] = "vm_pressure_level"
    if on_battery is None and batt_pct is None and low_power_mode is None:
        missing_fields.append("power")
    else:
        provenance["power"] = "pmset_power"
    if therm_rank is None:
        missing_fields.append("thermal")
    else:
        provenance["thermal"] = "sysload_thermal"

    present_count = 4 - len(missing_fields)
    has_any = present_count > 0
    if not has_any:
        validity = "missing"
    elif stale:
        validity = "stale"
    elif missing_fields:
        validity = "partial"
    else:
        validity = "valid"

    return {
        "available": has_any and not stale,
        "stale": stale or not has_any,
        "validity": validity,
        "missing_fields": missing_fields,
        "provenance": provenance,
        "age_sec": age_sec,
        "load_ratio": load_ratio,
        "cpu_busy_pct": float(cpu_busy) if cpu_busy is not None else None,
        "vm_pressure_level": vm_pressure,
        "free_pct": float(free_pct) if free_pct is not None else None,
        "on_battery": on_battery,
        "battery_pct": float(batt_pct) if batt_pct is not None else None,
        "low_power_mode": low_power_mode,
        "thermal_rank": therm_rank,
        "power_source": "battery" if on_battery else ("ac" if on_battery is False else "unknown"),
    }


def classify_target_state(
    signals: Dict[str, Any],
    current_state: str,
    cfg: Optional[Dict[str, Any]] = None,
) -> Tuple[str, str, Optional[str], Optional[float], bool]:
    """Determine highest-priority target state with hysteresis, returning (state, reason, metric, value, emergency)."""
    c = cfg or getattr(_core, "DEFAULT_CONF", {})
    if not signals.get("available"):
        return current_state if current_state in GOVERNOR_STATES else "NORMAL", "telemetry_unavailable_hold", None, None, False

    therm_act_rank = _THERMAL_RANK.get(str(c.get("ORBIT_THERMAL_ACTIVATE", "fair")).lower(), 1)
    therm_rec_rank = _THERMAL_RANK.get(str(c.get("ORBIT_THERMAL_RECOVER", "nominal")).lower(), 0)
    mem_act = int(c.get("ORBIT_MEM_PRESSURE_ACTIVATE", 2))
    mem_rec = int(c.get("ORBIT_MEM_PRESSURE_RECOVER", 1))
    batt_act = float(c.get("ORBIT_BATT_ACTIVATE_PCT", 25))
    batt_rec = float(c.get("ORBIT_BATT_RECOVER_PCT", 32))
    cpu_act = float(c.get("ORBIT_CPU_ACTIVATE_RATIO", 0.85))
    cpu_rec = float(c.get("ORBIT_CPU_RECOVER_RATIO", 0.60))

    tr = signals.get("thermal_rank")
    vp = signals.get("vm_pressure_level")
    lpm = signals.get("low_power_mode")
    on_batt = signals.get("on_battery")
    bp = signals.get("battery_pct")
    lr = signals.get("load_ratio")
    cb = signals.get("cpu_busy_pct")

    # 1. Priority-ordered activation checks
    if tr is not None and (tr >= therm_act_rank if current_state != "THERMAL_PROTECT" else tr > therm_rec_rank):
        return "THERMAL_PROTECT", f"thermal_rank={tr}", "thermal_rank", float(tr), tr >= 2

    if vp is not None and (vp >= mem_act if current_state != "MEMORY_PROTECT" else vp > mem_rec):
        return "MEMORY_PROTECT", f"vm_pressure_level={vp}", "vm_pressure_level", float(vp), vp >= 4

    if lpm is True or (on_batt is True and bp is not None and (bp <= batt_act if current_state != "LOW_POWER" else bp < batt_rec)):
        val = bp if bp is not None else (1.0 if lpm else 0.0)
        return "LOW_POWER", "low_power_mode_or_low_battery", "battery_pct", float(val), False

    cpu_hot = (lr is not None and lr >= cpu_act) or (cb is not None and cb >= 80.0)
    cpu_still_warm = (lr is not None and lr > cpu_rec) or (cb is not None and cb > 65.0)
    if (cpu_hot if current_state != "CONSERVE" else cpu_still_warm):
        metric_val = lr if lr is not None else cb
        return "CONSERVE", f"cpu_load_ratio={lr}", "load_ratio", float(metric_val or 0.0), False

    # 2. Recovery hysteresis: protective states step into RECOVERY before NORMAL
    if current_state in ("THERMAL_PROTECT", "MEMORY_PROTECT", "LOW_POWER", "CONSERVE"):
        return "RECOVERY", f"recovering_from_{current_state}", None, None, False

    return "NORMAL", "nominal_telemetry", None, None, False


def step_governor_state_machine(
    sm_state: Optional[Dict[str, Any]],
    live: Optional[Dict[str, Any]],
    cfg: Optional[Dict[str, Any]] = None,
    now_epoch: Optional[int] = None,
) -> Dict[str, Any]:
    """Advance the deterministic smoothness-first state machine with observation-based recovery."""
    c = cfg or getattr(_core, "DEFAULT_CONF", {})
    now = int(time.time()) if now_epoch is None else int(now_epoch)
    prev = dict(sm_state or {})
    cur = prev.get("state") if prev.get("state") in GOVERNOR_STATES else "NORMAL"
    entered = int(prev.get("entered_epoch") or now)
    pend_state = prev.get("pending_state")
    pend_since = int(prev.get("pending_since") or now)
    rec_obs = int(prev.get("recovery_obs_count") or 0)
    last_obs_epoch = int(prev.get("last_obs_epoch") or 0)

    if int(c.get("ORBIT_GOVERNOR_ENABLED", 1)) == 0:
        return {
            "state": "NORMAL",
            "previous_state": cur,
            "transitioned": False,
            "reason": "governor_disabled",
            "entered_epoch": entered,
            "pending_state": None,
            "pending_since": None,
            "recovery_obs_count": 0,
            "last_obs_epoch": now,
            "signals": extract_telemetry_signals(live, now_epoch=now),
        }

    signals = extract_telemetry_signals(live, now_epoch=now)
    obs_epoch = now
    tel_obj = (live.get("telemetry") if isinstance(live, dict) and isinstance(live.get("telemetry"), dict) else live) if isinstance(live, dict) else {}
    if isinstance(tel_obj, dict) and isinstance(tel_obj.get("epoch"), (int, float)) and tel_obj.get("epoch") > 0:
        obs_epoch = int(tel_obj["epoch"])
    out_of_order = last_obs_epoch > 0 and obs_epoch <= last_obs_epoch

    if not signals.get("available") or signals.get("validity") in ("missing", "stale", "invalid") or out_of_order:
        # Check A & B: unreliable or out-of-order telemetry holds current state & resets recovery qualification
        fail_reason = "telemetry_out_of_order_hold" if out_of_order else f"telemetry_{signals.get('validity', 'unavailable')}_hold"
        return {
            "state": cur,
            "previous_state": cur,
            "transitioned": False,
            "reason": fail_reason,
            "entered_epoch": entered,
            "pending_state": None,
            "pending_since": None,
            "recovery_obs_count": 0,
            "last_obs_epoch": last_obs_epoch,
            "telemetry_failure_reason": fail_reason,
            "signals": signals,
        }

    target, reason, metric, metric_val, emergency = classify_target_state(signals, cur, cfg=c)

    debounce_sec = int(c.get("ORBIT_GOVERNOR_DEBOUNCE_SEC", 60))
    min_res_sec = int(c.get("ORBIT_GOVERNOR_MIN_RESIDENCE_SEC", 120))
    rec_hyst_sec = int(c.get("ORBIT_RECOVERY_HYSTERESIS_SEC", 90))
    rec_min_obs = max(1, int(c.get("ORBIT_RECOVERY_MIN_OBS", DEFAULT_RECOVERY_MIN_OBS)))

    if target == cur:
        # Reset recovery count if not in RECOVERY
        next_rec_obs = rec_obs if cur == "RECOVERY" else 0
        return {
            "state": cur,
            "previous_state": cur,
            "transitioned": False,
            "reason": reason,
            "trigger_metric": metric,
            "trigger_value": metric_val,
            "entered_epoch": entered,
            "pending_state": None,
            "pending_since": None,
            "recovery_obs_count": next_rec_obs,
            "last_obs_epoch": obs_epoch,
            "signals": signals,
        }

    # New candidate state observed
    if pend_state != target:
        pend_state = target
        pend_since = now

    # Check B: observation-based recovery qualification in RECOVERY -> NORMAL
    if cur == "RECOVERY" and target == "NORMAL":
        if signals.get("validity") == "valid":
            rec_obs += 1
        else:
            rec_obs = 0
        required_wait = max(debounce_sec, rec_hyst_sec)
        obs_ok = rec_obs >= rec_min_obs
    else:
        # Any protective condition resets recovery qualification
        if STATE_PRIORITY.get(target, 0) >= STATE_PRIORITY["CONSERVE"]:
            rec_obs = 0
        required_wait = debounce_sec
        obs_ok = True

    residence_ok = (now - entered) >= min_res_sec
    debounce_ok = (now - pend_since) >= required_wait
    escalating = STATE_PRIORITY.get(target, 0) > STATE_PRIORITY.get(cur, 0)

    if emergency or (debounce_ok and obs_ok and (residence_ok or escalating)):
        return {
            "state": target,
            "previous_state": cur,
            "transitioned": True,
            "reason": reason if not emergency else f"emergency:{reason}",
            "trigger_metric": metric,
            "trigger_value": metric_val,
            "duration_in_prev_sec": max(0, now - entered),
            "entered_epoch": now,
            "pending_state": None,
            "pending_since": None,
            "recovery_obs_count": 0,
            "last_obs_epoch": obs_epoch,
            "signals": signals,
        }

    return {
        "state": cur,
        "previous_state": cur,
        "transitioned": False,
        "reason": f"debouncing:{cur}->{target}",
        "trigger_metric": metric,
        "trigger_value": metric_val,
        "entered_epoch": entered,
        "pending_state": pend_state,
        "pending_since": pend_since,
        "recovery_obs_count": rec_obs,
        "last_obs_epoch": obs_epoch,
        "signals": signals,
    }


def record_governor_transition(
    rw_conn: Optional[sqlite3.Connection],
    from_mode: str,
    to_mode: str,
    reason: str,
    trigger_metric: Optional[str] = None,
    trigger_value: Optional[float] = None,
    signals: Optional[Dict[str, Any]] = None,
    duration_in_prev_sec: int = 0,
    meta: Optional[Dict[str, Any]] = None,
    now_epoch: Optional[int] = None,
) -> bool:
    """Persist a governor state transition to V4 governor_transitions when state actually changed."""
    if rw_conn is None or not from_mode or not to_mode or from_mode == to_mode:
        return False
    now = int(time.time()) if now_epoch is None else int(now_epoch)
    sig = signals or {}
    therm = str(sig.get("thermal_rank")) if sig.get("thermal_rank") is not None else None
    mp = str(sig.get("vm_pressure_level")) if sig.get("vm_pressure_level") is not None else None
    pwr_src = sig.get("power_source")
    try:
        rw_conn.execute(
            """
            INSERT INTO governor_transitions(
                epoch, from_mode, to_mode, reason, trigger_metric, trigger_value,
                power_source, thermal_state, memory_pressure, duration_in_prev_sec, meta_json
            ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                now,
                from_mode,
                to_mode,
                reason,
                trigger_metric,
                trigger_value,
                pwr_src,
                therm,
                mp,
                int(max(0, duration_in_prev_sec)),
                json.dumps(meta or {}, separators=(",", ":")),
            ),
        )
        rw_conn.commit()
        return True
    except sqlite3.Error:
        try:
            rw_conn.rollback()
        except sqlite3.Error:
            pass
        return False


def get_governor_transitions(
    ro_conn: Optional[sqlite3.Connection],
    limit: int = 20,
) -> List[Dict[str, Any]]:
    """Read recent state transitions from V4 governor_transitions."""
    rows = _ro_query(
        ro_conn,
        """
        SELECT id, epoch, from_mode, to_mode, reason, trigger_metric, trigger_value,
               power_source, thermal_state, memory_pressure, duration_in_prev_sec, meta_json
        FROM governor_transitions
        ORDER BY epoch DESC, id DESC
        LIMIT ?
        """,
        (max(1, int(limit)),),
    )
    out: List[Dict[str, Any]] = []
    for r in rows:
        d = dict(r)
        try:
            d["meta"] = json.loads(d.pop("meta_json") or "{}")
        except ValueError:
            d["meta"] = {}
        out.append(d)
    return out


def evaluate_admission(
    task_name: str,
    priority: str = "normal",
    governor_state: str = "NORMAL",
    cfg: Optional[Dict[str, Any]] = None,
    defer_queue: Optional[List[Dict[str, Any]]] = None,
    now_epoch: Optional[int] = None,
    exec_id: Optional[str] = None,
    executed_tokens: Optional[Dict[str, int]] = None,
    task_ledger: Optional[Dict[str, Dict[str, Any]]] = None,
    telemetry_valid: bool = True,
    telemetry_independent_safe: bool = False,
    ttl_sec: int = DEFAULT_DEFER_TTL_SEC,
    max_retries: int = DEFAULT_MAX_RETRIES,
) -> Dict[str, Any]:
    """Decide whether an ORBIT background task should be admitted or deferred (Checks A & C)."""
    c = cfg or getattr(_core, "DEFAULT_CONF", {})
    now = int(time.time()) if now_epoch is None else int(now_epoch)
    prio = priority.strip().lower()
    if prio == "heavy":
        prio = "low"
    if prio not in ("critical", "high", "normal", "low"):
        prio = "normal"

    # Check C: Durable ledger & token idempotency (never resume uncertain/running/completed)
    if exec_id and task_ledger is not None and exec_id in task_ledger:
        l_state = task_ledger[exec_id].get("status")
        if l_state in ("completed", "running", "admitted"):
            return {"task": task_name, "priority": prio, "state": governor_state, "decision": "skip_duplicate", "reason": f"ledger_{l_state}"}
        if l_state == "uncertain":
            return {"task": task_name, "priority": prio, "state": governor_state, "decision": "hold_uncertain", "reason": "uncertain_previous_execution"}

    if exec_id and executed_tokens is not None and exec_id in executed_tokens:
        return {
            "task": task_name,
            "priority": prio,
            "state": governor_state,
            "decision": "skip_duplicate",
            "reason": "already_executed",
        }

    if int(c.get("ORBIT_ADMISSION_CONTROL", 1)) == 0:
        return {"task": task_name, "priority": prio, "decision": "admit", "reason": "admission_control_disabled"}

    st = governor_state if governor_state in GOVERNOR_STATES else "NORMAL"
    decision = "admit"
    reason = f"state_{st.lower()}_allows_{prio}"

    if prio == "critical":
        decision = "admit"
        reason = "critical_protected"
    elif _core.is_emergency_disabled(c):
        return {
            "task": task_name,
            "priority": prio,
            "state": st,
            "decision": "defer",
            "reason": "emergency_disable_active",
        }
    elif prio in ("low", "normal") and not check_orbit_resource_budget(c)["ok"]:
        return {
            "task": task_name,
            "priority": prio,
            "state": st,
            "decision": "defer",
            "reason": "orbit_self_budget_exceeded",
        }
    elif not telemetry_valid:
        if telemetry_independent_safe:
            decision = "admit"
            reason = "telemetry_independent_safe"
        else:
            decision = "defer"
            reason = "deferred_telemetry_unavailable"
    elif st in ("THERMAL_PROTECT", "MEMORY_PROTECT"):
        decision = "defer"
        reason = f"deferred_{prio}_under_{st.lower()}"
    elif st in ("LOW_POWER", "CONSERVE") and prio in ("normal", "low"):
        decision = "defer"
        reason = f"deferred_{prio}_under_{st.lower()}"
    elif st == "RECOVERY" and prio == "low":
        decision = "defer"
        reason = "deferred_low_under_recovery"

    if decision == "defer" and defer_queue is not None:
        existing = next((it for it in defer_queue if it.get("task") == task_name), None)
        if existing is not None:
            existing["defer_count"] = int(existing.get("defer_count", 1)) + 1
            existing["state"] = st
        else:
            eid = exec_id or f"{task_name}:{now}"
            if task_ledger is not None:
                pruned = _prune_task_ledger(task_ledger)
                task_ledger.clear()
                task_ledger.update(pruned)
                if eid not in task_ledger and _protected_ledger_count(task_ledger) >= MAX_TASK_LEDGER_ENTRIES:
                    return {
                        "task": task_name,
                        "priority": prio,
                        "state": st,
                        "decision": "defer",
                        "reason": "task_ledger_capacity_exhausted",
                    }
            if len(defer_queue) >= MAX_DEFERRED_TASKS:
                defer_queue.pop(0)
            defer_queue.append({
                "task": task_name,
                "priority": prio,
                "task_status": "pending",
                "deferred_epoch": now,
                "expires_epoch": now + max(60, int(ttl_sec)),
                "retries": 0,
                "max_retries": max(1, int(max_retries)),
                "defer_count": 1,
                "exec_id": eid,
                "telemetry_independent_safe": bool(telemetry_independent_safe),
                "state": st,
            })
            if task_ledger is not None:
                task_ledger[eid] = {"task": task_name, "status": "pending", "updated_epoch": now, "pid": os.getpid()}

    return {"task": task_name, "priority": prio, "state": st, "decision": decision, "reason": reason}


def reevaluate_deferred(
    defer_queue: List[Dict[str, Any]],
    governor_state: str = "NORMAL",
    cfg: Optional[Dict[str, Any]] = None,
    now_epoch: Optional[int] = None,
    executed_tokens: Optional[Dict[str, int]] = None,
    task_ledger: Optional[Dict[str, Dict[str, Any]]] = None,
    telemetry_valid: bool = True,
    starvation_sec: int = DEFAULT_STARVATION_SEC,
) -> Dict[str, Any]:
    """Re-evaluate queued deferred ORBIT workloads with expiration, retry caps, uncertain guards, and starvation prevention."""
    now = int(time.time()) if now_epoch is None else int(now_epoch)
    resumed: List[Dict[str, Any]] = []
    remaining: List[Dict[str, Any]] = []
    expired: List[Dict[str, Any]] = []
    dropped: List[Dict[str, Any]] = []

    for item in defer_queue:
        task = str(item.get("task", "unknown"))
        prio = str(item.get("priority", "normal")).lower()
        exp_at = int(item.get("expires_epoch") or (int(item.get("deferred_epoch") or now) + DEFAULT_DEFER_TTL_SEC))
        retries = int(item.get("retries") or 0)
        max_r = int(item.get("max_retries") or DEFAULT_MAX_RETRIES)
        exec_id = item.get("exec_id")
        tis = bool(item.get("telemetry_independent_safe", False))

        if now > exp_at:
            if exec_id and task_ledger is not None:
                task_ledger[exec_id] = {"task": task, "status": "expired", "updated_epoch": now}
            expired.append({**item, "task_status": "expired", "status": "expired"})
            continue
        if retries >= max_r:
            if exec_id and task_ledger is not None:
                task_ledger[exec_id] = {"task": task, "status": "failed", "updated_epoch": now}
            dropped.append({**item, "task_status": "failed", "status": "max_retries_exceeded"})
            continue
        if exec_id and task_ledger is not None and task_ledger.get(exec_id, {}).get("status") == "uncertain":
            dropped.append({**item, "task_status": "uncertain", "status": "uncertain_execution_held"})
            continue
        if exec_id and executed_tokens is not None and exec_id in executed_tokens:
            dropped.append({**item, "task_status": "completed", "status": "already_executed"})
            continue

        eff_prio = prio
        waited = max(0, now - int(item.get("deferred_epoch") or now))
        starved = False
        if telemetry_valid and waited >= starvation_sec and governor_state not in ("THERMAL_PROTECT", "MEMORY_PROTECT"):
            if prio == "low":
                eff_prio = "normal"
                starved = True
            elif prio == "normal":
                eff_prio = "high"
                starved = True

        res = evaluate_admission(
            task,
            priority=eff_prio,
            governor_state=governor_state,
            cfg=cfg,
            defer_queue=None,
            now_epoch=now,
            exec_id=exec_id,
            executed_tokens=executed_tokens,
            task_ledger=task_ledger,
            telemetry_valid=telemetry_valid,
            telemetry_independent_safe=tis,
        )
        if res["decision"] == "admit":
            if exec_id and executed_tokens is not None:
                executed_tokens[exec_id] = now
            if exec_id and task_ledger is not None:
                task_ledger[exec_id] = {"task": task, "status": "admitted", "updated_epoch": now, "pid": os.getpid()}
            resumed.append({
                **item,
                "task_status": "admitted",
                "effective_priority": eff_prio,
                "starvation_promoted": starved,
                "decision": "resume",
                "reason": res["reason"],
            })
        else:
            item["retries"] = retries + 1
            if item["retries"] >= max_r:
                if exec_id and task_ledger is not None:
                    task_ledger[exec_id] = {"task": task, "status": "failed", "updated_epoch": now}
                dropped.append({**item, "task_status": "failed", "status": "max_retries_exceeded"})
            else:
                remaining.append(item)

    defer_queue[:] = remaining
    return {"resumed": resumed, "remaining": list(remaining), "expired": expired, "dropped": dropped}


def _protected_ledger_count(ledger: Dict[str, Dict[str, Any]]) -> int:
    """Count active/uncertain ledger entries that must never be evicted."""
    return sum(
        1 for v in ledger.values()
        if isinstance(v, dict) and v.get("status") in ("pending", "admitted", "running", "uncertain")
    )


def _prune_task_ledger(ledger: Dict[str, Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    """Keep bounded ledger while NEVER evicting active pending/admitted/running/uncertain entries."""
    if len(ledger) <= MAX_TASK_LEDGER_ENTRIES:
        return dict(ledger)
    protected = {k: v for k, v in ledger.items() if v.get("status") in ("pending", "admitted", "running", "uncertain")}
    finished = sorted(
        ((k, v) for k, v in ledger.items() if k not in protected),
        key=lambda kv: int(kv[1].get("updated_epoch") or 0),
        reverse=True,
    )
    keep_slots = max(0, MAX_TASK_LEDGER_ENTRIES - len(protected))
    out = dict(protected)
    for k, v in finished[:keep_slots]:
        out[k] = v
    return out


def reconcile_uncertain_tasks(ledger: Dict[str, Dict[str, Any]], current_pid: Optional[int] = None, now_epoch: Optional[int] = None) -> int:
    """Mark any task left in 'running' from a dead/previous PID as 'uncertain' on restart."""
    pid_now = os.getpid() if current_pid is None else int(current_pid)
    now = int(time.time()) if now_epoch is None else int(now_epoch)
    marked = 0
    for eid, entry in ledger.items():
        if entry.get("status") == "running" and int(entry.get("pid") or -1) != pid_now:
            entry["status"] = "uncertain"
            entry["updated_epoch"] = now
            marked += 1
    return marked


def mark_task_state(
    rw_conn: Optional[sqlite3.Connection],
    task_name: str,
    exec_id: str,
    status: str,
    now_epoch: Optional[int] = None,
) -> bool:
    """Persist durable task lifecycle state (running/completed/failed) into V4 kv_cache without exceeding 64 protected entries."""
    if rw_conn is None or status not in TASK_STATES:
        return False
    now = int(time.time()) if now_epoch is None else int(now_epoch)
    try:
        raw = _core.get_cached(rw_conn, _KV_TASK_LEDGER_KEY)
        ledger = raw if isinstance(raw, dict) else {}
        ledger = _prune_task_ledger(ledger)
        if exec_id not in ledger and _protected_ledger_count(ledger) >= MAX_TASK_LEDGER_ENTRIES:
            return False
        ledger[exec_id] = {"task": task_name, "status": status, "updated_epoch": now, "pid": os.getpid()}
        ledger = _prune_task_ledger(ledger)
        _core.set_cached(rw_conn, _KV_TASK_LEDGER_KEY, 604800, ledger)
        return True
    except Exception:
        return False


def is_orbit_managed_pid(
    pid: int,
    uid: Optional[int] = None,
    cmdline: Optional[str] = None,
    ppid: Optional[int] = None,
    start_time: Optional[str] = None,
    expected_start_time: Optional[str] = None,
    my_uid: Optional[int] = None,
) -> bool:
    """Strictly verify ORBIT process ownership via UID, ancestry, lifecycle start_time, and command path.

    ``my_uid`` is injectable for tests simulating a macOS GUI user (501)
    on a root test runner; production defaults to ``os.getuid()``.
    A uid-0 process is never Orbit-managed: Orbit is a per-user
    LaunchAgent, so a root-owned lookalike must not be trusted even
    when this process itself happens to run as root.
    """
    if not isinstance(pid, int) or pid <= 1:
        return False
    effective_my_uid = os.getuid() if my_uid is None else my_uid
    if uid is None or uid == 0 or uid != effective_my_uid:
        return False
    if expected_start_time is not None and start_time != expected_start_time:
        return False
    if pid == os.getpid():
        return True
    ancestry_ok = (ppid is not None and ppid == os.getpid())
    cmd_ok = bool(cmdline and ("sys-auto-optimize" in cmdline.lower() or "sys_optimizer" in cmdline.lower()))
    return ancestry_ok and cmd_ok if (ppid is not None and cmdline is not None) else (ancestry_ok or cmd_ok)


def _reconcile_governor_sm(rw_conn: Optional[sqlite3.Connection]) -> Dict[str, Any]:
    """Reconcile M3 governor state from kv_cache, governor_state, and latest governor_transitions."""
    if rw_conn is None:
        return {}
    raw_sm = _core.get_cached(rw_conn, _KV_GOV_SM_KEY)
    if isinstance(raw_sm, dict) and raw_sm.get("state") in GOVERNOR_STATES:
        return raw_sm

    # Fallback reconciliation after restart/cache-expiry using governor_state + governor_transitions
    try:
        gs_rows = _ro_query(rw_conn, "SELECT overrides_json, updated_epoch FROM governor_state WHERE id = 1")
        if gs_rows:
            ov = json.loads(gs_rows[0]["overrides_json"] or "{}")
            if isinstance(ov, dict) and ov.get("m3_state") in GOVERNOR_STATES:
                return {
                    "state": ov["m3_state"],
                    "entered_epoch": int(ov.get("m3_entered_epoch") or gs_rows[0]["updated_epoch"] or int(time.time())),
                    "reason": "reconciled_from_governor_state",
                }
        tr_rows = get_governor_transitions(rw_conn, limit=1)
        if tr_rows and tr_rows[0].get("to_mode") in GOVERNOR_STATES:
            return {
                "state": tr_rows[0]["to_mode"],
                "entered_epoch": int(tr_rows[0]["epoch"]),
                "reason": "reconciled_from_transitions",
            }
    except Exception:
        pass
    return {}


def evaluate_governor_step(
    rw_conn: Optional[sqlite3.Connection],
    cfg: Optional[Dict[str, Any]],
    live: Optional[Dict[str, Any]],
    now_epoch: Optional[int] = None,
) -> Dict[str, Any]:
    """Reconcile persisted M3 state-machine & task-ledger context, step it, and persist transition if changed."""
    sm_prev = _reconcile_governor_sm(rw_conn)
    defer_q: List[Dict[str, Any]] = []
    exec_tokens: Dict[str, int] = {}
    task_ledger: Dict[str, Dict[str, Any]] = {}
    if rw_conn is not None:
        raw_dq = _core.get_cached(rw_conn, _KV_DEFER_QUEUE_KEY)
        if isinstance(raw_dq, list):
            defer_q = raw_dq
        raw_et = _core.get_cached(rw_conn, _KV_EXECUTED_TOKENS_KEY)
        if isinstance(raw_et, dict):
            exec_tokens = raw_et
        raw_tl = _core.get_cached(rw_conn, _KV_TASK_LEDGER_KEY)
        if isinstance(raw_tl, dict):
            task_ledger = raw_tl
        reconcile_uncertain_tasks(task_ledger, now_epoch=now_epoch)

    step = step_governor_state_machine(sm_prev, live, cfg=cfg, now_epoch=now_epoch)
    tel_valid = bool((step.get("signals") or {}).get("available", False))
    if step.get("transitioned"):
        record_governor_transition(
            rw_conn,
            step["previous_state"],
            step["state"],
            step["reason"],
            trigger_metric=step.get("trigger_metric"),
            trigger_value=step.get("trigger_value"),
            signals=step.get("signals"),
            duration_in_prev_sec=int(step.get("duration_in_prev_sec") or 0),
            meta={
                "mode": (cfg or {}).get("ORBIT_GOVERNOR_MODE", "smooth_daily"),
                "recovery_policy": "discrete_5min_observation_based",
            },
            now_epoch=now_epoch,
        )

    re_eval = reevaluate_deferred(
        defer_q,
        governor_state=step["state"],
        cfg=cfg,
        now_epoch=now_epoch,
        executed_tokens=exec_tokens,
        task_ledger=task_ledger,
        telemetry_valid=tel_valid,
    )
    if rw_conn is not None:
        try:
            _core.set_cached(
                rw_conn,
                _KV_GOV_SM_KEY,
                86400,
                {
                    "state": step["state"],
                    "entered_epoch": step["entered_epoch"],
                    "pending_state": step["pending_state"],
                    "pending_since": step["pending_since"],
                    "recovery_obs_count": step.get("recovery_obs_count", 0),
                    "last_obs_epoch": step.get("last_obs_epoch", 0),
                    "telemetry_failure_reason": step.get("telemetry_failure_reason"),
                    "reason": step["reason"],
                },
            )
            _core.set_cached(rw_conn, _KV_DEFER_QUEUE_KEY, 604800, defer_q)
            if len(exec_tokens) > 128:
                exec_tokens = dict(sorted(exec_tokens.items(), key=lambda kv: kv[1], reverse=True)[:64])
            _core.set_cached(rw_conn, _KV_EXECUTED_TOKENS_KEY, 604800, exec_tokens)
            task_ledger = _prune_task_ledger(task_ledger)
            _core.set_cached(rw_conn, _KV_TASK_LEDGER_KEY, 604800, task_ledger)
            gs = _ro_query(rw_conn, "SELECT active_profile, mode, updated_epoch, reason, overrides_json FROM governor_state WHERE id = 1")
            if gs:
                ov = json.loads(gs[0]["overrides_json"] or "{}")
                ov["m3_state"] = step["state"]
                ov["m3_entered_epoch"] = step["entered_epoch"]
                ov["m3_recovery_obs_count"] = step.get("recovery_obs_count", 0)
                ov["m3_last_obs_epoch"] = step.get("last_obs_epoch", 0)
                rw_conn.execute(
                    "UPDATE governor_state SET overrides_json = ? WHERE id = 1",
                    (json.dumps(ov, separators=(",", ":")),),
                )
            else:
                rw_conn.execute(
                    """
                    INSERT OR IGNORE INTO governor_state(id, active_profile, mode, updated_epoch, reason, overrides_json)
                    VALUES(1, 'balanced', 'auto', ?, 'm3_reconcile', ?)
                    """,
                    (
                        int(now_epoch or time.time()),
                        json.dumps({"m3_state": step["state"], "m3_entered_epoch": step["entered_epoch"]}, separators=(",", ":")),
                    ),
                )
            rw_conn.commit()
        except Exception:
            pass

    step["deferred_tasks"] = defer_q
    step["task_ledger"] = task_ledger
    step["resumed_tasks"] = re_eval["resumed"]
    step["expired_tasks"] = re_eval["expired"]
    step["dropped_tasks"] = re_eval["dropped"]
    return step


def check_orbit_resource_budget(
    cfg: Optional[Dict[str, Any]] = None,
    max_rss_mb: Optional[float] = None,
) -> Dict[str, Any]:
    """Measure ORBIT's own process RSS against configured budget (macOS ru_maxrss is in bytes)."""
    import resource as _res

    c = cfg or getattr(_core, "DEFAULT_CONF", {})
    budget = float(max_rss_mb) if max_rss_mb is not None else float(c.get("ORBIT_SELF_RSS_BUDGET_MB", 128))
    try:
        rss_mb = float(_res.getrusage(_res.RUSAGE_SELF).ru_maxrss) / (1024.0 * 1024.0)
    except Exception:
        rss_mb = 0.0
    return {
        "ok": rss_mb <= budget,
        "self_rss_mb": round(rss_mb, 2),
        "budget_mb": round(budget, 2),
    }


def record_circuit_failure(
    rw_conn: Optional[sqlite3.Connection],
    op_name: str,
    max_failures: int = 3,
    cooldown_sec: int = 3600,
    now_epoch: Optional[int] = None,
) -> Dict[str, Any]:
    """Record a failed reversible operation and open circuit breaker after max_failures."""
    now = int(time.time()) if now_epoch is None else int(now_epoch)
    state: Dict[str, Any] = {}
    if rw_conn is not None:
        raw = _core.get_cached(rw_conn, _KV_CIRCUIT_BREAKER_KEY)
        if isinstance(raw, dict):
            state = raw
    entry = state.get(op_name) if isinstance(state.get(op_name), dict) else {"failures": 0, "open_until": 0}
    entry["failures"] = int(entry.get("failures", 0)) + 1
    entry["last_failure_epoch"] = now
    if entry["failures"] >= max(1, int(max_failures)):
        entry["open_until"] = now + max(60, int(cooldown_sec))
    state[op_name] = entry
    if rw_conn is not None:
        try:
            _core.set_cached(rw_conn, _KV_CIRCUIT_BREAKER_KEY, 604800, state)
            rw_conn.commit()
        except Exception:
            pass
    return {"op": op_name, "failures": entry["failures"], "open": now < int(entry.get("open_until", 0)), "open_until": entry.get("open_until", 0)}


def is_circuit_open(
    ro_conn: Optional[sqlite3.Connection],
    op_name: str,
    now_epoch: Optional[int] = None,
) -> bool:
    """Return True if circuit breaker is open for op_name."""
    if ro_conn is None:
        return False
    now = int(time.time()) if now_epoch is None else int(now_epoch)
    raw = _core.get_cached(ro_conn, _KV_CIRCUIT_BREAKER_KEY)
    if not isinstance(raw, dict):
        return False
    entry = raw.get(op_name)
    if not isinstance(entry, dict):
        return False
    return now < int(entry.get("open_until", 0))


def reset_circuit(rw_conn: Optional[sqlite3.Connection], op_name: str) -> bool:
    """Close and reset circuit breaker for op_name."""
    if rw_conn is None:
        return False
    raw = _core.get_cached(rw_conn, _KV_CIRCUIT_BREAKER_KEY)
    state = raw if isinstance(raw, dict) else {}
    state.pop(op_name, None)
    try:
        _core.set_cached(rw_conn, _KV_CIRCUIT_BREAKER_KEY, 604800, state)
        rw_conn.commit()
        return True
    except Exception:
        return False


def evaluate_housekeeping_tier(
    governor_state: str = "NORMAL",
    signals: Optional[Dict[str, Any]] = None,
    cfg: Optional[Dict[str, Any]] = None,
    ro_conn: Optional[sqlite3.Connection] = None,
    telemetry_valid: bool = True,
    now_epoch: Optional[int] = None,
) -> Dict[str, Any]:
    """Decide tiered ORBIT 2.1 housekeeping admission: deep, micro, or defer.

    - orbit_deep_housekeeping (priority=low, <=250 MiB, cooldown 1800s):
      admitted in NORMAL state OR when connected to AC power (unless THERMAL_PROTECT / MEMORY_PROTECT).
    - orbit_micro_housekeeping (priority=normal, <=25 files / 15 MiB, cooldown 21600s):
      admitted in NORMAL, CONSERVE, or LOW_POWER ONLY if battery > 25% (or AC plugged in),
      NOT in THERMAL_PROTECT or MEMORY_PROTECT, emergency-disable OFF, and circuit breaker CLOSED.
    """
    c = cfg or getattr(_core, "DEFAULT_CONF", {})
    st = governor_state if governor_state in GOVERNOR_STATES else "NORMAL"
    sig = signals if isinstance(signals, dict) else {}
    now = int(time.time()) if now_epoch is None else int(now_epoch)

    if _core.is_emergency_disabled(c):
        return {"tier": None, "task": "orbit_housekeeping", "decision": "defer", "state": st, "reason": "emergency_disable_active"}
    if not check_orbit_resource_budget(c)["ok"]:
        return {"tier": None, "task": "orbit_housekeeping", "decision": "defer", "state": st, "reason": "orbit_self_budget_exceeded"}
    if ro_conn is not None and is_circuit_open(ro_conn, "orbit_housekeeping", now_epoch=now):
        return {"tier": None, "task": "orbit_housekeeping", "decision": "defer", "state": st, "reason": "circuit_breaker_open"}
    if not telemetry_valid:
        return {"tier": None, "task": "orbit_housekeeping", "decision": "defer", "state": st, "reason": "deferred_telemetry_unavailable"}
    if st in ("THERMAL_PROTECT", "MEMORY_PROTECT"):
        return {"tier": None, "task": "orbit_housekeeping", "decision": "defer", "state": st, "reason": f"deferred_under_{st.lower()}"}

    on_battery = sig.get("on_battery")
    power_source = sig.get("power_source")
    on_ac = (on_battery is False) or (power_source == "ac")
    batt_pct = sig.get("battery_pct")
    batt_healthy = on_ac or (isinstance(batt_pct, (int, float)) and float(batt_pct) > 25.0)

    # Tier 1: Deep housekeeping (NORMAL or AC-plugged, excluding THERMAL_PROTECT / MEMORY_PROTECT)
    if st == "NORMAL" or on_ac:
        return {
            "tier": "deep",
            "task": "orbit_deep_housekeeping",
            "priority": "low",
            "decision": "admit",
            "state": st,
            "reason": "admitted_deep_ac_power" if (on_ac and st != "NORMAL") else "admitted_deep_normal",
        }

    # Tier 2: Micro housekeeping in CONSERVE / LOW_POWER / RECOVERY when battery > 25% (or AC)
    if st in ("CONSERVE", "LOW_POWER", "RECOVERY") and batt_healthy:
        return {
            "tier": "micro",
            "task": "orbit_micro_housekeeping",
            "priority": "normal",
            "decision": "admit",
            "state": st,
            "reason": f"admitted_micro_under_{st.lower()}_batt_gt_25",
        }

    return {
        "tier": None,
        "task": "orbit_micro_housekeeping",
        "decision": "defer",
        "state": st,
        "reason": f"deferred_battery_le_25_or_unknown_under_{st.lower()}",
    }


def get_m3_governor_snapshot(
    ro_conn: Optional[sqlite3.Connection],
    live: Optional[Dict[str, Any]] = None,
    cfg: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Read-only M3 governor state, admission preview, deferred queue, and transition history."""
    c = cfg or getattr(_core, "DEFAULT_CONF", {})
    sm = _core.get_cached(ro_conn, _KV_GOV_SM_KEY) if ro_conn is not None else None
    dq = _core.get_cached(ro_conn, _KV_DEFER_QUEUE_KEY) if ro_conn is not None else None
    sm_dict = sm if isinstance(sm, dict) else {}
    dq_list = dq if isinstance(dq, list) else []
    cur_state = sm_dict.get("state") if sm_dict.get("state") in GOVERNOR_STATES else "NORMAL"
    signals = extract_telemetry_signals(live)
    transitions = get_governor_transitions(ro_conn, limit=15)
    admission_preview = {
        "telemetry_status": evaluate_admission("telemetry_status", priority="critical", governor_state=cur_state, cfg=c),
        "docker_guard": evaluate_admission("docker_guard", priority="high", governor_state=cur_state, cfg=c),
        "idle_app_warning": evaluate_admission("idle_app_warning", priority="normal", governor_state=cur_state, cfg=c),
        "heavy_cleanup": evaluate_admission("heavy_cleanup", priority="low", governor_state=cur_state, cfg=c),
    }
    return {
        "enabled": int(c.get("ORBIT_GOVERNOR_ENABLED", 1)) == 1,
        "emergency_disabled": _core.is_emergency_disabled(c),
        "emergency_disable_file": _core.EMERGENCY_DISABLE_FILE,
        "self_resource_budget": check_orbit_resource_budget(c),
        "governor_mode": c.get("ORBIT_GOVERNOR_MODE", "smooth_daily"),
        "smoothness_first": int(c.get("ORBIT_SMOOTHNESS_FIRST", 1)) == 1,
        "admission_control_enabled": int(c.get("ORBIT_ADMISSION_CONTROL", 1)) == 1,
        "state": cur_state,
        "entered_epoch": sm_dict.get("entered_epoch"),
        "pending_state": sm_dict.get("pending_state"),
        "reason": sm_dict.get("reason") or "initialized",
        "signals": signals,
        "admission_decisions": admission_preview,
        "deferred_tasks": dq_list,
        "last_transition": transitions[0] if transitions else None,
        "transitions": transitions,
    }
