"""Deterministic 0-100 Health Score, OLS linear predictions, horizons, and cross-resource correlations."""

import json
import math
import time
from typing import Any, Dict, List, Optional, Tuple

from sys_optimizer.core import format_bytes, load_config, ro_query


def _ols_regression(xs: List[float], ys: List[float]) -> Optional[Dict[str, float]]:
    """Ordinary least squares linear regression returning slope, intercept, and R^2."""
    n = len(xs)
    if n < 2 or n != len(ys):
        return None
    mx = sum(xs) / n
    my = sum(ys) / n
    sxx = sum((x - mx) ** 2 for x in xs)
    if sxx <= 1e-12:
        return None
    sxy = sum((x - mx) * (y - my) for x, y in zip(xs, ys))
    syy = sum((y - my) ** 2 for y in ys)
    slope = sxy / sxx
    intercept = my - slope * mx
    if syy <= 1e-12:
        r2 = 0.0
    else:
        ss_res = sum((y - (intercept + slope * x)) ** 2 for x, y in zip(xs, ys))
        r2 = max(0.0, min(1.0, 1.0 - (ss_res / syy)))
    return {"slope": slope, "intercept": intercept, "r2": r2}


def compute_health_score(
    telemetry: Dict[str, Any],
    storage: Dict[str, Any],
    power_detail: Dict[str, Any],
    security_data: Dict[str, Any],
    services: Dict[str, Any],
    dev_env: Optional[Dict[str, Any]] = None,
    processes: Optional[Dict[str, Any]] = None,
    leak_alerts: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Compute exact 5-category 0-100 Health Score with transparent point breakdown."""
    mem = telemetry["memory"]
    cpu = telemetry["cpu"]
    disk = telemetry["disk"]
    sysload = telemetry["sysload"]
    pwr = telemetry["power"]

    # 1. Resources & Memory (30 pts)
    res_criteria: List[Dict[str, Any]] = []
    free_pct = mem.get("free_pct", -1)
    if free_pct >= 30:
        fp_pts = 12
    elif free_pct >= 20:
        fp_pts = 10
    elif free_pct >= 15:
        fp_pts = 7
    elif free_pct >= 10:
        fp_pts = 3
    else:
        fp_pts = 0
    res_criteria.append({"item": "Free RAM", "points": fp_pts, "max": 12, "detail": f"{free_pct}%"})

    vm_p = mem.get("vm_pressure_level", 1)
    vp_pts = 8 if vm_p == 1 else (3 if vm_p == 2 else (0 if vm_p == 4 else 4))
    res_criteria.append(
        {"item": "VM Pressure", "points": vp_pts, "max": 8, "detail": mem.get("vm_pressure_label", "unknown")}
    )

    swap_b = mem.get("swap_used_bytes", 0)
    if swap_b < 256 * 1024**2:
        sw_pts = 5
    elif swap_b < 1024**3:
        sw_pts = 3
    elif swap_b <= 3 * 1024**3:
        sw_pts = 1
    else:
        sw_pts = 0
    res_criteria.append({"item": "Swap Used", "points": sw_pts, "max": 5, "detail": mem.get("swap_used", "0.00M")})

    ncpu = max(1, int(cpu.get("hw_ncpu", 8)))
    load_ratio = float(cpu.get("load_1m", 0.0)) / ncpu
    if load_ratio < 0.85:
        ld_pts = 5
    elif load_ratio <= 1.25:
        ld_pts = 3
    elif load_ratio <= 2.0:
        ld_pts = 1
    else:
        ld_pts = 0
    res_criteria.append(
        {"item": "CPU Load Ratio", "points": ld_pts, "max": 5, "detail": f"{load_ratio:.2f} ({cpu.get('load_1m', 0):.2f}/{ncpu})"}
    )

    leak_penalty = 2 if (leak_alerts and len(leak_alerts) > 0) else 0
    if leak_penalty:
        res_criteria.append({"item": "Sustained RSS Leak", "points": -2, "max": 0, "detail": f"{len(leak_alerts)} flagged"})
    res_score = max(0, fp_pts + vp_pts + sw_pts + ld_pts - leak_penalty)

    # 2. Storage & Caches (20 pts)
    sto_criteria: List[Dict[str, Any]] = []
    cap = disk.get("capacity_pct", 0)
    avail_gib = disk.get("avail_gib", 0.0)
    if cap <= 70 and avail_gib >= 30.0:
        dk_pts = 14
    elif cap <= 80 and avail_gib >= 20.0:
        dk_pts = 11
    elif cap <= 88 and avail_gib >= 15.0:
        dk_pts = 6
    elif cap <= 92:
        dk_pts = 2
    else:
        dk_pts = 0
    sto_criteria.append({"item": "APFS Data Free", "points": dk_pts, "max": 14, "detail": f"{avail_gib:.1f} GiB ({cap}% used)"})

    reclaim_b = storage.get("total_reclaimable_bytes", 0)
    pg_over = len(storage.get("pglogs_oversized", []))
    if pg_over > 0 or reclaim_b > 8 * 1024**3:
        bl_pts = 0
    elif reclaim_b >= 3 * 1024**3:
        bl_pts = 2
    elif reclaim_b >= 1024**3:
        bl_pts = 4
    else:
        bl_pts = 6
    sto_criteria.append(
        {
            "item": "Cache/Log Bloat",
            "points": bl_pts,
            "max": 6,
            "detail": f"{format_bytes(reclaim_b)} reclaimable, {pg_over} pglogs >10MiB",
        }
    )
    sto_score = dk_pts + bl_pts

    # 3. Battery & Thermal (20 pts)
    bt_criteria: List[Dict[str, Any]] = []
    therm_lbl = sysload.get("thermal", "Unknown").lower()
    t_state = sysload.get("thermal_state", 0)
    if therm_lbl == "great" and t_state == 0:
        th_pts = 10
    elif therm_lbl in ("great", "ok") and t_state <= 1:
        th_pts = 8
    elif therm_lbl == "moderate" or t_state == 2:
        th_pts = 4
    else:
        th_pts = 0
    bt_criteria.append(
        {"item": "Thermal State", "points": th_pts, "max": 10, "detail": f"sysload={sysload.get('thermal')}, state={sysload.get('thermal_state_label')}"}
    )

    eff_health = power_detail.get("effective_health_pct")
    if eff_health is None:
        bh_pts = 5 if not pwr.get("on_battery") else 3
        bh_detail = "N/A (AC)"
    elif eff_health >= 85:
        bh_pts = 5
        bh_detail = f"{eff_health}% ({power_detail.get('health_status', 'Good')})"
    elif eff_health >= 80:
        bh_pts = 4
        bh_detail = f"{eff_health}%"
    elif eff_health >= 70:
        bh_pts = 2
        bh_detail = f"{eff_health}%"
    else:
        bh_pts = 0
        bh_detail = f"{eff_health}%"
    bt_criteria.append({"item": "Battery Health", "points": bh_pts, "max": 5, "detail": bh_detail})

    batt_pct = pwr.get("battery_pct")
    if not pwr.get("on_battery") or (batt_pct is not None and batt_pct > 30):
        pr_pts = 5
    elif batt_pct is not None and batt_pct >= 21:
        pr_pts = 4
    elif batt_pct is not None and batt_pct >= 11:
        pr_pts = 2
    else:
        pr_pts = 0
    bt_criteria.append(
        {"item": "Power Readiness", "points": pr_pts, "max": 5, "detail": pwr.get("batt_log_tag", "AC")}
    )
    bt_score = th_pts + bh_pts + pr_pts

    # 4. Security Posture (15 pts)
    sec_criteria: List[Dict[str, Any]] = []
    posture = security_data.get("posture", {})
    sip_pts = 4 if posture.get("sip_enabled") else 0
    gk_pts = 3 if posture.get("gatekeeper_enabled") else 0
    fw_pts = 3 if posture.get("firewall_enabled") else 0
    fv_pts = 2 if posture.get("filevault_enabled") else 0
    sec_criteria.append({"item": "SIP", "points": sip_pts, "max": 4, "detail": "enabled" if sip_pts else "disabled"})
    sec_criteria.append({"item": "Gatekeeper", "points": gk_pts, "max": 3, "detail": "enabled" if gk_pts else "disabled"})
    sec_criteria.append({"item": "Firewall", "points": fw_pts, "max": 3, "detail": "enabled" if fw_pts else "disabled"})
    sec_criteria.append(
        {
            "item": "FileVault",
            "points": fv_pts,
            "max": 2,
            "detail": "enabled" if fv_pts else "Off (advisory)",
        }
    )

    integ = security_data.get("integrity", {})
    diffs = security_data.get("diffs", {})
    perms = security_data.get("permissions", {})

    base_pts = 1 if (integ.get("drift_count", 0) == 0 and len(integ.get("new_files", [])) == 0) else 0
    lst_pts = 1 if (len(diffs.get("new_listeners", [])) == 0 and len(diffs.get("new_persistence", [])) == 0) else 0
    prm_pts = 1 if perms.get("issue_count", 0) == 0 else 0
    sec_criteria.append(
        {
            "item": "SHA-256 Baseline",
            "points": base_pts,
            "max": 1,
            "detail": "clean" if base_pts else f"{integ.get('drift_count', 0)} drift",
        }
    )
    sec_criteria.append(
        {
            "item": "Listeners & Persistence",
            "points": lst_pts,
            "max": 1,
            "detail": "clean" if lst_pts else f"{len(diffs.get('new_listeners', []))} new listeners",
        }
    )
    sec_criteria.append(
        {
            "item": "File Permissions",
            "points": prm_pts,
            "max": 1,
            "detail": "clean" if prm_pts else f"{perms.get('issue_count', 0)} issues",
        }
    )
    sec_score = sip_pts + gk_pts + fw_pts + fv_pts + base_pts + lst_pts + prm_pts

    # 5. Services & Dev Hygiene (15 pts)
    srv_criteria: List[Dict[str, Any]] = []
    la = services.get("launch_agent", {})
    if la.get("loaded") and "background" in str(la.get("spawn_type", "")).lower() and str(la.get("last_exit_code")) == "0":
        la_pts = 5
    elif la.get("loaded"):
        la_pts = 2
    else:
        la_pts = 0
    srv_criteria.append(
        {"item": "LaunchAgent", "points": la_pts, "max": 5, "detail": f"loaded={la.get('loaded')}, exit={la.get('last_exit_code')}"}
    )

    tc_pts = 5
    tc_detail = "clean"
    if dev_env:
        if not dev_env.get("clean_env_zsh_ok", True):
            tc_pts = 2
            tc_detail = "clean env-i PATH issue"
    srv_criteria.append({"item": "Toolchain & PATH", "points": tc_pts, "max": 5, "detail": tc_detail})

    colima = services.get("colima", {})
    pg = services.get("postgres", {})
    orphans = processes.get("orphan_candidates", []) if processes else []
    rt_pts = 5
    rt_notes: List[str] = []
    if not pg.get("healthy"):
        rt_pts -= 2
        rt_notes.append("postgres stopped")
    if orphans:
        rt_pts -= 2
        rt_notes.append(f"{len(orphans)} orphans")
    if pg_over > 0:
        rt_pts -= 1
        rt_notes.append("oversized pglogs")
    if colima.get("dead_cmd_files", 0) > 0:
        rt_pts -= 1
        rt_notes.append("stale docker cmd marker")
    rt_pts = max(0, rt_pts)
    srv_criteria.append(
        {"item": "Runtime Hygiene", "points": rt_pts, "max": 5, "detail": ", ".join(rt_notes) if rt_notes else "clean"}
    )
    srv_score = la_pts + tc_pts + rt_pts

    total = res_score + sto_score + bt_score + sec_score + srv_score
    if total >= 90:
        grade = "Optimal"
    elif total >= 75:
        grade = "Good"
    elif total >= 55:
        grade = "Degraded"
    else:
        grade = "Critical"

    return {
        "total": total,
        "max_total": 100,
        "grade": grade,
        "categories": {
            "resources": {"score": res_score, "max": 30, "criteria": res_criteria},
            "storage": {"score": sto_score, "max": 20, "criteria": sto_criteria},
            "battery_thermal": {"score": bt_score, "max": 20, "criteria": bt_criteria},
            "security": {"score": sec_score, "max": 15, "criteria": sec_criteria},
            "services_dev": {"score": srv_score, "max": 15, "criteria": srv_criteria},
        },
    }


def compute_predictions(
    ro_conn,
    current_telemetry: Dict[str, Any],
    power_detail: Dict[str, Any],
) -> Dict[str, Any]:
    """Compute explainable OLS linear trends requiring >= 6 SQLite samples over >= 25m."""
    min_samples = 6
    min_span_sec = 1500
    rows: List[Any] = []
    if ro_conn is not None:
        try:
            rows = ro_conn.execute(
                """
                SELECT epoch, free_pct, swap_used_bytes, disk_used_bytes, disk_avail_bytes,
                       disk_total_bytes, disk_cap_pct, caches_total_bytes, battery_pct, on_battery
                FROM telemetry_samples
                ORDER BY epoch DESC
                LIMIT 288
                """
            ).fetchall()
            rows = list(reversed(rows))
        except Exception:
            rows = []

    sample_count = len(rows)
    span_sec = int(rows[-1]["epoch"] - rows[0]["epoch"]) if sample_count >= 2 else 0
    if sample_count < min_samples or span_sec < min_span_sec:
        return {
            "status": "insufficient_data",
            "sample_count": sample_count,
            "span_seconds": span_sec,
            "min_samples": min_samples,
            "min_span_minutes": min_span_sec // 60,
            "disk_trend": {"status": "insufficient_data"},
            "cache_trend": {"status": "insufficient_data"},
            "battery_drain": {"status": "insufficient_data"},
            "rss_leaks": [],
            "adaptive_schedule": power_detail.get("adaptive_profile", {}),
        }

    t0 = float(rows[0]["epoch"])
    t_days = [(float(r["epoch"]) - t0) / 86400.0 for r in rows]
    t_hours = [(float(r["epoch"]) - t0) / 3600.0 for r in rows]

    # 1. Disk trend (bytes/day)
    disk_reg = _ols_regression(t_days, [float(r["disk_used_bytes"] or 0) for r in rows])
    disk_trend: Dict[str, Any] = {"status": "stable"}
    if disk_reg is not None:
        b_day = disk_reg["slope"]
        mib_day = round(b_day / (1024**2), 1)
        cur_disk = current_telemetry["disk"]
        total_b = float(cur_disk.get("total_bytes") or 0)
        used_b = float(cur_disk.get("used_bytes") or 0)
        avail_b = float(cur_disk.get("avail_bytes") or 0)
        if b_day > 50 * 1024**2:
            target_90 = max(0.0, total_b * 0.90 - used_b)
            target_15g = max(0.0, avail_b - 15.0 * (1024**3))
            disk_trend = {
                "status": "growing",
                "mib_per_day": mib_day,
                "r2": round(disk_reg["r2"], 3),
                "days_to_90pct": round(target_90 / b_day, 1) if total_b > 0 else None,
                "days_to_15gib_free": round(target_15g / b_day, 1),
            }
        elif b_day < -50 * 1024**2:
            disk_trend = {"status": "reclaiming", "mib_per_day": mib_day, "r2": round(disk_reg["r2"], 3)}
        else:
            disk_trend = {"status": "stable", "mib_per_day": mib_day, "r2": round(disk_reg["r2"], 3)}

    # 2. Cache growth trend (MiB/day)
    cache_reg = _ols_regression(t_days, [float(r["caches_total_bytes"] or 0) for r in rows])
    cache_trend: Dict[str, Any] = {"status": "stable"}
    if cache_reg is not None:
        cmib = round(cache_reg["slope"] / (1024**2), 1)
        cache_trend = {
            "status": "growing" if cmib > 20 else ("shrinking" if cmib < -20 else "stable"),
            "mib_per_day": cmib,
            "r2": round(cache_reg["r2"], 3),
        }

    # 3. Battery drain rate over recent battery samples
    batt_rows = [
        r for r in rows if r["on_battery"] == 1 and r["battery_pct"] is not None
    ]
    battery_drain: Dict[str, Any] = {"status": "on_ac_or_insufficient_battery_window"}
    if len(batt_rows) >= min_samples and (batt_rows[-1]["epoch"] - batt_rows[0]["epoch"]) >= min_span_sec:
        bt0 = float(batt_rows[0]["epoch"])
        bh = [(float(r["epoch"]) - bt0) / 3600.0 for r in batt_rows]
        bp = [float(r["battery_pct"]) for r in batt_rows]
        breg = _ols_regression(bh, bp)
        if breg and breg["slope"] < -0.5:
            rate_hr = abs(round(breg["slope"], 2))
            cur_bp = float(current_telemetry["power"].get("battery_pct") or bp[-1])
            est_hrs = round(cur_bp / rate_hr, 1) if rate_hr > 0 else None
            battery_drain = {
                "status": "discharging",
                "pct_per_hour": rate_hr,
                "estimated_hours_remaining": est_hrs,
                "r2": round(breg["r2"], 3),
            }

    # 4. Sustained RSS leak detection (>= 6 samples over >= 30m, R^2 >= 0.65 or >= 5/6 inc, +20%, +256 MiB)
    rss_leaks: List[Dict[str, Any]] = []
    if ro_conn is not None:
        try:
            proc_rows = ro_conn.execute(
                """
                SELECT coalition_key, display_name, epoch, phys_footprint_bytes
                FROM process_samples
                WHERE epoch >= ?
                ORDER BY coalition_key, epoch ASC
                """,
                (int(rows[0]["epoch"]),),
            ).fetchall()
            grouped: Dict[str, List[Tuple[int, int, str]]] = {}
            for pr in proc_rows:
                grouped.setdefault(pr["coalition_key"], []).append(
                    (int(pr["epoch"]), int(pr["phys_footprint_bytes"]), pr["display_name"])
                )
            for ckey, pts in grouped.items():
                if len(pts) < 6 or (pts[-1][0] - pts[0][0]) < 1800:
                    continue
                base = max(1, pts[0][1])
                cur = pts[-1][1]
                delta = cur - base
                pct_gain = (delta * 100.0) / base
                if delta < 256 * 1024**2 or pct_gain < 20.0:
                    continue
                inc_steps = sum(1 for i in range(1, len(pts)) if pts[i][1] > pts[i - 1][1])
                pt0 = float(pts[0][0])
                reg = _ols_regression(
                    [(float(p[0]) - pt0) / 3600.0 for p in pts],
                    [float(p[1]) for p in pts],
                )
                r2 = reg["r2"] if reg else 0.0
                if r2 >= 0.65 or inc_steps >= max(5, math.ceil((len(pts) - 1) * 0.8)):
                    rss_leaks.append(
                        {
                            "coalition_key": ckey,
                            "display_name": pts[-1][2],
                            "samples": len(pts),
                            "baseline_mb": round(base / (1024**2), 1),
                            "current_mb": round(cur / (1024**2), 1),
                            "growth_mb": round(delta / (1024**2), 1),
                            "growth_pct": round(pct_gain, 1),
                            "r2": round(r2, 3),
                        }
                    )
        except Exception:
            pass

    return {
        "status": "ready",
        "sample_count": sample_count,
        "span_seconds": span_sec,
        "min_samples": min_samples,
        "min_span_minutes": min_span_sec // 60,
        "disk_trend": disk_trend,
        "cache_trend": cache_trend,
        "battery_drain": battery_drain,
        "rss_leaks": rss_leaks,
        "adaptive_schedule": power_detail.get("adaptive_profile", {}),
    }


def build_recommendations(snapshot: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Produce deterministic, explainable, ranked optimization recommendations."""
    recs: List[Dict[str, Any]] = []
    mem = snapshot["telemetry"]["memory"]
    disk = snapshot["telemetry"]["disk"]
    sto = snapshot["storage"]
    sec = snapshot["security"]
    srv = snapshot["services"]
    procs = snapshot["processes"]
    preds = snapshot["predictions"]

    if disk.get("critical"):
        recs.append(
            {
                "priority": "high",
                "category": "storage",
                "title": "Critical low disk space on APFS Data volume",
                "detail": f"{disk['avail_gib']} GiB free ({disk['capacity_pct']}% used)",
                "risk": "low",
                "estimated_savings": sto.get("total_reclaimable_human", "0 KiB"),
                "command": "sysopt --deep-clean",
            }
        )

    if mem.get("vm_pressure_level", 1) >= 2 or (0 <= mem.get("free_pct", 100) < 15):
        recs.append(
            {
                "priority": "high",
                "category": "memory",
                "title": "Elevated memory pressure detected",
                "detail": f"Free RAM {mem['free_pct']}% ({mem['vm_pressure_label']}); top consumer: {procs.get('top_single_label')}",
                "risk": "none",
                "estimated_savings": "memory stability",
                "command": "sysopt --performance",
            }
        )

    npm_kb = sto.get("caches_kb", {}).get("npm_cacache", 0)
    if npm_kb > 256 * 1024:
        recs.append(
            {
                "priority": "medium",
                "category": "storage",
                "title": "Prune aged npm _cacache entries",
                "detail": f"~/.npm/_cacache is {format_bytes(npm_kb * 1024)}",
                "risk": "low",
                "estimated_savings": format_bytes(npm_kb * 1024),
                "command": "sysopt --deep-clean",
            }
        )

    if sto.get("pglogs_oversized"):
        recs.append(
            {
                "priority": "medium",
                "category": "services",
                "title": "Rotate oversized Postgres log files in-place",
                "detail": f"{len(sto['pglogs_oversized'])} log(s) > 10 MiB in ~/.local/pglogs",
                "risk": "none",
                "estimated_savings": "keeps active inode + caps to 2 MiB",
                "command": "sysopt --self-heal --rule oversized_pglogs",
            }
        )

    if procs.get("orphan_candidates"):
        recs.append(
            {
                "priority": "medium",
                "category": "resources",
                "title": "Terminate idle ppid=1 orphan processes",
                "detail": f"{len(procs['orphan_candidates'])} allowlisted orphan process(es) eligible",
                "risk": "low",
                "estimated_savings": "RAM + background CPU",
                "command": "sysopt --self-heal --rule orphan_process_sweep",
            }
        )

    if not sec.get("posture", {}).get("filevault_enabled", True):
        recs.append(
            {
                "priority": "medium",
                "category": "security",
                "title": "FileVault full-disk encryption is Off",
                "detail": "Enable FileVault in macOS System Settings > Privacy & Security for at-rest protection",
                "risk": "none",
                "estimated_savings": "+2 Security Health Score",
                "command": "System Settings > Privacy & Security > FileVault",
            }
        )

    if not sec.get("baseline_initialized"):
        recs.append(
            {
                "priority": "low",
                "category": "security",
                "title": "Initialize security SHA-256 & socket baseline",
                "detail": "Record current ~/.local/bin, LaunchAgents, and netstat listeners for drift alerts",
                "risk": "none",
                "estimated_savings": "drift monitoring",
                "command": "sysopt --security --accept-baseline",
            }
        )

    if preds.get("status") == "insufficient_data":
        recs.append(
            {
                "priority": "low",
                "category": "telemetry",
                "title": "Accumulate SQLite history for predictive slopes",
                "detail": f"{preds.get('sample_count', 0)}/{preds.get('min_samples', 6)} samples collected",
                "risk": "none",
                "estimated_savings": "disk/RSS/battery trend forecasts",
                "command": "sysopt --collect",
            }
        )

    if not srv.get("launch_agent", {}).get("loaded"):
        recs.append(
            {
                "priority": "high",
                "category": "services",
                "title": "Reload unloaded LaunchAgent",
                "detail": "com.user.sys-optimizer is not loaded in gui session",
                "risk": "low",
                "estimated_savings": "restores 5-min background telemetry",
                "command": "sysopt --self-heal --rule launchagent_reload",
            }
        )

    return recs


def _pearson_r(xs: List[float], ys: List[float], min_points: int = 6) -> Optional[float]:
    """Compute Pearson correlation coefficient safely (returns None if insufficient points or zero variance)."""
    n = len(xs)
    if n < min_points or n != len(ys):
        return None
    mx = sum(xs) / n
    my = sum(ys) / n
    dx = [x - mx for x in xs]
    dy = [y - my for y in ys]
    vx = sum(a * a for a in dx)
    vy = sum(b * b for b in dy)
    if vx <= 1e-12 or vy <= 1e-12:
        return None
    cov = sum(a * b for a, b in zip(dx, dy))
    r = cov / math.sqrt(vx * vy)
    return round(max(-1.0, min(1.0, r)), 3)


def _strength_label(r: Optional[float]) -> str:
    if r is None:
        return "insufficient_variance"
    ar = abs(r)
    if ar >= 0.7:
        return "strong"
    if ar >= 0.4:
        return "moderate"
    if ar >= 0.2:
        return "weak"
    return "negligible"


def compute_cross_resource_correlations(
    ro_conn=None,
    snapshot: Optional[Dict[str, Any]] = None,
    telemetry_rows: Optional[List[Any]] = None,
) -> Dict[str, Any]:
    """Deterministic cross-resource correlation engine (explicitly noting correlation != causation)."""
    rows = telemetry_rows
    if rows is None:
        raw_rows = ro_query(
            ro_conn,
            """
            SELECT id, epoch, free_pct, vm_pressure, swap_used_bytes, cpu_user_pct, cpu_sys_pct,
                   load_1m, disk_avail_bytes, caches_total_bytes, battery_pct, on_battery,
                   battery_power_mw, thermal_state, colima_running, payload_json
            FROM telemetry_samples
            ORDER BY epoch DESC
            LIMIT 288
            """,
        )
        rows = list(reversed(raw_rows))

    snap = snapshot if isinstance(snapshot, dict) else {}
    tel = snap.get("telemetry") or {}
    mem = tel.get("memory") or snap.get("memory") or {}
    cpu = tel.get("cpu") or {}
    col = snap.get("colima") or (snap.get("services") or {}).get("colima") or {}
    pdet = snap.get("battery_detail") or {}
    procs = snap.get("processes") or {}

    pairs: List[Dict[str, Any]] = []

    # 1. Colima / Docker vs RAM / Swap / Wattage
    col_on = [r for r in rows if r["colima_running"] == 1]
    col_off = [r for r in rows if r["colima_running"] == 0]
    r_col_free = _pearson_r(
        [float(r["colima_running"] or 0) for r in rows if r["free_pct"] is not None],
        [float(r["free_pct"]) for r in rows if r["free_pct"] is not None],
    )
    r_col_swap = _pearson_r(
        [float(r["colima_running"] or 0) for r in rows if r["swap_used_bytes"] is not None],
        [float(r["swap_used_bytes"]) / (1024**2) for r in rows if r["swap_used_bytes"] is not None],
    )
    pwr_rows = [r for r in rows if r["battery_power_mw"] is not None]
    r_col_watt = _pearson_r(
        [float(r["colima_running"] or 0) for r in pwr_rows],
        [abs(float(r["battery_power_mw"])) / 1000.0 for r in pwr_rows],
    )

    vm_mb = round(
        sum(
            float(c.get("phys_footprint_mb") or 0.0)
            for c in (procs.get("top_coalitions") or [])
            if c.get("category") == "vm_container"
        ),
        1,
    )
    if col_on and col_off:
        avg_free_on = round(sum(float(r["free_pct"] or 0) for r in col_on) / len(col_on), 1)
        avg_free_off = round(sum(float(r["free_pct"] or 0) for r in col_off) / len(col_off), 1)
        avg_swap_on = round(sum(float(r["swap_used_bytes"] or 0) for r in col_on) / (len(col_on) * (1024**2)), 1)
        avg_swap_off = round(sum(float(r["swap_used_bytes"] or 0) for r in col_off) / (len(col_off) * (1024**2)), 1)
        col_finding = (
            f"Colima ON ({len(col_on)} samples): avg free RAM {avg_free_on}%, swap {avg_swap_on} MiB vs "
            f"OFF ({len(col_off)} samples): avg free RAM {avg_free_off}%, swap {avg_swap_off} MiB."
        )
    elif len(rows) > 0:
        col_state = "running" if col.get("running") else "stopped"
        col_finding = (
            f"All {len(rows)} sample(s) recorded with Colima {col_state}; "
            f"live VM coalition footprint={vm_mb} MiB, power={pdet.get('power_watts', 'n/a')}W."
        )
    else:
        col_finding = f"No SQLite history yet; live Colima running={bool(col.get('running'))}, VM footprint={vm_mb} MiB."

    pairs.append(
        {
            "id": "colima_vs_ram_swap_wattage",
            "title": "Colima/Docker vs RAM, Swap & Wattage",
            "sample_count": len(rows),
            "colima_on_samples": len(col_on),
            "colima_off_samples": len(col_off),
            "pearson_r": {"free_pct": r_col_free, "swap_mb": r_col_swap, "wattage": r_col_watt},
            "strength": _strength_label(r_col_free if r_col_free is not None else r_col_swap),
            "live_vm_footprint_mb": vm_mb,
            "finding": col_finding,
            "correlation_is_not_causation": True,
            "causation_note": "Observed telemetry association only; correlation != causation.",
        }
    )

    # 2. Coalition RSS/Footprint vs Memory Pressure & Thermal State
    proc_join_rows = ro_query(
        ro_conn,
        """
        SELECT t.epoch, t.free_pct, t.vm_pressure, t.thermal_state,
               SUM(p.phys_footprint_bytes) AS top_fp_bytes,
               SUM(p.rss_bytes) AS top_rss_bytes
        FROM telemetry_samples t
        JOIN process_samples p ON p.sample_id = t.id
        GROUP BY t.id
        ORDER BY t.epoch DESC
        LIMIT 288
        """,
    )
    pj = list(reversed(proc_join_rows))
    fp_mb_vals = [float(r["top_fp_bytes"] or 0) / (1024**2) for r in pj]
    free_vals = [float(r["free_pct"] or 0) for r in pj]
    press_vals = [float(r["vm_pressure"] or 0) for r in pj]
    therm_vals = [float(r["thermal_state"] or 0) for r in pj]

    r_fp_free = _pearson_r(fp_mb_vals, free_vals)
    r_fp_press = _pearson_r(fp_mb_vals, press_vals)
    r_fp_therm = _pearson_r(fp_mb_vals, therm_vals)

    top_c = (procs.get("top_coalitions") or procs.get("top_apps") or [{}])[0]
    if len(pj) >= 6:
        rss_finding = (
            f"Across {len(pj)} joined coalition snapshots: top-coalition footprint vs free RAM r={r_fp_free}, "
            f"vs vm_pressure r={r_fp_press}, vs thermal r={r_fp_therm}."
        )
    else:
        rss_finding = (
            f"Joined samples={len(pj)} (<6 needed for Pearson r); live top coalition '{top_c.get('name', 'n/a')}' "
            f"uses {top_c.get('phys_footprint_mb', 0)} MiB at pressure={mem.get('vm_pressure_label', 'unknown')}."
        )

    pairs.append(
        {
            "id": "coalition_rss_vs_pressure_thermal",
            "title": "Coalition Footprint/RSS vs Memory Pressure & Thermal",
            "sample_count": len(pj),
            "pearson_r": {
                "footprint_vs_free_pct": r_fp_free,
                "footprint_vs_vm_pressure": r_fp_press,
                "footprint_vs_thermal_state": r_fp_therm,
            },
            "strength": _strength_label(r_fp_free if r_fp_free is not None else r_fp_therm),
            "live_top_coalition": top_c.get("name"),
            "finding": rss_finding,
            "correlation_is_not_causation": True,
            "causation_note": "Observed process/pressure co-variation only; correlation != causation.",
        }
    )

    # 3. Logged DarkWakes and same-source battery endpoint changes
    from sys_optimizer.hardware_env import sleep_wake_evidence

    sw_data = snap.get("sleep_wake")
    if sw_data is None:
        try:
            from sys_optimizer.hardware_env import collect_sleep_wake_info

            sw_data = collect_sleep_wake_info(ro_conn=ro_conn, refresh=False)
        except Exception:
            sw_data = {}

    sw_log = sw_data.get("log_analysis") if isinstance(sw_data, dict) else None
    wake_evidence = sleep_wake_evidence(sw_log)
    counts = wake_evidence["logged_counts"]
    dark_wakes = counts["dark_wakes"] if counts is not None else None
    windows = wake_evidence["battery_endpoint_windows"]
    changes = [window["change_pct_points"] for window in windows]
    # Include every comparable retained window, not just ones with a
    # decrease. Even a correlation is not an attributed energy effect.
    r_dw_drain = _pearson_r(
        [float(w["dark_wakes_during_sleep"]) for w in windows],
        [-float(delta) for delta in changes],
        min_points=3,
    )
    frequency = (f"{dark_wakes} DarkWake event(s) in parsed log"
                 if dark_wakes is not None else "Logged DarkWake count unavailable")
    if wake_evidence["log_count_source"] == "legacy_log_counts_only":
        frequency += " (legacy count only)"
    change_text = (f"{len(windows)} comparable retained battery sleep/wake endpoint pair(s); "
                   f"charge changes {min(changes):+d} to {max(changes):+d} percentage points"
                   if changes else "Comparable battery endpoint charge change unavailable")

    pairs.append(
        {
            "id": "darkwake_vs_battery_drain",
            "title": "Logged DarkWakes and Battery Endpoint Change",
            "sample_count": len(windows),
            "dark_wakes_total": dark_wakes,
            "dark_wake_battery_impact": wake_evidence["attributable_battery_impact"],
            "pearson_r": {"dark_wakes_vs_drop_pct": r_dw_drain},
            "strength": _strength_label(r_dw_drain),
            "finding": f"{frequency}. {change_text}. DarkWake-attributed impact unavailable.",
            "correlation_is_not_causation": True,
            "causation_note": "Logged battery endpoints do not establish continuous power source, energy or the cause of any charge change.",
        }
    )

    # 4. Disk I/O vs CPU Load
    io_xs: List[float] = []
    cpu_ys: List[float] = []
    for r in rows:
        try:
            pj_row = json.loads(r["payload_json"] or "{}")
        except (ValueError, TypeError):
            pj_row = {}
        dio = pj_row.get("disk_io") if isinstance(pj_row, dict) else None
        if isinstance(dio, dict) and dio.get("delta_available"):
            d = dio.get("delta") or {}
            io_bps = float(d.get("read_bytes_per_sec") or 0) + float(d.get("write_bytes_per_sec") or 0)
            if r["load_1m"] is not None:
                io_xs.append(io_bps / (1024**2))
                cpu_ys.append(float(r["load_1m"]))

    r_io_cpu = _pearson_r(io_xs, cpu_ys)
    live_dio = tel.get("disk_io") or {}
    top_io = (procs.get("top_io") or [{}])[0]
    top_cpu = (procs.get("top_cpu") or [{}])[0]
    if len(io_xs) >= 6:
        io_finding = (
            f"Across {len(io_xs)} disk I/O delta samples: throughput MiB/s vs load_1m r={r_io_cpu}. "
            f"Top I/O coalition: {top_io.get('name', 'n/a')} ({top_io.get('logical_writes_mb', 0)} MiB)."
        )
    else:
        delta_d = live_dio.get("delta") or {}
        io_rate_txt = (
            f"R={format_bytes(delta_d.get('read_bytes_per_sec', 0))}/s W={format_bytes(delta_d.get('write_bytes_per_sec', 0))}/s"
            if live_dio.get("delta_available")
            else f"cumulative ops R={live_dio.get('read_ops', 0)} W={live_dio.get('write_ops', 0)}"
        )
        io_finding = (
            f"Disk I/O delta history has {len(io_xs)}/6 paired samples; live {io_rate_txt}, "
            f"load_1m={cpu.get('load_1m', 'n/a')}, top_io={top_io.get('name', 'n/a')}, top_cpu={top_cpu.get('name', 'n/a')}."
        )

    pairs.append(
        {
            "id": "disk_io_vs_cpu_load",
            "title": "Disk I/O Activity vs CPU Load",
            "sample_count": len(io_xs),
            "pearson_r": {"io_mbps_vs_load_1m": r_io_cpu},
            "strength": _strength_label(r_io_cpu),
            "live_top_io_coalition": top_io.get("name"),
            "live_top_cpu_coalition": top_cpu.get("name"),
            "finding": io_finding,
            "correlation_is_not_causation": True,
            "causation_note": "I/O throughput and CPU load often rise together under shared workloads; correlation != causation.",
        }
    )

    return {
        "disclaimer": "All correlations are observational telemetry statistics; correlation != causation.",
        "pairs": pairs,
    }


def collect_forecast(
    ro_conn=None,
    snapshot: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Collect multi-resource OLS forecast horizons (disk, cache, swap, RAM, battery) & correlations."""
    now = int(time.time())
    min_samples = 6
    min_span_sec = 1500

    snap = snapshot if isinstance(snapshot, dict) else None
    if snap is not None:
        current_telemetry = snap["telemetry"]
        power_detail = snap.get("battery_detail") or {}
    else:
        from sys_optimizer.power import collect_power_detail
        from sys_optimizer.telemetry import collect_fast_telemetry

        cfg = load_config()
        current_telemetry = collect_fast_telemetry(cfg, ro_conn=ro_conn)
        power_detail = collect_power_detail(current_telemetry, ro_conn=ro_conn, cfg=cfg)

    raw_rows = ro_query(
        ro_conn,
        """
        SELECT id, epoch, free_pct, vm_pressure, swap_used_bytes, cpu_user_pct, cpu_sys_pct,
               load_1m, disk_avail_bytes, disk_used_bytes, disk_total_bytes, disk_cap_pct,
               caches_total_bytes, battery_pct, on_battery, battery_power_mw,
               thermal_state, colima_running, payload_json
        FROM telemetry_samples
        ORDER BY epoch DESC
        LIMIT 288
        """,
    )
    rows = list(reversed(raw_rows))
    preds = compute_predictions(ro_conn, current_telemetry, power_detail)
    correlations = compute_cross_resource_correlations(ro_conn=ro_conn, snapshot=snap, telemetry_rows=rows)

    sample_count = len(rows)
    span_sec = int(rows[-1]["epoch"] - rows[0]["epoch"]) if sample_count >= 2 else 0
    ready = sample_count >= min_samples and span_sec >= min_span_sec

    cur_disk = current_telemetry.get("disk") or {}
    cur_mem = current_telemetry.get("memory") or {}
    cur_pwr = current_telemetry.get("power") or {}

    if not ready:
        horizons = {
            "disk": {"status": "insufficient_data", "current_avail_gib": cur_disk.get("avail_gib")},
            "cache": {"status": "insufficient_data"},
            "swap": {"status": "insufficient_data", "current_mb": round((cur_mem.get("swap_used_bytes") or 0) / (1024**2), 1)},
            "ram": {"status": "insufficient_data", "current_free_pct": cur_mem.get("free_pct")},
            "battery": {"status": "insufficient_data", "current_pct": cur_pwr.get("battery_pct"), "on_battery": cur_pwr.get("on_battery")},
        }
        return {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
            "epoch": now,
            "status": "insufficient_data",
            "sample_count": sample_count,
            "span_seconds": span_sec,
            "min_samples": min_samples,
            "min_span_minutes": min_span_sec // 60,
            "horizons": horizons,
            "rss_leaks": preds.get("rss_leaks", []),
            "correlations": correlations,
            "correlation_disclaimer": correlations["disclaimer"],
            "adaptive_schedule": power_detail.get("adaptive_profile", {}),
        }

    t0 = float(rows[0]["epoch"])
    t_days = [(float(r["epoch"]) - t0) / 86400.0 for r in rows]
    t_hours = [(float(r["epoch"]) - t0) / 3600.0 for r in rows]

    # Disk horizon
    dt = dict(preds.get("disk_trend") or {"status": "stable"})
    cur_avail_gib = float(cur_disk.get("avail_gib") or 0.0)
    disk_mib_day = float(dt.get("mib_per_day") or 0.0)
    dt["current_avail_gib"] = round(cur_avail_gib, 2)
    dt["projected_7d_avail_gib"] = round(max(0.0, cur_avail_gib - (disk_mib_day * 7.0) / 1024.0), 2)
    dt["projected_30d_avail_gib"] = round(max(0.0, cur_avail_gib - (disk_mib_day * 30.0) / 1024.0), 2)

    # Cache horizon
    ct = dict(preds.get("cache_trend") or {"status": "stable"})
    cur_cache_mb = float(rows[-1]["caches_total_bytes"] or 0) / (1024**2)
    cache_mib_day = float(ct.get("mib_per_day") or 0.0)
    ct["current_mb"] = round(cur_cache_mb, 1)
    ct["projected_7d_mb"] = round(max(0.0, cur_cache_mb + cache_mib_day * 7.0), 1)
    ct["projected_30d_mb"] = round(max(0.0, cur_cache_mb + cache_mib_day * 30.0), 1)

    # Swap horizon
    swap_mb_series = [float(r["swap_used_bytes"] or 0) / (1024**2) for r in rows]
    swap_reg = _ols_regression(t_hours, swap_mb_series)
    cur_swap_mb = float(cur_mem.get("swap_used_bytes") or 0) / (1024**2)
    swap_slope = round(swap_reg["slope"], 2) if swap_reg else 0.0
    if swap_slope > 10.0:
        sw_status = "rising"
    elif swap_slope < -10.0:
        sw_status = "shrinking"
    else:
        sw_status = "stable"
    hours_to_4g = (
        round(max(0.0, 4096.0 - cur_swap_mb) / swap_slope, 1)
        if swap_slope > 10.0 and cur_swap_mb < 4096.0
        else None
    )
    swap_h = {
        "status": sw_status,
        "mb_per_hour": swap_slope,
        "r2": round(swap_reg["r2"], 3) if swap_reg else 0.0,
        "current_mb": round(cur_swap_mb, 1),
        "projected_2h_mb": round(max(0.0, cur_swap_mb + swap_slope * 2.0), 1),
        "projected_6h_mb": round(max(0.0, cur_swap_mb + swap_slope * 6.0), 1),
        "hours_to_4gib": hours_to_4g,
    }

    # RAM free % horizon
    ram_pairs = [(h, float(r["free_pct"])) for h, r in zip(t_hours, rows) if r["free_pct"] is not None and r["free_pct"] >= 0]
    ram_reg = _ols_regression([p[0] for p in ram_pairs], [p[1] for p in ram_pairs]) if len(ram_pairs) >= min_samples else None
    cur_free = float(cur_mem.get("free_pct") if cur_mem.get("free_pct") is not None else (ram_pairs[-1][1] if ram_pairs else 0.0))
    ram_slope = round(ram_reg["slope"], 2) if ram_reg else 0.0
    if ram_slope < -1.0:
        ram_status = "declining"
    elif ram_slope > 1.0:
        ram_status = "recovering"
    else:
        ram_status = "stable"
    hours_to_15 = (
        round((cur_free - 15.0) / abs(ram_slope), 1)
        if ram_slope < -0.5 and cur_free > 15.0
        else None
    )
    ram_h = {
        "status": ram_status,
        "pct_per_hour": ram_slope,
        "r2": round(ram_reg["r2"], 3) if ram_reg else 0.0,
        "current_free_pct": round(cur_free, 1),
        "projected_1h_free_pct": round(max(0.0, min(100.0, cur_free + ram_slope)), 1),
        "projected_4h_free_pct": round(max(0.0, min(100.0, cur_free + ram_slope * 4.0)), 1),
        "hours_to_15pct_free": hours_to_15,
    }

    # Battery horizon
    batt_h = dict(preds.get("battery_drain") or {"status": "on_ac_or_insufficient_battery_window"})
    batt_h["current_pct"] = cur_pwr.get("battery_pct")
    batt_h["on_battery"] = bool(cur_pwr.get("on_battery"))

    return {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
        "epoch": now,
        "status": "ready",
        "sample_count": sample_count,
        "span_seconds": span_sec,
        "min_samples": min_samples,
        "min_span_minutes": min_span_sec // 60,
        "horizons": {
            "disk": dt,
            "cache": ct,
            "swap": swap_h,
            "ram": ram_h,
            "battery": batt_h,
        },
        "rss_leaks": preds.get("rss_leaks", []),
        "correlations": correlations,
        "correlation_disclaimer": correlations["disclaimer"],
        "adaptive_schedule": power_detail.get("adaptive_profile", {}),
    }
