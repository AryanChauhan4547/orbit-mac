"""Digital Twin baseline envelope (p50/p90/min/max), subsystem dependency graph, and deterministic what-if simulator."""

import json
import sqlite3
import time
from typing import Any, Dict, List, Optional, Tuple

from sys_optimizer.core import format_bytes

_SUPPORTED_SCENARIOS = (
    "docker_up",
    "colima_4cpu_4gb",
    "browser_tabs_plus_20",
    "xcode_build",
    "on_battery_eco",
    "cleanup_deep",
    "idle_all_dev",
    "ram_delta_mb=N,disk_delta_gb=N",
)


def _ro_query(conn: Optional[sqlite3.Connection], sql: str, params: Tuple[Any, ...] = ()) -> List[sqlite3.Row]:
    if conn is None:
        return []
    try:
        return conn.execute(sql, params).fetchall()
    except sqlite3.Error:
        return []


def _percentile(sorted_vals: List[float], pct: float) -> float:
    """Linear-interpolated percentile over pre-sorted non-empty float list."""
    n = len(sorted_vals)
    if n == 1:
        return round(sorted_vals[0], 3)
    idx = (pct / 100.0) * (n - 1)
    lo = int(idx)
    hi = min(n - 1, lo + 1)
    frac = idx - lo
    val = sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * frac
    return round(val, 3)


def _extract_metric_series(rows: List[sqlite3.Row]) -> Dict[str, List[float]]:
    series: Dict[str, List[float]] = {
        "free_pct": [],
        "vm_pressure": [],
        "swap_used_mb": [],
        "cpu_busy_pct": [],
        "load_1m": [],
        "disk_avail_gib": [],
        "disk_cap_pct": [],
        "caches_total_mb": [],
        "battery_pct": [],
        "battery_power_w": [],
        "health_score": [],
    }
    for r in rows:
        if r["free_pct"] is not None:
            series["free_pct"].append(float(r["free_pct"]))
        if r["vm_pressure"] is not None:
            series["vm_pressure"].append(float(r["vm_pressure"]))
        if r["swap_used_bytes"] is not None:
            series["swap_used_mb"].append(float(r["swap_used_bytes"]) / (1024**2))
        if r["cpu_user_pct"] is not None and r["cpu_sys_pct"] is not None:
            series["cpu_busy_pct"].append(float(r["cpu_user_pct"]) + float(r["cpu_sys_pct"]))
        if r["load_1m"] is not None:
            series["load_1m"].append(float(r["load_1m"]))
        if r["disk_avail_bytes"] is not None:
            series["disk_avail_gib"].append(float(r["disk_avail_bytes"]) / (1024**3))
        if r["disk_cap_pct"] is not None:
            series["disk_cap_pct"].append(float(r["disk_cap_pct"]))
        if r["caches_total_bytes"] is not None:
            series["caches_total_mb"].append(float(r["caches_total_bytes"]) / (1024**2))
        if r["battery_pct"] is not None:
            series["battery_pct"].append(float(r["battery_pct"]))
        if r["battery_power_mw"] is not None:
            series["battery_power_w"].append(abs(float(r["battery_power_mw"])) / 1000.0)
        if r["health_score"] is not None:
            series["health_score"].append(float(r["health_score"]))
    return series


def _compute_envelope(series: Dict[str, List[float]]) -> Dict[str, Dict[str, Any]]:
    out: Dict[str, Dict[str, Any]] = {}
    for k, vals in series.items():
        if not vals:
            continue
        s = sorted(vals)
        out[k] = {
            "metric_key": k,
            "sample_count": len(s),
            "p50": _percentile(s, 50.0),
            "p90": _percentile(s, 90.0),
            "min_val": round(s[0], 3),
            "max_val": round(s[-1], 3),
        }
    return out


def update_twin_baselines(rw_conn: sqlite3.Connection) -> Dict[str, Any]:
    """Compute learned p50/p90/min/max baselines from telemetry_samples and upsert into twin_baselines."""
    now = int(time.time())
    try:
        rows = rw_conn.execute(
            """
            SELECT epoch, free_pct, vm_pressure, swap_used_bytes, cpu_user_pct, cpu_sys_pct,
                   load_1m, disk_avail_bytes, disk_cap_pct, caches_total_bytes,
                   battery_pct, battery_power_mw, health_score
            FROM telemetry_samples
            ORDER BY epoch DESC
            LIMIT 288
            """
        ).fetchall()
    except sqlite3.OperationalError as exc:
        return {"ok": False, "error": f"telemetry_samples missing: {exc}", "metrics_updated": 0}

    series = _extract_metric_series(rows)
    envelope = _compute_envelope(series)
    updated = 0
    try:
        for k, stats in envelope.items():
            meta = json.dumps({"window_samples": len(rows)}, separators=(",", ":"))
            rw_conn.execute(
                """
                INSERT OR REPLACE INTO twin_baselines(
                    metric_key, updated_epoch, sample_count, p50, p90, min_val, max_val, meta_json
                ) VALUES(?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    k,
                    now,
                    stats["sample_count"],
                    stats["p50"],
                    stats["p90"],
                    stats["min_val"],
                    stats["max_val"],
                    meta,
                ),
            )
            updated += 1
    except sqlite3.OperationalError as exc:
        return {
            "ok": False,
            "error": f"twin_baselines table missing: {exc}",
            "metrics_updated": 0,
            "sample_count": len(rows),
        }

    return {
        "ok": True,
        "updated_epoch": now,
        "sample_count": len(rows),
        "metrics_updated": updated,
        "baselines": envelope,
    }


def _current_state_from_inputs(
    snapshot: Optional[Dict[str, Any]],
    ro_conn: Optional[sqlite3.Connection],
) -> Dict[str, Any]:
    """Extract normalized current state dict from live snapshot or latest SQLite telemetry_samples row."""
    if snapshot:
        tel = snapshot.get("telemetry") or {}
        mem = tel.get("memory") or snapshot.get("memory") or {}
        cpu = tel.get("cpu") or {}
        cu = snapshot.get("cpu_usage") or {}
        disk = tel.get("disk") or snapshot.get("disk") or {}
        pwr = tel.get("power") or snapshot.get("power") or {}
        sysload = tel.get("sysload") or snapshot.get("sysload") or {}
        col = snapshot.get("colima") or (snapshot.get("services") or {}).get("colima") or {}
        pg = (snapshot.get("services") or {}).get("postgres") or {}
        sto = snapshot.get("storage") or {}
        pdet = snapshot.get("battery_detail") or {}
        hs = snapshot.get("health_score") or {}
        procs = snapshot.get("processes") or {}

        total_gib = float(mem.get("total_gib") or 16.0)
        free_pct = float(mem.get("free_pct") if mem.get("free_pct") is not None else 35.0)
        total_disk_gib = round(((disk.get("avail_kb", 0) or 0) + (disk.get("used_kb", 0) or 0)) / (1024**2), 2)
        return {
            "source": "snapshot",
            "total_ram_gib": total_gib,
            "free_pct": free_pct,
            "vm_pressure": int(mem.get("vm_pressure_level") or 1),
            "swap_used_mb": round(float(mem.get("swap_used_bytes") or 0) / (1024**2), 1),
            "cpu_busy_pct": float(cu.get("busy_pct") if cu.get("busy_pct") is not None else 15.0),
            "load_1m": float(cpu.get("load_1m") or 1.0),
            "hw_ncpu": max(1, int(cpu.get("hw_ncpu") or 8)),
            "disk_total_gib": total_disk_gib or 460.0,
            "disk_avail_gib": float(disk.get("avail_gib") or 0.0),
            "disk_cap_pct": float(disk.get("capacity_pct") or 0.0),
            "reclaimable_bytes": int(sto.get("total_reclaimable_bytes") or 0),
            "on_battery": bool(pwr.get("on_battery", False)),
            "battery_pct": pwr.get("battery_pct"),
            "power_watts": abs(float(pdet.get("power_watts") or 6.0)),
            "thermal_state": int(sysload.get("thermal_state") or 0),
            "colima_running": bool(col.get("running", False)),
            "colima_containers": int(col.get("containers_running") or 0),
            "postgres_healthy": bool(pg.get("healthy", False)),
            "health_score": float(hs.get("total") if hs.get("total") is not None else 90.0),
            "top_coalitions": procs.get("top_coalitions", [])[:6],
        }

    rows = _ro_query(
        ro_conn,
        """
        SELECT free_pct, vm_pressure, swap_used_bytes, cpu_user_pct, cpu_sys_pct, load_1m,
               disk_avail_bytes, disk_total_bytes, disk_cap_pct, caches_total_bytes,
               battery_pct, on_battery, battery_power_mw, thermal_state, health_score, colima_running
        FROM telemetry_samples
        ORDER BY epoch DESC LIMIT 1
        """,
    )
    if rows:
        r = rows[0]
        total_d_gib = round(float(r["disk_total_bytes"] or 0) / (1024**3), 2)
        avail_d_gib = round(float(r["disk_avail_bytes"] or 0) / (1024**3), 2)
        busy = (
            float(r["cpu_user_pct"] or 0.0) + float(r["cpu_sys_pct"] or 0.0)
            if r["cpu_user_pct"] is not None
            else 15.0
        )
        return {
            "source": "sqlite_latest",
            "total_ram_gib": 16.0,
            "free_pct": float(r["free_pct"] if r["free_pct"] is not None else 35.0),
            "vm_pressure": int(r["vm_pressure"] or 1),
            "swap_used_mb": round(float(r["swap_used_bytes"] or 0) / (1024**2), 1),
            "cpu_busy_pct": round(busy, 1),
            "load_1m": float(r["load_1m"] or 1.0),
            "hw_ncpu": 8,
            "disk_total_gib": total_d_gib or 460.0,
            "disk_avail_gib": avail_d_gib,
            "disk_cap_pct": float(r["disk_cap_pct"] or 0.0),
            "reclaimable_bytes": int(r["caches_total_bytes"] or 0),
            "on_battery": bool(r["on_battery"]),
            "battery_pct": r["battery_pct"],
            "power_watts": round(abs(float(r["battery_power_mw"] or 6000)) / 1000.0, 2),
            "thermal_state": int(r["thermal_state"] or 0),
            "colima_running": bool(r["colima_running"]),
            "colima_containers": 0,
            "postgres_healthy": True,
            "health_score": float(r["health_score"] if r["health_score"] is not None else 90.0),
            "top_coalitions": [],
        }

    return {
        "source": "defaults",
        "total_ram_gib": 16.0,
        "free_pct": 35.0,
        "vm_pressure": 1,
        "swap_used_mb": 0.0,
        "cpu_busy_pct": 15.0,
        "load_1m": 1.5,
        "hw_ncpu": 8,
        "disk_total_gib": 460.0,
        "disk_avail_gib": 100.0,
        "disk_cap_pct": 78.0,
        "reclaimable_bytes": 512 * 1024**2,
        "on_battery": False,
        "battery_pct": 80,
        "power_watts": 6.0,
        "thermal_state": 0,
        "colima_running": False,
        "colima_containers": 0,
        "postgres_healthy": True,
        "health_score": 90.0,
        "top_coalitions": [],
    }


def _build_dependency_graph(state: Dict[str, Any]) -> Dict[str, Any]:
    """Build deterministic subsystem coupling graph for Apple Silicon workstation."""
    nodes = [
        {"id": "ram_vm", "label": "Unified Memory & Swap", "state": "healthy" if state["vm_pressure"] == 1 else "pressured", "metric": f"{state['free_pct']}% free, swap {state['swap_used_mb']} MiB"},
        {"id": "cpu_thermal", "label": "CPU & Thermal Envelope", "state": "healthy" if state["thermal_state"] <= 1 else "throttled", "metric": f"load {state['load_1m']:.2f}, thermal={state['thermal_state']}"},
        {"id": "apfs_storage", "label": "APFS Storage & Caches", "state": "healthy" if state["disk_cap_pct"] < 85 else "constrained", "metric": f"{state['disk_avail_gib']:.1f} GiB free ({state['disk_cap_pct']}%)"},
        {"id": "battery_power", "label": "Battery & Power Rail", "state": "battery" if state["on_battery"] else "ac", "metric": f"{state['power_watts']} W"},
        {"id": "colima_docker", "label": "Colima / Docker VM", "state": "running" if state["colima_running"] else "stopped", "metric": f"containers={state['colima_containers']}"},
        {"id": "postgres", "label": "Postgres 19 Cluster", "state": "running" if state["postgres_healthy"] else "stopped", "metric": "port 5432"},
        {"id": "browsers_ide", "label": "Browser & IDE Coalitions", "state": "active", "metric": f"{len(state['top_coalitions'])} tracked top coalitions"},
    ]
    edges = [
        {"from": "colima_docker", "to": "ram_vm", "effect": "Reserves 2-4 GiB unified memory when VM is running"},
        {"from": "colima_docker", "to": "battery_power", "effect": "Increases idle draw by ~3-5 W"},
        {"from": "colima_docker", "to": "apfs_storage", "effect": "Stores qcow2 disk & build cache in ~/.colima"},
        {"from": "browsers_ide", "to": "ram_vm", "effect": "Dominates user-space phys_footprint & swap pressure"},
        {"from": "browsers_ide", "to": "cpu_thermal", "effect": "Drives sustained load spikes and thermal transitions"},
        {"from": "postgres", "to": "ram_vm", "effect": "Shared buffers & local connections"},
        {"from": "apfs_storage", "to": "ram_vm", "effect": "Low APFS free space (<15 GiB) constrains dynamic swap growth"},
    ]
    return {"nodes": nodes, "edges": edges}


def collect_twin(
    ro_conn: Optional[sqlite3.Connection] = None,
    snapshot: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Collect Digital Twin baselines, live envelope deviations, dependency graph, and available scenarios."""
    now = int(time.time())
    state = _current_state_from_inputs(snapshot, ro_conn)

    stored_rows = _ro_query(
        ro_conn,
        "SELECT metric_key, updated_epoch, sample_count, p50, p90, min_val, max_val FROM twin_baselines ORDER BY metric_key ASC",
    )
    baselines: Dict[str, Dict[str, Any]] = {}
    baseline_source = "twin_baselines"
    if stored_rows:
        for r in stored_rows:
            baselines[r["metric_key"]] = {
                "metric_key": r["metric_key"],
                "updated_epoch": int(r["updated_epoch"]),
                "sample_count": int(r["sample_count"]),
                "p50": float(r["p50"]),
                "p90": float(r["p90"]),
                "min_val": float(r["min_val"]),
                "max_val": float(r["max_val"]),
            }
    else:
        baseline_source = "computed_from_telemetry_samples"
        t_rows = _ro_query(
            ro_conn,
            """
            SELECT free_pct, vm_pressure, swap_used_bytes, cpu_user_pct, cpu_sys_pct,
                   load_1m, disk_avail_bytes, disk_cap_pct, caches_total_bytes,
                   battery_pct, battery_power_mw, health_score
            FROM telemetry_samples ORDER BY epoch DESC LIMIT 288
            """,
        )
        if t_rows:
            baselines = _compute_envelope(_extract_metric_series(t_rows))
        else:
            baseline_source = "unavailable_no_samples"

    # Compare current live state against p50/p90 envelope
    deviations: List[Dict[str, Any]] = []
    checks = [
        ("free_pct", state["free_pct"], "lower_is_worse"),
        ("swap_used_mb", state["swap_used_mb"], "higher_is_worse"),
        ("load_1m", state["load_1m"], "higher_is_worse"),
        ("disk_cap_pct", state["disk_cap_pct"], "higher_is_worse"),
        ("health_score", state["health_score"], "lower_is_worse"),
    ]
    for mkey, cur_val, direction in checks:
        b = baselines.get(mkey)
        if not b:
            continue
        status = "within_normal"
        if direction == "higher_is_worse" and cur_val > b["p90"] and b["p90"] > 0:
            status = "above_p90"
        elif direction == "lower_is_worse" and cur_val < b["min_val"]:
            status = "below_learned_min"
        deviations.append(
            {
                "metric": mkey,
                "current": round(cur_val, 2),
                "p50": b["p50"],
                "p90": b["p90"],
                "status": status,
            }
        )

    sample_count = max((b.get("sample_count", 0) for b in baselines.values()), default=0)
    return {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
        "epoch": now,
        "ready": sample_count >= 6,
        "sample_count": sample_count,
        "baseline_source": baseline_source,
        "current_state": state,
        "baselines": baselines,
        "deviations": deviations,
        "dependency_graph": _build_dependency_graph(state),
        "supported_scenarios": list(_SUPPORTED_SCENARIOS),
    }


def _parse_custom_deltas(scenario: str) -> Optional[Dict[str, float]]:
    """Parse comma-separated `ram_delta_mb=N,disk_delta_gb=N,cpu_delta=N` scenario strings."""
    if "=" not in scenario:
        return None
    allowed = {"ram_delta_mb", "disk_delta_gb", "cpu_delta", "power_delta_w"}
    parsed: Dict[str, float] = {}
    for part in scenario.split(","):
        p = part.strip()
        if not p or "=" not in p:
            return None
        k, v = p.split("=", 1)
        ks = k.strip()
        if ks not in allowed:
            return None
        try:
            parsed[ks] = float(v.strip())
        except ValueError:
            return None
    return parsed if parsed else None


def simulate_what_if(
    scenario: str,
    snapshot: Optional[Dict[str, Any]] = None,
    ro_conn: Optional[sqlite3.Connection] = None,
) -> Dict[str, Any]:
    """Deterministic zero-side-effect Digital Twin what-if simulator."""
    state = _current_state_from_inputs(snapshot, ro_conn)
    sc = (scenario or "").strip()
    sc_low = sc.lower()

    ram_delta_mb = 0.0
    disk_delta_gb = 0.0
    load_delta = 0.0
    power_delta_w = 0.0
    thermal_shift = 0
    notes: List[str] = []

    custom = _parse_custom_deltas(sc)
    if custom is not None:
        ram_delta_mb = custom.get("ram_delta_mb", 0.0)
        disk_delta_gb = custom.get("disk_delta_gb", 0.0)
        load_delta = custom.get("cpu_delta", 0.0)
        power_delta_w = custom.get("power_delta_w", 0.0)
        notes.append("Applied custom parameter deltas deterministically")
    elif sc_low == "docker_up":
        if state["colima_running"]:
            notes.append("Colima/Docker VM is already running; marginal startup delta is 0")
        else:
            ram_delta_mb = 1536.0
            disk_delta_gb = 0.25
            load_delta = 0.45
            power_delta_w = 3.5
            notes.append("Models starting Colima VM (~1.5 GiB active footprint, +3.5 W)")
    elif sc_low == "colima_4cpu_4gb":
        if state["colima_running"]:
            ram_delta_mb = 2048.0
            load_delta = 0.6
            power_delta_w = 2.0
            notes.append("Models upgrading active Colima VM to 4 vCPU / 4 GiB RAM allocation")
        else:
            ram_delta_mb = 4096.0
            disk_delta_gb = 0.5
            load_delta = 1.2
            power_delta_w = 5.5
            notes.append("Models cold-starting Colima VM with 4 vCPU / 4 GiB RAM allocation")
    elif sc_low == "browser_tabs_plus_20":
        ram_delta_mb = 1800.0
        load_delta = 0.65
        power_delta_w = 1.8
        notes.append("Models +20 active browser renderer tabs (~90 MiB/tab)")
    elif sc_low == "xcode_build":
        ram_delta_mb = 3072.0
        disk_delta_gb = 2.5
        load_delta = 4.5
        power_delta_w = 12.0
        thermal_shift = 1
        notes.append("Models parallel Swift/C++ build (+3 GiB RAM, +2.5 GiB DerivedData, +12 W, thermal shift)")
    elif sc_low == "on_battery_eco":
        if state["colima_running"]:
            ram_delta_mb = -1024.0
            power_delta_w = -3.5
            load_delta = -0.3
            notes.append("Eco governor shortens Colima idle to 30s and defers background scans")
        else:
            power_delta_w = -1.5
            notes.append("Eco governor defers heavy disk/hash scans and prioritizes low-power posture")
    elif sc_low == "cleanup_deep":
        reclaim_gb = round(state["reclaimable_bytes"] / (1024**3), 2)
        disk_delta_gb = -reclaim_gb
        notes.append(f"Simulates safe cleanup reclaiming ~{format_bytes(state['reclaimable_bytes'])} (excluding protected paths)")
    elif sc_low == "idle_all_dev":
        if state["colima_running"]:
            ram_delta_mb = -1536.0
            load_delta = -0.45
            power_delta_w = -3.5
            notes.append("Simulates idling Colima VM + sweeping allowlisted orphan dev processes")
        else:
            ram_delta_mb = -128.0
            power_delta_w = -0.4
            notes.append("Colima already stopped; estimates minor orphan/helper RAM reclamation")
    else:
        return {
            "ok": False,
            "scenario": scenario,
            "error": f"Unknown what-if scenario '{scenario}'",
            "supported_scenarios": list(_SUPPORTED_SCENARIOS),
            "side_effects": "none (deterministic simulation)",
        }

    total_ram_mb = max(1024.0, state["total_ram_gib"] * 1024.0)
    cur_free_mb = (state["free_pct"] / 100.0) * total_ram_mb
    proj_free_mb = max(0.0, min(total_ram_mb, cur_free_mb - ram_delta_mb))
    proj_free_pct = round((proj_free_mb * 100.0) / total_ram_mb, 1)

    overflow_mb = max(0.0, (ram_delta_mb - cur_free_mb * 0.65)) if ram_delta_mb > 0 else 0.0
    proj_swap_mb = round(max(0.0, state["swap_used_mb"] + overflow_mb * 0.5 + (ram_delta_mb * 0.1 if ram_delta_mb < 0 else 0.0)), 1)

    proj_disk_avail = round(max(0.0, state["disk_avail_gib"] - disk_delta_gb), 2)
    proj_cap_pct = round(
        max(0.0, min(100.0, 100.0 - ((proj_disk_avail * 100.0) / max(1.0, state["disk_total_gib"])))),
        1,
    )
    proj_load = round(max(0.0, state["load_1m"] + load_delta), 2)
    proj_power_w = round(max(1.0, state["power_watts"] + power_delta_w), 2)
    proj_thermal = max(0, min(3, state["thermal_state"] + thermal_shift))

    # Estimate health score delta deterministically
    hs_delta = 0.0
    if proj_free_pct < 15.0 and state["free_pct"] >= 15.0:
        hs_delta -= 6.0
    elif proj_free_pct >= 20.0 and state["free_pct"] < 20.0:
        hs_delta += 4.0
    if proj_cap_pct >= 88.0 and state["disk_cap_pct"] < 88.0:
        hs_delta -= 5.0
    elif proj_cap_pct < 80.0 and state["disk_cap_pct"] >= 80.0:
        hs_delta += 4.0
    if proj_thermal >= 2 and state["thermal_state"] < 2:
        hs_delta -= 6.0
    if (proj_load / state["hw_ncpu"]) >= 1.25 and (state["load_1m"] / state["hw_ncpu"]) < 1.25:
        hs_delta -= 3.0
    proj_health = round(max(0.0, min(100.0, state["health_score"] + hs_delta)), 1)

    risks: List[str] = []
    if proj_free_pct < 15.0:
        risks.append(f"Projected free RAM drops to {proj_free_pct}% (elevated memory pressure risk)")
    if proj_disk_avail < 15.0:
        risks.append(f"Projected APFS free space drops to {proj_disk_avail} GiB (<15 GiB critical threshold)")
    if proj_thermal >= 2:
        risks.append("Projected thermal escalation may trigger CPU/GPU throttling")
    if not risks:
        risks.append("Within safe thermal, memory, and disk headroom")

    return {
        "ok": True,
        "scenario": scenario,
        "side_effects": "none (deterministic simulation)",
        "baseline": {
            "free_pct": state["free_pct"],
            "swap_used_mb": state["swap_used_mb"],
            "disk_avail_gib": state["disk_avail_gib"],
            "disk_cap_pct": state["disk_cap_pct"],
            "load_1m": state["load_1m"],
            "power_watts": state["power_watts"],
            "thermal_state": state["thermal_state"],
            "health_score": state["health_score"],
        },
        "projected": {
            "free_pct": proj_free_pct,
            "swap_used_mb": proj_swap_mb,
            "disk_avail_gib": proj_disk_avail,
            "disk_cap_pct": proj_cap_pct,
            "load_1m": proj_load,
            "power_watts": proj_power_w,
            "thermal_state": proj_thermal,
            "health_score": proj_health,
        },
        "deltas": {
            "ram_delta_mb": round(ram_delta_mb, 1),
            "disk_delta_gb": round(disk_delta_gb, 2),
            "load_delta": round(load_delta, 2),
            "power_delta_w": round(power_delta_w, 2),
            "health_score_delta": round(proj_health - state["health_score"], 1),
        },
        "risk_assessment": risks,
        "notes": notes,
    }
