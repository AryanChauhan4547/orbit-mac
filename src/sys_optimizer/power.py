"""Battery health, wattage, thermal state, sleep assertions, and adaptive power profiles."""

import json
import plistlib
import re
import time
from typing import Any, Dict, List, Optional

from sys_optimizer.core import get_cached, run_cmd


def collect_ioreg_battery() -> Dict[str, Any]:
    """Read AppleSmartBattery telemetry via ioreg -r -a -n AppleSmartBattery."""
    rc, out, _ = run_cmd(
        ["ioreg", "-r", "-a", "-n", "AppleSmartBattery"], timeout=3.0, text=False
    )
    if rc != 0 or not out:
        return {"present": False}
    try:
        items = plistlib.loads(out)
    except Exception:
        return {"present": False}
    if not items or not isinstance(items, list):
        return {"present": False}

    d = items[0]
    bdata = d.get("BatteryData") or {}
    ptel = d.get("PowerTelemetryData") or {}
    adapter = d.get("AdapterDetails") or {}

    design_mah = bdata.get("DesignCapacity") or d.get("DesignCapacity")
    nominal_mah = bdata.get("NominalChargeCapacity") or d.get("NominalChargeCapacity")
    raw_max_mah = bdata.get("AppleRawMaxCapacity") or d.get("AppleRawMaxCapacity")
    raw_cur_mah = bdata.get("AppleRawCurrentCapacity") or d.get("AppleRawCurrentCapacity")

    batt_power_mw = ptel.get("BatteryPower")
    sys_load_mw = ptel.get("SystemLoad")
    voltage_mv = d.get("Voltage")
    amperage_ma = d.get("Amperage")

    raw_health_pct: Optional[float] = None
    if design_mah and raw_max_mah:
        raw_health_pct = round((float(raw_max_mah) * 100.0) / float(design_mah), 1)
    nominal_health_pct: Optional[float] = None
    if design_mah and nominal_mah:
        nominal_health_pct = round((float(nominal_mah) * 100.0) / float(design_mah), 1)

    power_watts: Optional[float] = None
    if batt_power_mw is not None:
        power_watts = round(float(batt_power_mw) / 1000.0, 2)
    elif voltage_mv is not None and amperage_ma is not None:
        power_watts = round((float(voltage_mv) * float(amperage_ma)) / 1000000.0, 2)

    return {
        "present": True,
        "cycle_count": d.get("CycleCount"),
        "current_capacity_pct": d.get("CurrentCapacity"),
        "external_connected": bool(d.get("ExternalConnected", False)),
        "is_charging": bool(d.get("IsCharging", False)),
        "fully_charged": bool(d.get("FullyCharged", False)),
        "time_remaining_min": d.get("TimeRemaining"),
        "voltage_mv": voltage_mv,
        "amperage_ma": amperage_ma,
        "battery_power_mw": batt_power_mw,
        "battery_power_watts": power_watts,
        "system_load_mw": sys_load_mw,
        "design_capacity_mah": design_mah,
        "nominal_capacity_mah": nominal_mah,
        "raw_max_capacity_mah": raw_max_mah,
        "raw_current_capacity_mah": raw_cur_mah,
        "raw_health_pct": raw_health_pct,
        "nominal_health_pct": nominal_health_pct,
        "adapter_watts": adapter.get("Watts"),
    }


def collect_sppower(ro_conn=None, force_live: bool = False) -> Dict[str, Any]:
    """Read calibrated macOS battery health % and AC adapter watts from SPPowerDataType."""
    now = int(time.time())
    if not force_live and ro_conn is not None:
        cached = get_cached(ro_conn, "sppower_v2", now=now)
        if isinstance(cached, dict):
            return cached

    rc, out, _ = run_cmd(["system_profiler", "SPPowerDataType", "-json"], timeout=5.0)
    res: Dict[str, Any] = {
        "available": False,
        "updated_epoch": now,
        "health_status": "Unknown",
        "calibrated_max_capacity_pct": None,
        "cycle_count": None,
        "charger_connected": False,
        "charger_watts": None,
    }
    if rc != 0 or not out:
        return res
    try:
        data = json.loads(out)
    except ValueError:
        return res

    for item in data.get("SPPowerDataType", []):
        name = item.get("_name", "")
        if name == "spbattery_information":
            hi = item.get("sppower_battery_health_info") or {}
            res["available"] = True
            res["health_status"] = hi.get("sppower_battery_health", "Unknown")
            cap_str = str(hi.get("sppower_battery_health_maximum_capacity", "")).rstrip("%")
            if cap_str.isdigit():
                res["calibrated_max_capacity_pct"] = int(cap_str)
            cc = hi.get("sppower_battery_cycle_count")
            if isinstance(cc, int):
                res["cycle_count"] = cc
        elif name == "sppower_ac_charger_information":
            conn_flag = str(item.get("sppower_battery_charger_connected", "FALSE")).upper() == "TRUE"
            res["charger_connected"] = conn_flag
            watts = item.get("sppower_ac_charger_watts")
            if watts is not None:
                try:
                    res["charger_watts"] = int(str(watts).strip())
                except ValueError:
                    pass
    return res


def collect_pmset_assertions() -> Dict[str, Any]:
    """Parse active pmset sleep assertions and owning processes."""
    rc, out, _ = run_cmd(["pmset", "-g", "assertions"], timeout=3.0)
    flags: Dict[str, int] = {}
    owners: List[Dict[str, Any]] = []
    if rc != 0 or not out:
        return {"flags": flags, "preventing_sleep": []}

    in_system = False
    for ln in out.splitlines():
        s = ln.strip()
        if s.startswith("Assertion status system-wide:"):
            in_system = True
            continue
        if s.startswith("Listed by owning process:"):
            in_system = False
            continue
        if in_system:
            m = re.match(r"^([A-Za-z0-9_]+)\s+(\d+)$", s)
            if m:
                flags[m.group(1)] = int(m.group(2))
        else:
            m_own = re.match(
                r'^pid\s+(\d+)\(([^)]+)\):\s+\[[^\]]+\]\s+([0-9:]+)\s+([A-Za-z0-9_]+)\s+named:\s+"([^"]+)"',
                s,
            )
            if m_own:
                owners.append(
                    {
                        "pid": int(m_own.group(1)),
                        "process": m_own.group(2),
                        "duration": m_own.group(3),
                        "assertion": m_own.group(4),
                        "reason": m_own.group(5),
                    }
                )
    return {"flags": flags, "preventing_sleep": owners[:12]}


def determine_adaptive_profile(
    telemetry: Dict[str, Any],
    cfg: Dict[str, int],
    ro_conn=None,
) -> Dict[str, Any]:
    """Select adaptive optimization schedule & Colima timeout, syncing with Governor if present."""
    power = telemetry["power"]
    sysload = telemetry["sysload"]
    mem = telemetry["memory"]
    disk = telemetry["disk"]

    on_batt = bool(power["on_battery"])
    batt_pct = power.get("battery_pct")
    lpm = int(power.get("low_power_mode", 0))
    therm_healthy = bool(sysload["thermal_healthy"])
    vm_p = int(mem["vm_pressure_level"])

    colima_idle = cfg["IDLE_SECONDS"]
    if on_batt and batt_pct is not None and batt_pct <= 30:
        colima_idle = cfg["LOW_BATT_IDLE_SECONDS"]

    if disk["critical"]:
        profile = "Urgent-Disk"
        heavy_policy = "Run heavy disk cleanup immediately regardless of battery/thermal state"
    elif not therm_healthy:
        profile = "Thermal-Throttle"
        heavy_policy = f"Defer non-critical disk/hash scans while thermal={sysload['thermal']}"
    elif vm_p >= 2:
        profile = "Memory-Pressure"
        heavy_policy = "Defer heavy disk scans; prioritize memory alert & orphan sweep"
    elif lpm == 1 or (on_batt and batt_pct is not None and batt_pct <= 30):
        profile = "Battery-Saver"
        heavy_policy = f"Defer heavy pass on low battery/LPM; shorten Colima idle to {colima_idle}s"
    elif on_batt:
        profile = "Balanced-Battery"
        heavy_policy = "Normal 6h heavy interval when thermal healthy & battery > 20%"
    else:
        profile = "AC-Performance"
        heavy_policy = f"Full 6h heavy cleanup & {colima_idle}s Colima idle grace on AC power"

    result: Dict[str, Any] = {
        "profile": profile,
        "colima_idle_limit_seconds": colima_idle,
        "heavy_cleanup_policy": heavy_policy,
        "governor_synced": False,
    }

    try:
        from sys_optimizer.governor import get_active_profile  # type: ignore

        gov = get_active_profile(ro_conn=ro_conn, live={"telemetry": telemetry, "cfg": cfg})
        if isinstance(gov, dict) and gov.get("profile"):
            gov_profile = str(gov.get("profile"))
            gov_mode = str(gov.get("mode", "auto"))
            gov_idle = gov.get("idle_seconds")
            result["governor_synced"] = True
            result["governor_profile"] = gov_profile
            result["governor_mode"] = gov_mode
            if gov.get("reason"):
                result["governor_reason"] = gov["reason"]
            if isinstance(gov_idle, int) and gov_idle > 0:
                result["colima_idle_limit_seconds"] = gov_idle
            if gov_mode == "manual" and not disk["critical"] and therm_healthy and vm_p < 2:
                result["profile"] = gov_profile
                if gov.get("description"):
                    result["heavy_cleanup_policy"] = str(gov["description"])
    except ImportError:
        pass
    except Exception:
        pass

    return result


def collect_power_detail(
    telemetry: Dict[str, Any],
    processes: Optional[Dict[str, Any]] = None,
    ro_conn=None,
    force_live: bool = False,
    cfg: Optional[Dict[str, int]] = None,
) -> Dict[str, Any]:
    """Assemble full battery health, wattage, thermal state, assertions, and drain attribution."""
    ioreg = collect_ioreg_battery()
    sppower = collect_sppower(ro_conn=ro_conn, force_live=force_live)
    assertions = collect_pmset_assertions()
    adaptive = determine_adaptive_profile(
        telemetry,
        cfg or {"IDLE_SECONDS": 90, "LOW_BATT_IDLE_SECONDS": 30},
        ro_conn=ro_conn,
    )

    calibrated_pct = sppower.get("calibrated_max_capacity_pct")
    raw_pct = ioreg.get("raw_health_pct")
    effective_health = calibrated_pct if calibrated_pct is not None else raw_pct

    top_drain: List[Dict[str, Any]] = []
    if processes:
        for c in processes.get("top_cpu", [])[:5]:
            if c["cpu_pct"] > 0:
                top_drain.append(c)

    return {
        "ioreg": ioreg,
        "sppower": sppower,
        "calibrated_health_pct": calibrated_pct,
        "effective_health_pct": effective_health,
        "health_status": sppower.get("health_status", "Unknown"),
        "cycle_count": ioreg.get("cycle_count") or sppower.get("cycle_count"),
        "power_watts": ioreg.get("battery_power_watts"),
        "adapter_watts": sppower.get("charger_watts") or ioreg.get("adapter_watts"),
        "assertions": assertions,
        "top_cpu_drain": top_drain,
        "adaptive_profile": adaptive,
    }
