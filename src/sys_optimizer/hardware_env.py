"""Cached display, USB/Bluetooth/Audio/SSD peripheral health, sleep/wake forensics, and boot history."""

import json
import plistlib
import re
import sqlite3
import time
from typing import Any, Dict, List, Optional, Tuple

from sys_optimizer.core import get_cached, run_cmd

_SP_TYPES = (
    "SPDisplaysDataType",
    "SPUSBDataType",
    "SPBluetoothDataType",
    "SPAudioDataType",
)
_SP_CACHE_KEY = "hardware_env_sp_v3"
_SP_CACHE_TTL = 1800
_SP_MEMO: Dict[str, Any] = {"ts": 0.0, "data": None}


def _fetch_hardware_sp(
    ro_conn: Optional[sqlite3.Connection] = None,
    refresh: bool = False,
) -> Tuple[Dict[str, Any], str]:
    """Fetch combined system_profiler display/USB/BT/audio JSON via kv_cache or live call."""
    now = int(time.time())
    mono = time.monotonic()

    if not refresh and ro_conn is not None:
        cached = get_cached(ro_conn, _SP_CACHE_KEY, now=now, max_age_override=_SP_CACHE_TTL)
        if isinstance(cached, dict):
            return cached, "kv_cache"

    if not refresh and _SP_MEMO["data"] is not None and (mono - _SP_MEMO["ts"]) < 15.0:
        return _SP_MEMO["data"], "process_memo"

    rc, out, _ = run_cmd(["system_profiler", *_SP_TYPES, "-json"], timeout=8.0)
    if rc != 0 or not out:
        return {}, "unavailable"
    try:
        parsed = json.loads(out)
        if isinstance(parsed, dict):
            _SP_MEMO["ts"] = mono
            _SP_MEMO["data"] = parsed
            return parsed, "live"
    except ValueError:
        pass
    return {}, "unavailable"


def collect_display_info(
    ro_conn: Optional[sqlite3.Connection] = None,
    refresh: bool = False,
) -> Dict[str, Any]:
    """Collect Apple GPU and connected display telemetry from cached SPDisplaysDataType."""
    now = int(time.time())
    data, source = _fetch_hardware_sp(ro_conn=ro_conn, refresh=refresh)
    gpus: List[Dict[str, Any]] = []
    displays: List[Dict[str, Any]] = []

    for gpu in data.get("SPDisplaysDataType", []):
        gpus.append(
            {
                "name": gpu.get("_name") or gpu.get("sppci_model") or "Unknown GPU",
                "model": gpu.get("sppci_model") or gpu.get("_name"),
                "cores": gpu.get("sppci_cores"),
                "metal_support": gpu.get("spdisplays_mtlgpufamilysupport"),
                "bus": gpu.get("sppci_bus"),
            }
        )
        for disp in gpu.get("spdisplays_ndrvs", []) or []:
            displays.append(
                {
                    "name": disp.get("_name", "Display"),
                    "pixels": disp.get("_spdisplays_pixels"),
                    "resolution": disp.get("_spdisplays_resolution"),
                    "pixel_resolution": disp.get("spdisplays_pixelresolution"),
                    "connection_type": disp.get("spdisplays_connection_type"),
                    "display_type": disp.get("spdisplays_display_type"),
                    "is_main": disp.get("spdisplays_main") == "spdisplays_yes",
                    "mirror": disp.get("spdisplays_mirror") == "spdisplays_on",
                    "online": disp.get("spdisplays_online") == "spdisplays_yes",
                    "ambient_brightness": disp.get("spdisplays_ambient_brightness") == "spdisplays_yes",
                    "vendor_id": disp.get("_spdisplays_display-vendor-id"),
                    "product_id": disp.get("_spdisplays_display-product-id"),
                }
            )

    return {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
        "epoch": now,
        "source": source,
        "available": bool(gpus or displays),
        "gpu_count": len(gpus),
        "display_count": len(displays),
        "gpus": gpus,
        "displays": displays,
    }


def _flatten_usb_items(items: List[Dict[str, Any]], bus_name: str = "") -> List[Dict[str, Any]]:
    found: List[Dict[str, Any]] = []
    for item in items or []:
        if not isinstance(item, dict):
            continue
        children = item.get("_items")
        if "vendor_id" in item or "product_id" in item or "serial_num" in item or not children:
            if item.get("_name"):
                found.append(
                    {
                        "name": item.get("_name"),
                        "manufacturer": item.get("manufacturer"),
                        "vendor_id": item.get("vendor_id"),
                        "product_id": item.get("product_id"),
                        "serial_num": item.get("serial_num"),
                        "speed": item.get("device_speed"),
                        "bus": bus_name,
                    }
                )
        if isinstance(children, list):
            found.extend(_flatten_usb_items(children, bus_name=item.get("_name") or bus_name))
    return found


def _collect_disk0_smart(
    ro_conn: Optional[sqlite3.Connection] = None,
    refresh: bool = False,
) -> Dict[str, Any]:
    """Collect SSD SMART and NVMe wear telemetry from `diskutil info -plist disk0`."""
    now = int(time.time())
    if not refresh and ro_conn is not None:
        cached = get_cached(ro_conn, "diskutil_disk0_v3", now=now, max_age_override=1800)
        if isinstance(cached, dict):
            return cached

    rc, out, _ = run_cmd(["diskutil", "info", "-plist", "disk0"], timeout=4.0, text=False)
    if rc != 0 or not out:
        return {"available": False, "device": "disk0"}
    try:
        pl = plistlib.loads(out)
    except Exception:
        return {"available": False, "device": "disk0"}

    smart_raw = pl.get("SMARTDeviceSpecificKeysMayVaryNotGuaranteed") or {}
    temp_k = smart_raw.get("TEMPERATURE")
    temp_c = round(float(temp_k) - 273.15, 1) if isinstance(temp_k, (int, float)) and temp_k > 150 else None
    return {
        "available": True,
        "device": pl.get("DeviceIdentifier") or "disk0",
        "model": pl.get("IORegistryEntryName") or pl.get("MediaName"),
        "bus_protocol": pl.get("BusProtocol"),
        "solid_state": bool(pl.get("SolidState", False)),
        "internal": bool(pl.get("Internal", False)),
        "total_size_bytes": int(pl.get("TotalSize") or pl.get("Size") or 0),
        "block_size": int(pl.get("DeviceBlockSize") or 4096),
        "smart_status": pl.get("SMARTStatus") or "Unknown",
        "nvme_smart": {
            "temperature_c": temp_c,
            "percentage_used": smart_raw.get("PERCENTAGE_USED"),
            "available_spare": smart_raw.get("AVAILABLE_SPARE"),
            "power_on_hours": smart_raw.get("POWER_ON_HOURS_0"),
            "power_cycles": smart_raw.get("POWER_CYCLES_0"),
            "unsafe_shutdowns": smart_raw.get("UNSAFE_SHUTDOWNS_0"),
            "media_errors": smart_raw.get("MEDIA_ERRORS_0"),
            "error_log_entries": smart_raw.get("NUM_ERROR_INFO_LOG_ENTRIES_0"),
        },
    }


def collect_peripherals_info(
    ro_conn: Optional[sqlite3.Connection] = None,
    refresh: bool = False,
) -> Dict[str, Any]:
    """Collect USB devices, Bluetooth controller/devices, Audio endpoints, and internal SSD SMART."""
    now = int(time.time())
    data, source = _fetch_hardware_sp(ro_conn=ro_conn, refresh=refresh)

    usb_devices = _flatten_usb_items(data.get("SPUSBDataType", []) or [])

    bt_controllers: List[Dict[str, Any]] = []
    bt_connected: List[Dict[str, Any]] = []
    for bt in data.get("SPBluetoothDataType", []) or []:
        props = bt.get("controller_properties")
        if isinstance(props, dict):
            bt_controllers.append(
                {
                    "state": props.get("controller_state"),
                    "chipset": props.get("controller_chipset"),
                    "firmware": props.get("controller_firmwareVersion"),
                    "address": props.get("controller_address"),
                    "discoverable": props.get("controller_discoverable"),
                    "transport": props.get("controller_transport"),
                    "vendor": props.get("controller_vendorID"),
                }
            )
        for key in ("device_connected", "device_not_connected"):
            devs = bt.get(key)
            if isinstance(devs, list):
                for d_wrap in devs:
                    if isinstance(d_wrap, dict):
                        for dname, dinfo in d_wrap.items():
                            if isinstance(dinfo, dict):
                                bt_connected.append(
                                    {
                                        "name": dname,
                                        "connected": key == "device_connected",
                                        "address": dinfo.get("device_address"),
                                        "battery_pct": dinfo.get("device_batteryLevelMain"),
                                        "minor_type": dinfo.get("device_minorType"),
                                    }
                                )

    audio_devices: List[Dict[str, Any]] = []
    for grp in data.get("SPAudioDataType", []) or []:
        for dev in grp.get("_items", []) or []:
            audio_devices.append(
                {
                    "name": dev.get("_name"),
                    "manufacturer": dev.get("coreaudio_device_manufacturer"),
                    "transport": dev.get("coreaudio_device_transport"),
                    "sample_rate": dev.get("coreaudio_device_srate"),
                    "input_channels": dev.get("coreaudio_device_input", 0),
                    "output_channels": dev.get("coreaudio_device_output", 0),
                    "default_input": dev.get("coreaudio_default_audio_input_device") == "spaudio_yes",
                    "default_output": dev.get("coreaudio_default_audio_output_device") == "spaudio_yes",
                    "default_system": dev.get("coreaudio_default_audio_system_device") == "spaudio_yes",
                }
            )

    ssd = _collect_disk0_smart(ro_conn=ro_conn, refresh=refresh)

    return {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
        "epoch": now,
        "source": source,
        "usb_count": len(usb_devices),
        "usb_devices": usb_devices,
        "bluetooth": {
            "controllers": bt_controllers,
            "devices": bt_connected,
            "connected_count": sum(1 for d in bt_connected if d["connected"]),
        },
        "audio_count": len(audio_devices),
        "audio_devices": audio_devices,
        "storage_smart": ssd,
    }


def _parse_pmset_stats() -> Dict[str, int]:
    rc, out, _ = run_cmd(["pmset", "-g", "stats"], timeout=3.0)
    res = {"sleep_count": 0, "dark_wake_count": 0, "user_wake_count": 0}
    if rc != 0 or not out:
        return res
    for ln in out.splitlines():
        if ":" not in ln:
            continue
        k, v = ln.split(":", 1)
        ks = k.strip().lower()
        val = int(v.strip()) if v.strip().isdigit() else 0
        if "sleep count" in ks:
            res["sleep_count"] = val
        elif "dark wake" in ks:
            res["dark_wake_count"] = val
        elif "user wake" in ks:
            res["user_wake_count"] = val
    return res


def _parse_pmset_sched() -> List[Dict[str, str]]:
    rc, out, _ = run_cmd(["pmset", "-g", "sched"], timeout=3.0)
    if rc != 0 or not out:
        return []
    events: List[Dict[str, str]] = []
    pat = re.compile(r"^\[\d+\]\s+(\S+)\s+at\s+(.+?)\s+by\s+'([^']+)'")
    for ln in out.splitlines():
        m = pat.match(ln.strip())
        if m:
            events.append({"kind": m.group(1), "at": m.group(2), "owner": m.group(3)})
    return events


def _parse_pmset_assertions() -> Dict[str, Any]:
    rc, out, _ = run_cmd(["pmset", "-g", "assertions"], timeout=3.0)
    flags: Dict[str, int] = {}
    owners: List[Dict[str, Any]] = []
    if rc != 0 or not out:
        return {"flags": flags, "preventing_sleep": []}
    in_sys = False
    for ln in out.splitlines():
        s = ln.strip()
        if s.startswith("Assertion status system-wide:"):
            in_sys = True
            continue
        if s.startswith("Listed by owning process:"):
            in_sys = False
            continue
        if in_sys:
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
    return {"flags": flags, "preventing_sleep": owners[:15]}


def _parse_pmset_log(
    ro_conn: Optional[sqlite3.Connection] = None,
    refresh: bool = False,
) -> Tuple[Dict[str, Any], str]:
    """Analyze Sleep / DarkWake / UserWake transitions and battery drain from `pmset -g log`."""
    now = int(time.time())
    if not refresh and ro_conn is not None:
        cached = get_cached(ro_conn, "sleep_wake_log_v3", now=now, max_age_override=1800)
        if isinstance(cached, dict):
            return cached, "kv_cache"

    rc, out, _ = run_cmd(["pmset", "-g", "log"], timeout=5.0)
    if rc != 0 or not out:
        return {
            "events": [],
            "dark_wakes": 0,
            "user_wakes": 0,
            "sleeps": 0,
            "dark_wake_reasons": {},
            "slow_drivers": [],
            "sleep_battery_drain_events": [],
            "dark_wake_battery_impact": "unavailable",
        }, "unavailable"

    events: List[Dict[str, Any]] = []
    dark_reasons: Dict[str, int] = {}
    slow_drivers: Dict[str, int] = {}

    line_re = re.compile(r"^(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\s+[+-]\d{4})\s+(Sleep|DarkWake|Wake)\s+\t?(.*)$")
    charge_re = re.compile(r"Using\s+(BATT|Batt|AC)\s*(?:\(Charge:(\d+)%\))?", re.IGNORECASE)
    slow_re = re.compile(r"\[([^\]]+?)\s+is slow\([^)]*?(\d+)\s*ms\)\]")

    for ln in out.splitlines():
        if "is slow(" in ln:
            for m_slow in slow_re.finditer(ln):
                drv = m_slow.group(1).strip()
                ms = int(m_slow.group(2))
                if ms > slow_drivers.get(drv, 0):
                    slow_drivers[drv] = ms
            continue
        m = line_re.match(ln)
        if not m:
            continue
        ts_str, kind, rest = m.group(1), m.group(2), m.group(3).strip()
        m_ch = charge_re.search(rest)
        power_src = m_ch.group(1).upper() if m_ch else None
        charge_pct = int(m_ch.group(2)) if (m_ch and m_ch.group(2)) else None
        reason = rest.split("Using ")[0].strip() if "Using " in rest else rest
        if kind == "DarkWake":
            m_due = re.search(r"due to\s+(.+?)(?:\s+Using|$)", rest)
            key = m_due.group(1).strip() if m_due else "unspecified"
            dark_reasons[key] = dark_reasons.get(key, 0) + 1
        events.append(
            {
                "timestamp": ts_str,
                "kind": kind,
                "power_source": power_src,
                "charge_pct": charge_pct,
                "reason": reason[:160],
            }
        )

    # Measure sleep-window battery drops correlated with DarkWakes
    drain_events: List[Dict[str, Any]] = []
    last_sleep: Optional[Dict[str, Any]] = None
    darks_during_sleep = 0
    for ev in events:
        if ev["kind"] == "Sleep":
            last_sleep = ev
            darks_during_sleep = 0
        elif ev["kind"] == "DarkWake" and last_sleep is not None:
            darks_during_sleep += 1
        elif ev["kind"] == "Wake" and last_sleep is not None:
            c0 = last_sleep.get("charge_pct")
            c1 = ev.get("charge_pct")
            if (
                last_sleep.get("power_source") == "BATT"
                and isinstance(c0, int)
                and isinstance(c1, int)
                and c0 > c1
            ):
                drain_events.append(
                    {
                        "sleep_at": last_sleep["timestamp"],
                        "wake_at": ev["timestamp"],
                        "start_pct": c0,
                        "end_pct": c1,
                        "drop_pct": c0 - c1,
                        "dark_wakes_during_sleep": darks_during_sleep,
                    }
                )
            last_sleep = None
            darks_during_sleep = 0

    dark_count = sum(1 for e in events if e["kind"] == "DarkWake")
    wake_count = sum(1 for e in events if e["kind"] == "Wake")
    sleep_count = sum(1 for e in events if e["kind"] == "Sleep")
    max_drop = max((d["drop_pct"] for d in drain_events), default=0)
    if max_drop >= 5 or dark_count >= 15:
        impact = "high"
    elif max_drop >= 2 or dark_count >= 6:
        impact = "moderate"
    else:
        impact = "low"

    top_slow = [
        {"driver": k, "max_delay_ms": v}
        for k, v in sorted(slow_drivers.items(), key=lambda kv: kv[1], reverse=True)[:10]
    ]
    return {
        "events": events[-30:],
        "total_events_parsed": len(events),
        "dark_wakes": dark_count,
        "user_wakes": wake_count,
        "sleeps": sleep_count,
        "dark_wake_reasons": dark_reasons,
        "slow_drivers": top_slow,
        "sleep_battery_drain_events": drain_events[-10:],
        "dark_wake_battery_impact": impact,
    }, "live"


def collect_sleep_wake_info(
    ro_conn: Optional[sqlite3.Connection] = None,
    refresh: bool = False,
) -> Dict[str, Any]:
    """Collect Sleep/DarkWake/UserWake stats, assertions, schedules, and battery sleep drain analysis."""
    now = int(time.time())
    stats = _parse_pmset_stats()
    sched = _parse_pmset_sched()
    assertions = _parse_pmset_assertions()
    log_analysis, log_source = _parse_pmset_log(ro_conn=ro_conn, refresh=refresh)

    return {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
        "epoch": now,
        "stats": stats,
        "scheduled_events": sched,
        "assertions": assertions,
        "log_source": log_source,
        "log_analysis": log_analysis,
    }


def collect_boot_info() -> Dict[str, Any]:
    """Collect kernel boottime, uptime, and recent reboot/shutdown history from `last -10 reboot`."""
    now = int(time.time())
    boottime_epoch = 0
    boottime_str = ""
    rc_b, out_b, _ = run_cmd(["sysctl", "-n", "kern.boottime"], timeout=2.0)
    if rc_b == 0 and out_b:
        boottime_str = out_b.strip()
        m = re.search(r"sec\s*=\s*(\d+)", boottime_str)
        if m:
            boottime_epoch = int(m.group(1))

    uptime_sec = max(0, now - boottime_epoch) if boottime_epoch else 0
    days = uptime_sec // 86400
    hrs = (uptime_sec % 86400) // 3600
    mins = (uptime_sec % 3600) // 60
    uptime_human = f"{days}d {hrs}h {mins}m" if days else (f"{hrs}h {mins}m" if hrs else f"{mins}m")

    rc_l, out_l, _ = run_cmd(["last", "-10", "reboot"], timeout=3.0)
    entries: List[Dict[str, Any]] = []
    wtmp_begins = ""
    if rc_l == 0 and out_l:
        for ln in out_l.splitlines():
            s = ln.strip()
            if not s:
                continue
            if s.startswith("wtmp begins"):
                wtmp_begins = s
                continue
            if s.startswith("reboot"):
                ts = s.split("time", 1)[1].strip() if "time" in s else s
                entries.append({"kind": "reboot", "timestamp_text": ts, "raw": s})
            elif s.startswith("shutdown"):
                ts = s.split("time", 1)[1].strip() if "time" in s else s
                entries.append({"kind": "shutdown", "timestamp_text": ts, "raw": s})

    # Detect reboots without a clean preceding shutdown (newest-first in `last` output)
    unclean_reboots: List[Dict[str, Any]] = []
    for idx, item in enumerate(entries):
        if item["kind"] == "reboot":
            # In `last` newest-first output, the shutdown immediately before a reboot appears at idx+1
            # Wait: on clean reboot, `reboot time 03:50` is followed by `shutdown time 03:50`.
            # The very oldest reboot (bottom of wtmp) has no prior shutdown.
            next_item = entries[idx + 1] if idx + 1 < len(entries) else None
            if next_item is not None and next_item["kind"] != "shutdown":
                unclean_reboots.append(item)

    return {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
        "epoch": now,
        "boottime_epoch": boottime_epoch,
        "boottime_iso": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(boottime_epoch)) if boottime_epoch else "",
        "boottime_raw": boottime_str,
        "uptime_seconds": uptime_sec,
        "uptime_human": uptime_human,
        "recent_events": entries,
        "reboot_count": sum(1 for e in entries if e["kind"] == "reboot"),
        "shutdown_count": sum(1 for e in entries if e["kind"] == "shutdown"),
        "unclean_reboots_suspected": unclean_reboots,
        "wtmp_begins": wtmp_begins,
    }
