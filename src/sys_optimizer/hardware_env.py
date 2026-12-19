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


def _parse_pmset_stats() -> Dict[str, Optional[int]]:
    rc, out, err = run_cmd(["pmset", "-g", "stats"], timeout=3.0)
    keys = {"sleep count": "sleep_count", "dark wake count": "dark_wake_count",
            "user wake count": "user_wake_count"}
    res = {k: None for k in keys.values()}
    if rc != 0 or not out or (err or "").strip():
        return res
    seen = set()
    for ln in out.splitlines():
        label, sep, raw = ln.partition(":")
        key = keys.get(" ".join(label.lower().split())) if sep else None
        if key is None:
            continue
        val = raw.strip()
        res[key] = int(val) if key not in seen and re.fullmatch(r"[0-9]{1,18}", val) else None
        seen.add(key)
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


_SLEEP_EVIDENCE_SCHEMA = 1
_SLEEP_LOG_COUNT_KEYS = ("sleeps", "dark_wakes", "user_wakes")
_SLEEP_ENDPOINT_LIMIT = 10


def _sleep_stamp(value):
    from datetime import datetime
    try:
        return datetime.strptime(value, "%Y-%m-%d %H:%M:%S %z")
    except (TypeError, ValueError):
        return None


def sleep_wake_evidence(report):
    """Observe logged counts and comparable endpoints, never attributed drain."""
    out = {"logged_counts": None, "log_count_source": "unavailable",
           "battery_endpoint_windows": [], "attributable_battery_impact": "unavailable"}
    if not isinstance(report, dict):
        return out
    total = report.get("total_events_parsed")
    counts = {k: report.get(k) for k in _SLEEP_LOG_COUNT_KEYS}
    if (type(total) is not int or total <= 0
            or any(type(v) is not int or not 0 <= v <= total for v in counts.values())
            or sum(counts.values()) != total):
        return out
    out["logged_counts"] = counts
    schema = report.get("sleep_evidence_schema")
    if type(schema) is not int or schema != _SLEEP_EVIDENCE_SCHEMA:
        out["log_count_source"] = "legacy_log_counts_only"
        return out
    out["log_count_source"] = "parsed_log_transitions"
    rows = report.get("battery_endpoint_windows")
    if not isinstance(rows, list) or len(rows) > min(_SLEEP_ENDPOINT_LIMIT, counts["sleeps"], counts["user_wakes"]):
        return out
    valid = []
    last_end, counted_wakes = None, 0
    for row in rows:
        if not isinstance(row, dict) or row.get("power_source_scope") != "logged_batt_transitions":
            return out
        a, b, change, wakes = (row.get(k) for k in ("start_pct", "end_pct", "change_pct_points", "dark_wakes_during_sleep"))
        start, end = _sleep_stamp(row.get("sleep_at")), _sleep_stamp(row.get("wake_at"))
        if (type(a) is not int or type(b) is not int or not 0 <= a <= 100 or not 0 <= b <= 100
                or type(change) is not int or change != b - a
                or type(wakes) is not int or not 0 <= wakes <= counts["dark_wakes"]
                or not start or not end or end <= start
                or (last_end is not None and start < last_end)):
            return out
        last_end = end
        counted_wakes += wakes
        valid.append({k: row[k] for k in ("sleep_at", "wake_at", "start_pct", "end_pct",
                                         "change_pct_points", "dark_wakes_during_sleep", "power_source_scope")})
    if counted_wakes <= counts["dark_wakes"]:
        out["battery_endpoint_windows"] = valid
    return out


def _scoped_sleep_log(report):
    """Keep existing history fields, but do not restore obsolete impact heuristics."""
    view = sleep_wake_evidence(report)
    windows = view["battery_endpoint_windows"]
    counts = view["logged_counts"] or {k: None for k in _SLEEP_LOG_COUNT_KEYS}
    return {**report, **counts,
            "battery_endpoint_windows": windows,
            # Compatible positives only. These are endpoint drops in percentage
            # points, not energy measured or caused by sleep/DarkWake.
            "sleep_battery_drain_events": [
                dict(row, drop_pct=-row["change_pct_points"]) for row in windows
                if row["change_pct_points"] < 0],
            "dark_wake_battery_impact": "unavailable"}


def _cached_sleep_log(conn, now):
    """Same single cache lookup and TTL, but do not trust a future read time."""
    try:
        row = conn.execute("SELECT updated_ts, payload_json FROM kv_cache WHERE key = ?",
                           ("sleep_wake_log_v3",)).fetchone()
        if not row:
            return None
        read_at = row[0]
        # Do not schedule/pull a second reading solely for a future or
        # otherwise unorderable local row. It contributes no evidence.
        if type(read_at) is not int or read_at <= 0 or read_at > now:
            return {}
        if now - read_at > 1800:
            return None
        data = json.loads(row[1])
        return data if isinstance(data, dict) else None
    except (sqlite3.Error, OSError, ValueError, TypeError, IndexError, RecursionError):
        return None


def _parse_pmset_log(
    ro_conn: Optional[sqlite3.Connection] = None,
    refresh: bool = False,
) -> Tuple[Dict[str, Any], str]:
    """Read the existing log once; never infer power consumption from wake frequency."""
    now = int(time.time())
    if not refresh and ro_conn is not None:
        cached = _cached_sleep_log(ro_conn, now)
        if isinstance(cached, dict):
            # Honor the same cache hit/TTL even across an upgrade. Old
            # cached impact and battery windows did not prove source validity.
            return _scoped_sleep_log(cached), "kv_cache"

    rc, out, err = run_cmd(["pmset", "-g", "log"], timeout=5.0)
    if rc != 0 or not out or (err or "").strip():
        # Keep the prior successful-read cache cadence even if the payload
        # is unusable. "live" is how bytes were read, not proof of evidence.
        return _scoped_sleep_log({"sleep_evidence_schema": _SLEEP_EVIDENCE_SCHEMA, "events": [],
                                  "total_events_parsed": 0, "dark_wake_reasons": {},
                                  "slow_drivers": []}), ("live" if rc == 0 and out else "unavailable")

    events: List[Dict[str, Any]] = []
    dark_reasons: Dict[str, int] = {}
    slow_drivers: Dict[str, int] = {}
    battery_windows: List[Dict[str, Any]] = []
    active = None

    line_re = re.compile(r"^(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\s+[+-]\d{4})\s+(Sleep|DarkWake|Wake)\b\s*(.*)$")
    power_re = re.compile(r"\bUsing\s+(BATT|AC)\b\s*(?:\(Charge:\s*(\d{1,3})%\))?", re.IGNORECASE)
    transition_like = re.compile(r"^\d{4}-\d{2}-\d{2}\s+\S+\s+\S+\s+(Sleep|DarkWake|Wake)\b")
    changed_source = re.compile(r"\b(?:power\s*source|external\s*power)\b.{0,25}\b(?:chang|switch|connect|disconnect)\w*\b", re.IGNORECASE)
    slow_re = re.compile(r"\[([^\]]+?)\s+is slow\([^)]*?(\d+)\s*ms\)\]")

    for ln in out.splitlines():
        if "is slow(" in ln:
            for m_slow in slow_re.finditer(ln):
                drv = m_slow.group(1).strip()
                ms = int(m_slow.group(2))
                if ms > slow_drivers.get(drv, 0):
                    slow_drivers[drv] = ms
        m = line_re.match(ln)
        if not m:
            if active is not None and (transition_like.match(ln) or changed_source.search(ln)
                    or any(p.group(1).upper() != "BATT" for p in power_re.finditer(ln))):
                active["known"] = False
            continue
        ts_str, kind, rest = m.group(1), m.group(2), m.group(3).strip()
        stamp = _sleep_stamp(ts_str)
        if stamp is None:
            if active is not None:
                active["known"] = False
            continue
        powers = list(power_re.finditer(rest))
        match = powers[0] if len(powers) == 1 else None
        source = match.group(1).upper() if match else None
        charge = int(match.group(2)) if match and match.group(2) is not None else None
        if charge is not None and not 0 <= charge <= 100:
            charge = None
        charge_valid = not re.search(r"\bCharge\s*:", rest, re.IGNORECASE) or charge is not None
        known_battery = source == "BATT" and charge_valid and not changed_source.search(rest)
        reason = rest[:powers[0].start()].strip() if powers else rest
        if kind == "DarkWake":
            cause = re.search(r"due to\s+(.+)$", reason)
            key = cause.group(1).strip() if cause else "unspecified"
            dark_reasons[key] = dark_reasons.get(key, 0) + 1
        events.append({"timestamp": ts_str, "kind": kind, "power_source": source,
                       "charge_pct": charge, "reason": reason[:160]})
        if kind == "Sleep":
            active = {"at": ts_str, "last": stamp, "charge": charge, "wakes": 0,
                      "known": known_battery and charge is not None}
        elif active is not None:
            active["known"] = active["known"] and stamp > active["last"] and known_battery
            active["last"] = stamp
            if kind == "DarkWake":
                active["wakes"] += 1
            elif kind == "Wake":
                if active["known"] and charge is not None:
                    # Only the endpoints are observed. Even a fully logged
                    # pair does not establish continuous source or causation.
                    battery_windows.append({"sleep_at": active["at"], "wake_at": ts_str,
                            "start_pct": active["charge"], "end_pct": charge,
                            "change_pct_points": charge - active["charge"],
                            "dark_wakes_during_sleep": active["wakes"],
                            "power_source_scope": "logged_batt_transitions"})
                    if len(battery_windows) > _SLEEP_ENDPOINT_LIMIT:
                        battery_windows.pop(0)
                active = None

    top_slow = [{"driver": k, "max_delay_ms": v}
                for k, v in sorted(slow_drivers.items(), key=lambda kv: kv[1], reverse=True)[:10]]
    result = {"sleep_evidence_schema": _SLEEP_EVIDENCE_SCHEMA, "events": events[-30:],
              "total_events_parsed": len(events),
              "dark_wakes": sum(1 for e in events if e["kind"] == "DarkWake"),
              "user_wakes": sum(1 for e in events if e["kind"] == "Wake"),
              "sleeps": sum(1 for e in events if e["kind"] == "Sleep"),
              "dark_wake_reasons": dark_reasons, "slow_drivers": top_slow,
              "battery_endpoint_windows": battery_windows}
    return _scoped_sleep_log(result), "live"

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
