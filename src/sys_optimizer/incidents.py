"""DiagnosticReports (.ips/.diag/.crash/.shutdownStall) forensics, boot anomaly detector, and Smart Alert Center."""

import json
import os
import re
import sqlite3
import time
from typing import Any, Dict, List, Optional, Tuple

from sys_optimizer.core import HOME, format_bytes, run_cmd

_ALERT_COOLDOWN_SEC = 900
_DIAG_DIRS = (
    ("user", os.path.join(HOME, "Library", "Logs", "DiagnosticReports")),
    ("system", "/Library/Logs/DiagnosticReports"),
)
_DIAG_EXTENSIONS = (
    ".ips",
    ".diag",
    ".crash",
    ".spin",
    ".shutdownStall",
)


def _ro_query(conn: Optional[sqlite3.Connection], sql: str, params: Tuple[Any, ...] = ()) -> List[sqlite3.Row]:
    if conn is None:
        return []
    try:
        return conn.execute(sql, params).fetchall()
    except sqlite3.Error:
        return []


def _append_timeline_safe(
    conn: Optional[sqlite3.Connection],
    domain: str,
    kind: str,
    severity: str,
    summary: str,
    detail: Optional[Dict[str, Any]] = None,
    epoch: Optional[int] = None,
) -> None:
    if conn is None:
        return
    ep = int(time.time()) if epoch is None else epoch
    ts_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ep))
    try:
        conn.execute(
            """
            INSERT INTO timeline_events(epoch, ts_iso, domain, kind, severity, summary, detail_json)
            VALUES(?, ?, ?, ?, ?, ?, ?)
            """,
            (ep, ts_iso, domain, kind, severity, summary, json.dumps(detail or {}, separators=(",", ":"))),
        )
    except sqlite3.Error:
        pass


def _parse_ips_report(path: str, mtime: int, scope: str) -> Dict[str, Any]:
    """Parse macOS `.ips` v2 2-part JSON (line 1 metadata + lines 2..EOF JSON body)."""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            raw = f.read(524288)
    except OSError as exc:
        return {
            "path": path,
            "filename": os.path.basename(path),
            "scope": scope,
            "kind": "crash",
            "subject": os.path.basename(path),
            "epoch": mtime,
            "ts_iso": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(mtime)),
            "summary": f"Unreadable .ips report ({exc})",
            "unreadable": True,
        }

    header: Dict[str, Any] = {}
    body: Dict[str, Any] = {}
    parts = raw.split("\n", 1)
    try:
        first_obj = json.loads(parts[0])
        if isinstance(first_obj, dict):
            header = first_obj
    except ValueError:
        pass

    if header and len(parts) == 2 and parts[1].strip():
        try:
            second_obj = json.loads(parts[1])
            if isinstance(second_obj, dict):
                body = second_obj
        except ValueError:
            pass
    elif not header:
        try:
            whole_obj = json.loads(raw)
            if isinstance(whole_obj, dict):
                body = whole_obj
        except ValueError:
            pass

    fname = os.path.basename(path)
    bug_type = str(header.get("bug_type") or body.get("bug_type") or "")
    subject = str(header.get("app_name") or header.get("name") or body.get("procName") or fname.split("-")[0])
    bundle_id = str(header.get("bundleID") or "")
    incident_id = str(header.get("incident_id") or body.get("incident") or "")
    is_sim = bool(header.get("is_simulated"))
    ts_str = str(header.get("timestamp") or body.get("captureTime") or body.get("date") or "")

    term = body.get("termination") if isinstance(body.get("termination"), dict) else {}
    exc_info = body.get("exception") if isinstance(body.get("exception"), dict) else {}
    signal_name = exc_info.get("signal") or exc_info.get("type") or term.get("indicator") or ""

    if bug_type == "298" or fname.startswith("JetsamEvent"):
        kind = "jetsam"
        mem_status = body.get("memoryStatus") if isinstance(body.get("memoryStatus"), dict) else {}
        largest = body.get("largestProcess") or ""
        subject = str(largest or subject or "JetsamEvent")
        summary = f"Jetsam memory event (bug_type={bug_type or '298'}, largest={largest or 'unknown'}, pageSize={mem_status.get('pageSize', '?')})"
    elif bug_type in ("210", "308") or "panic" in fname.lower():
        kind = "panic"
        summary = f"Kernel/system panic report ({fname})"
    elif fname.startswith("ExcUserFault") or is_sim:
        kind = "user_fault"
        summary = f"ExcUserFault on {subject} (simulated={is_sim}, bug_type={bug_type or '?'})"
    else:
        kind = "crash"
        sig_desc = f" [{signal_name}]" if signal_name else ""
        summary = f"{subject} crash (.ips bug_type={bug_type or '?'}){sig_desc}"

    return {
        "path": path,
        "filename": fname,
        "scope": scope,
        "kind": kind,
        "subject": subject,
        "bundle_id": bundle_id,
        "bug_type": bug_type,
        "incident_id": incident_id,
        "is_simulated": is_sim,
        "signal": str(signal_name),
        "termination": term,
        "exception": exc_info,
        "timestamp_raw": ts_str,
        "epoch": mtime,
        "ts_iso": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(mtime)),
        "summary": summary,
        "unreadable": False,
    }


def _parse_text_diag_report(path: str, mtime: int, scope: str) -> Dict[str, Any]:
    """Parse `.diag`, `.cpu_resource.diag`, `.crash`, `.spin`, and `.shutdownStall` headers safely."""
    fname = os.path.basename(path)
    if fname.endswith(".shutdownStall"):
        return {
            "path": path,
            "filename": fname,
            "scope": scope,
            "kind": "shutdown_stall",
            "subject": "shutdown_stall",
            "bundle_id": "",
            "is_simulated": False,
            "signal": "ShutdownStall",
            "timestamp_raw": "",
            "epoch": mtime,
            "ts_iso": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(mtime)),
            "summary": f"Shutdown stall spindump captured ({fname})",
            "unreadable": False,
        }

    fields: Dict[str, str] = {}
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            for _ in range(45):
                ln = f.readline()
                if not ln:
                    break
                if ":" in ln:
                    k, v = ln.split(":", 1)
                    ks = k.strip()
                    if ks in (
                        "Date/Time",
                        "End time",
                        "Command",
                        "Process",
                        "Path",
                        "Identifier",
                        "Version",
                        "Incident Identifier",
                        "Event",
                        "Action taken",
                        "Exception Type",
                        "Termination Reason",
                    ):
                        fields[ks] = v.strip()
    except OSError as exc:
        return {
            "path": path,
            "filename": fname,
            "scope": scope,
            "kind": "diag",
            "subject": fname,
            "epoch": mtime,
            "ts_iso": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(mtime)),
            "summary": f"Unreadable report ({exc})",
            "unreadable": True,
        }

    subject = fields.get("Command") or fields.get("Process") or fname.split("_")[0]
    if "[" in subject:
        subject = subject.split("[", 1)[0].strip()
    bundle_id = fields.get("Identifier") or ""
    if fname.endswith(".cpu_resource.diag") or "cpu_resource" in fname:
        kind = "cpu_resource"
    elif fname.endswith(".wakeups_resource.diag"):
        kind = "wakeups_resource"
    elif fname.endswith(".diskwrites_resource.diag"):
        kind = "diskwrites_resource"
    elif fname.endswith(".crash"):
        kind = "crash"
    elif fname.endswith(".spin"):
        kind = "hang"
    else:
        kind = "diag"

    reason = fields.get("Exception Type") or fields.get("Event") or fields.get("Termination Reason") or fields.get("Action taken") or ""
    extra = f" ({reason})" if reason else ""
    return {
        "path": path,
        "filename": fname,
        "scope": scope,
        "kind": kind,
        "subject": subject,
        "bundle_id": bundle_id,
        "incident_id": fields.get("Incident Identifier", ""),
        "is_simulated": False,
        "signal": reason,
        "timestamp_raw": fields.get("Date/Time", ""),
        "epoch": mtime,
        "ts_iso": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(mtime)),
        "summary": f"{subject} {kind}{extra}",
        "unreadable": False,
    }


def _scan_diagnostic_reports(days: int) -> List[Dict[str, Any]]:
    now = int(time.time())
    cutoff = now - max(1, days) * 86400
    reports: List[Dict[str, Any]] = []
    seen_paths: set = set()

    for scope, base_dir in _DIAG_DIRS:
        if not os.path.isdir(base_dir):
            continue
        base_depth = base_dir.rstrip(os.sep).count(os.sep)
        for cur_root, dirs, files in os.walk(base_dir):
            depth = cur_root.rstrip(os.sep).count(os.sep) - base_depth
            dirs[:] = [d for d in dirs if d not in ("Retired", "DiagnosticLogs")] if depth < 1 else []
            for fn in sorted(files):
                if not fn.endswith(_DIAG_EXTENSIONS):
                    continue
                fpath = os.path.join(cur_root, fn)
                if os.path.islink(fpath) or fpath in seen_paths:
                    continue
                seen_paths.add(fpath)
                try:
                    st = os.stat(fpath)
                    mtime = int(st.st_mtime)
                except OSError:
                    continue
                if mtime < cutoff:
                    continue
                if fn.endswith(".ips"):
                    reports.append(_parse_ips_report(fpath, mtime, scope))
                else:
                    reports.append(_parse_text_diag_report(fpath, mtime, scope))

    reports.sort(key=lambda r: r["epoch"], reverse=True)
    return reports[:120]


def _analyze_boot_anomalies() -> Dict[str, Any]:
    """Inspect `last -10 reboot` and `kern.boottime` for unclean or rapid reboots."""
    rc, out, _ = run_cmd(["last", "-10", "reboot"], timeout=3.0)
    entries: List[Dict[str, str]] = []
    if rc == 0 and out:
        for ln in out.splitlines():
            s = ln.strip()
            if s.startswith("reboot"):
                ts = s.split("time", 1)[1].strip() if "time" in s else s
                entries.append({"kind": "reboot", "timestamp_text": ts})
            elif s.startswith("shutdown"):
                ts = s.split("time", 1)[1].strip() if "time" in s else s
                entries.append({"kind": "shutdown", "timestamp_text": ts})

    unclean_reboots: List[Dict[str, str]] = []
    for idx, ev in enumerate(entries):
        if ev["kind"] == "reboot":
            nxt = entries[idx + 1] if idx + 1 < len(entries) else None
            if nxt is not None and nxt["kind"] != "shutdown":
                unclean_reboots.append(ev)

    reboot_events = [e for e in entries if e["kind"] == "reboot"]
    return {
        "recent_boot_events": entries,
        "reboot_count": len(reboot_events),
        "shutdown_count": sum(1 for e in entries if e["kind"] == "shutdown"),
        "unclean_reboots": unclean_reboots,
        "rapid_reboots_detected": len(reboot_events) >= 3,
    }


def collect_incidents(
    ro_conn: Optional[sqlite3.Connection] = None,
    days: int = 14,
) -> Dict[str, Any]:
    """Collect DiagnosticReports crashes/diag/shutdownStall, boot anomalies, repeated failures, and evidence vs hypotheses."""
    now = int(time.time())
    reports = _scan_diagnostic_reports(days=days)
    boot = _analyze_boot_anomalies()

    counts_by_subject: Dict[Tuple[str, str], List[Dict[str, Any]]] = {}
    by_kind: Dict[str, int] = {}
    for rep in reports:
        by_kind[rep["kind"]] = by_kind.get(rep["kind"], 0) + 1
        if not rep.get("is_simulated"):
            counts_by_subject.setdefault((rep["subject"], rep["kind"]), []).append(rep)

    repeated_failures: List[Dict[str, Any]] = []
    for (subj, kind), items in sorted(counts_by_subject.items(), key=lambda kv: len(kv[1]), reverse=True):
        if len(items) >= 2:
            repeated_failures.append(
                {
                    "subject": subj,
                    "kind": kind,
                    "count": len(items),
                    "latest_ts": items[0]["ts_iso"],
                    "latest_path": items[0]["path"],
                }
            )

    observed_evidence: List[Dict[str, Any]] = []
    hypotheses: List[Dict[str, Any]] = []

    for rep in reports[:10]:
        observed_evidence.append(
            {
                "source": rep["path"],
                "timestamp": rep["ts_iso"],
                "kind": rep["kind"],
                "fact": rep["summary"],
            }
        )
    for ub in boot["unclean_reboots"]:
        observed_evidence.append(
            {
                "source": "last -10 reboot",
                "timestamp": ub["timestamp_text"],
                "kind": "unclean_reboot",
                "fact": f"Reboot entry at '{ub['timestamp_text']}' lacks an immediately preceding shutdown entry in wtmp",
            }
        )

    for rf in repeated_failures:
        hypotheses.append(
            {
                "subject": rf["subject"],
                "confidence": "medium",
                "basis": f"Observed {rf['count']} '{rf['kind']}' diagnostic reports in last {days}d",
                "hypothesis": f"Recurring '{rf['kind']}' events for {rf['subject']} may reflect transient resource pressure, plugin/extension instability, or repeated daemon restarts (unverified root cause).",
                "recommended_check": f"Inspect {rf['latest_path']} and run sysopt --performance",
            }
        )
    if any(r["kind"] == "shutdown_stall" for r in reports):
        st = next(r for r in reports if r["kind"] == "shutdown_stall")
        hypotheses.append(
            {
                "subject": "shutdown_stall",
                "confidence": "low",
                "basis": f"Observed binary spindump {st['filename']} at {st['ts_iso']}",
                "hypothesis": "A process or kext took longer than the shutdown watchdog window before reboot; exact blocker is inside the binary spindump (requires root `spindump -i` to decode).",
                "recommended_check": "Check active Docker/background processes before shutdown or inspect via `sudo spindump -i` if recurring",
            }
        )
    if boot["unclean_reboots"]:
        hypotheses.append(
            {
                "subject": "boot_history",
                "confidence": "low",
                "basis": f"{len(boot['unclean_reboots'])} reboot entry without prior shutdown in `last -10 reboot`",
                "hypothesis": "Could indicate an unexpected power loss, kernel hang, or forced shutdown (or wtmp log boundary).",
                "recommended_check": "Cross-check `sysopt --sleep-wake` and `diskutil info disk0` unsafe shutdown counter",
            }
        )

    stored_incidents = _ro_query(
        ro_conn,
        "SELECT id, epoch, ts_iso, kind, subject, path, summary FROM incidents ORDER BY epoch DESC LIMIT 50",
    )

    return {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
        "epoch": now,
        "days": days,
        "total_reports": len(reports),
        "by_kind": by_kind,
        "reports": reports,
        "repeated_failures": repeated_failures,
        "boot_anomalies": boot,
        "observed_evidence": observed_evidence,
        "hypotheses": hypotheses,
        "stored_incidents_count": len(stored_incidents),
    }


def list_alerts(
    ro_conn: Optional[sqlite3.Connection] = None,
    status: Optional[str] = None,
    limit: int = 50,
) -> List[Dict[str, Any]]:
    """List Smart Alert Center alerts from SQLite (returns [] gracefully if v3 table is absent)."""
    if status:
        rows = _ro_query(
            ro_conn,
            """
            SELECT id, epoch, ts_iso, domain, severity, rule_id, title, detail_json, status, ack_ts, resolved_ts
            FROM alerts
            WHERE status = ?
            ORDER BY epoch DESC, id DESC
            LIMIT ?
            """,
            (status, int(limit)),
        )
    else:
        rows = _ro_query(
            ro_conn,
            """
            SELECT id, epoch, ts_iso, domain, severity, rule_id, title, detail_json, status, ack_ts, resolved_ts
            FROM alerts
            ORDER BY CASE status WHEN 'open' THEN 0 WHEN 'acked' THEN 1 ELSE 2 END, epoch DESC, id DESC
            LIMIT ?
            """,
            (int(limit),),
        )
    out: List[Dict[str, Any]] = []
    for r in rows:
        d = dict(r)
        try:
            d["detail"] = json.loads(d.get("detail_json") or "{}")
        except ValueError:
            d["detail"] = {}
        out.append(d)
    return out


def ack_alert(rw_conn: sqlite3.Connection, alert_id: Any) -> Dict[str, Any]:
    """Acknowledge an open alert in SQLite and record a timeline event."""
    now = int(time.time())
    try:
        aid = int(alert_id)
    except (TypeError, ValueError):
        return {"ok": False, "error": f"Invalid alert_id '{alert_id}'"}
    try:
        row = rw_conn.execute(
            "SELECT id, status, domain, severity, rule_id, title FROM alerts WHERE id = ?",
            (aid,),
        ).fetchone()
        if not row:
            return {"ok": False, "error": f"Alert #{aid} not found"}
        if row["status"] == "resolved":
            return {"ok": False, "error": f"Alert #{aid} is already resolved"}
        if row["status"] == "acked":
            return {"ok": True, "id": aid, "status": "acked", "note": "already_acked"}
        rw_conn.execute("UPDATE alerts SET status = 'acked', ack_ts = ? WHERE id = ?", (now, aid))
        _append_timeline_safe(
            rw_conn,
            row["domain"],
            "alert_ack",
            row["severity"],
            f"Acknowledged alert #{aid}: {row['title']}",
            {"alert_id": aid, "rule_id": row["rule_id"]},
            epoch=now,
        )
        return {"ok": True, "id": aid, "status": "acked", "ack_ts": now}
    except sqlite3.OperationalError as exc:
        return {"ok": False, "error": f"alerts table unavailable: {exc}"}


def resolve_alert(rw_conn: sqlite3.Connection, alert_id: Any) -> Dict[str, Any]:
    """Resolve an alert in SQLite and record a timeline event."""
    now = int(time.time())
    try:
        aid = int(alert_id)
    except (TypeError, ValueError):
        return {"ok": False, "error": f"Invalid alert_id '{alert_id}'"}
    try:
        row = rw_conn.execute(
            "SELECT id, status, domain, severity, rule_id, title FROM alerts WHERE id = ?",
            (aid,),
        ).fetchone()
        if not row:
            return {"ok": False, "error": f"Alert #{aid} not found"}
        if row["status"] == "resolved":
            return {"ok": True, "id": aid, "status": "resolved", "note": "already_resolved"}
        rw_conn.execute("UPDATE alerts SET status = 'resolved', resolved_ts = ? WHERE id = ?", (now, aid))
        _append_timeline_safe(
            rw_conn,
            row["domain"],
            "alert_resolve",
            "info",
            f"Resolved alert #{aid}: {row['title']}",
            {"alert_id": aid, "rule_id": row["rule_id"]},
            epoch=now,
        )
        return {"ok": True, "id": aid, "status": "resolved", "resolved_ts": now}
    except sqlite3.OperationalError as exc:
        return {"ok": False, "error": f"alerts table unavailable: {exc}"}


def _evaluate_alert_rules(snapshot: Dict[str, Any], inc_data: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Evaluate multi-domain threshold rules deterministically from snapshot and incident data."""
    alerts: List[Dict[str, Any]] = []
    tel = snapshot.get("telemetry") or {}
    mem = tel.get("memory") or snapshot.get("memory") or {}
    cpu = tel.get("cpu") or {}
    disk = tel.get("disk") or snapshot.get("disk") or {}
    pwr = tel.get("power") or snapshot.get("power") or {}
    sysload = tel.get("sysload") or snapshot.get("sysload") or {}
    sto = snapshot.get("storage") or {}
    pdet = snapshot.get("battery_detail") or {}
    sec = snapshot.get("security") or {}
    srv = snapshot.get("services") or {}
    preds = snapshot.get("predictions") or {}
    net = snapshot.get("network") or {}

    free_pct = mem.get("free_pct", 100)
    vm_p = mem.get("vm_pressure_level", 1)
    if (isinstance(free_pct, (int, float)) and 0 <= free_pct < 10) or vm_p >= 4:
        alerts.append(
            {
                "rule_id": "mem_free_critical",
                "domain": "resources",
                "severity": "critical",
                "title": f"Critical memory pressure ({free_pct}% free, {mem.get('vm_pressure_label', 'critical')})",
                "detail": {"free_pct": free_pct, "vm_pressure_level": vm_p, "swap_used": mem.get("swap_used")},
            }
        )
    elif vm_p == 2 or (isinstance(free_pct, (int, float)) and 0 <= free_pct < 15):
        alerts.append(
            {
                "rule_id": "mem_pressure_elevated",
                "domain": "resources",
                "severity": "warning",
                "title": f"Elevated memory pressure ({free_pct}% free, {mem.get('vm_pressure_label', 'warn')})",
                "detail": {"free_pct": free_pct, "vm_pressure_level": vm_p},
            }
        )

    swap_b = mem.get("swap_used_bytes", 0) or 0
    if swap_b >= 4 * 1024**3:
        alerts.append(
            {
                "rule_id": "swap_usage_high",
                "domain": "resources",
                "severity": "warning",
                "title": f"High swap usage ({format_bytes(swap_b)})",
                "detail": {"swap_used_bytes": swap_b},
            }
        )

    ncpu = max(1, int(cpu.get("hw_ncpu") or 8))
    load_1m = float(cpu.get("load_1m") or 0.0)
    if (load_1m / ncpu) >= 2.0:
        alerts.append(
            {
                "rule_id": "cpu_load_saturated",
                "domain": "resources",
                "severity": "warning",
                "title": f"High CPU load ratio ({load_1m:.2f}/{ncpu} cores)",
                "detail": {"load_1m": load_1m, "hw_ncpu": ncpu},
            }
        )

    leaks = preds.get("rss_leaks") or []
    if leaks:
        alerts.append(
            {
                "rule_id": "rss_leak_detected",
                "domain": "resources",
                "severity": "warning",
                "title": f"Sustained memory growth flagged on {len(leaks)} coalition(s)",
                "detail": {"coalitions": [x.get("display_name") for x in leaks[:5]]},
            }
        )

    cap_pct = float(disk.get("capacity_pct") or 0.0)
    if disk.get("critical") or cap_pct >= 90.0:
        alerts.append(
            {
                "rule_id": "disk_space_critical",
                "domain": "storage",
                "severity": "critical",
                "title": f"Critical low disk space ({disk.get('avail_gib')} GiB free, {cap_pct}% used)",
                "detail": {"avail_gib": disk.get("avail_gib"), "capacity_pct": cap_pct},
            }
        )
    elif cap_pct >= 82.0:
        alerts.append(
            {
                "rule_id": "disk_space_warning",
                "domain": "storage",
                "severity": "warning",
                "title": f"Disk usage above 82% ({cap_pct}% used)",
                "detail": {"avail_gib": disk.get("avail_gib"), "capacity_pct": cap_pct},
            }
        )

    reclaim_b = int(sto.get("total_reclaimable_bytes") or 0)
    if reclaim_b >= 5 * 1024**3:
        alerts.append(
            {
                "rule_id": "cache_bloat_high",
                "domain": "storage",
                "severity": "warning",
                "title": f"Reclaimable cache/log bloat exceeds 5 GiB ({format_bytes(reclaim_b)})",
                "detail": {"total_reclaimable_bytes": reclaim_b},
            }
        )

    if sto.get("pglogs_oversized"):
        alerts.append(
            {
                "rule_id": "pglogs_oversized",
                "domain": "storage",
                "severity": "warning",
                "title": f"Oversized Postgres log file(s) > 10 MiB ({len(sto['pglogs_oversized'])})",
                "detail": {"files": sto["pglogs_oversized"][:5]},
            }
        )

    t_state = int(sysload.get("thermal_state") or 0)
    if t_state >= 2 or not sysload.get("thermal_healthy", True):
        alerts.append(
            {
                "rule_id": "thermal_throttling",
                "domain": "power",
                "severity": "critical" if t_state >= 3 else "warning",
                "title": f"Elevated thermal pressure ({sysload.get('thermal_state_label', sysload.get('thermal'))})",
                "detail": {"thermal_state": t_state, "sysload_thermal": sysload.get("thermal")},
            }
        )

    batt_pct = pwr.get("battery_pct")
    if pwr.get("on_battery") and isinstance(batt_pct, (int, float)) and batt_pct <= 15:
        alerts.append(
            {
                "rule_id": "battery_critically_low",
                "domain": "power",
                "severity": "critical",
                "title": f"Battery critically low ({batt_pct}%)",
                "detail": {"battery_pct": batt_pct},
            }
        )

    eff_h = pdet.get("effective_health_pct")
    if isinstance(eff_h, (int, float)) and eff_h < 80:
        alerts.append(
            {
                "rule_id": "battery_health_degraded",
                "domain": "power",
                "severity": "warning",
                "title": f"Battery health below 80% ({eff_h}%)",
                "detail": {"effective_health_pct": eff_h},
            }
        )

    integ = sec.get("integrity") or {}
    diffs = sec.get("diffs") or {}
    if int(integ.get("drift_count") or 0) > 0:
        alerts.append(
            {
                "rule_id": "security_integrity_drift",
                "domain": "security",
                "severity": "critical",
                "title": f"SHA-256 baseline drift detected on {integ['drift_count']} monitored file(s)",
                "detail": {"drift": integ.get("drift", [])[:5]},
            }
        )
    if diffs.get("new_listeners"):
        alerts.append(
            {
                "rule_id": "security_new_listener",
                "domain": "security",
                "severity": "warning",
                "title": f"New network listener(s) detected vs baseline ({len(diffs['new_listeners'])})",
                "detail": {"new_listeners": diffs["new_listeners"][:5]},
            }
        )
    if diffs.get("new_persistence"):
        alerts.append(
            {
                "rule_id": "security_new_persistence",
                "domain": "security",
                "severity": "warning",
                "title": f"New LaunchAgent/LaunchDaemon persistence item(s) ({len(diffs['new_persistence'])})",
                "detail": {"new_persistence": diffs["new_persistence"][:5]},
            }
        )

    if inc_data.get("repeated_failures"):
        top_rf = inc_data["repeated_failures"][0]
        alerts.append(
            {
                "rule_id": "incident_repeated_failure",
                "domain": "incidents",
                "severity": "warning",
                "title": f"Repeated diagnostic failure: {top_rf['subject']} ({top_rf['count']}x {top_rf['kind']})",
                "detail": {"repeated_failures": inc_data["repeated_failures"][:5]},
            }
        )
    now_ep = int(time.time())
    recent_stalls = [
        r for r in inc_data.get("reports", [])
        if r.get("kind") == "shutdown_stall" and (now_ep - int(r.get("epoch", 0))) <= 172800
    ]
    if recent_stalls:
        alerts.append(
            {
                "rule_id": "incident_shutdown_stall",
                "domain": "incidents",
                "severity": "warning",
                "title": f"Recent shutdown stall spindump recorded ({recent_stalls[0]['filename']})",
                "detail": {"path": recent_stalls[0]["path"], "ts_iso": recent_stalls[0]["ts_iso"]},
            }
        )
    if inc_data.get("boot_anomalies", {}).get("unclean_reboots"):
        alerts.append(
            {
                "rule_id": "incident_unclean_reboot",
                "domain": "incidents",
                "severity": "warning",
                "title": "Reboot without clean shutdown record in recent wtmp history",
                "detail": {"unclean_reboots": inc_data["boot_anomalies"]["unclean_reboots"][:3]},
            }
        )

    if int(net.get("total_interface_errors") or 0) > 100:
        alerts.append(
            {
                "rule_id": "network_interface_errors",
                "domain": "network",
                "severity": "warning",
                "title": f"Elevated network interface packet errors ({net['total_interface_errors']})",
                "detail": {"total_interface_errors": net["total_interface_errors"]},
            }
        )
    gw = net.get("gateway_probe") or {}
    if gw.get("probed") and gw.get("reachable") is False:
        alerts.append(
            {
                "rule_id": "network_gateway_unreachable",
                "domain": "network",
                "severity": "critical",
                "title": f"Default gateway {gw.get('gateway')} unreachable on ICMP probe",
                "detail": gw,
            }
        )

    la = srv.get("launch_agent") or {}
    if la and la.get("loaded") is False:
        alerts.append(
            {
                "rule_id": "service_launchagent_unloaded",
                "domain": "services",
                "severity": "warning",
                "title": "LaunchAgent com.user.sys-optimizer is not loaded",
                "detail": la,
            }
        )

    return alerts


def sync_incidents_and_alerts(
    rw_conn: sqlite3.Connection,
    snapshot: Dict[str, Any],
) -> Dict[str, Any]:
    """Persist new diagnostic incidents and evaluate/deduplicate/cooldown Smart Alert Center rules."""
    now = int(time.time())
    ts_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now))
    inc_data = snapshot.get("incidents") or collect_incidents(ro_conn=rw_conn, days=14)

    incidents_added = 0
    try:
        existing_rows = rw_conn.execute("SELECT path, epoch FROM incidents").fetchall()
        existing_keys = {(r["path"], int(r["epoch"])) for r in existing_rows}
        for rep in inc_data.get("reports", [])[:40]:
            key = (rep["path"], int(rep["epoch"]))
            if key in existing_keys:
                continue
            detail = {
                "scope": rep.get("scope"),
                "bundle_id": rep.get("bundle_id"),
                "signal": rep.get("signal"),
                "is_simulated": rep.get("is_simulated", False),
            }
            rw_conn.execute(
                """
                INSERT INTO incidents(epoch, ts_iso, kind, subject, path, summary, detail_json)
                VALUES(?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    int(rep["epoch"]),
                    rep["ts_iso"],
                    rep["kind"],
                    rep["subject"],
                    rep["path"],
                    rep["summary"],
                    json.dumps(detail, separators=(",", ":")),
                ),
            )
            existing_keys.add(key)
            incidents_added += 1
            _append_timeline_safe(
                rw_conn,
                "incidents",
                rep["kind"],
                "warning" if not rep.get("is_simulated") else "info",
                rep["summary"],
                {"path": rep["path"]},
                epoch=int(rep["epoch"]),
            )
    except sqlite3.OperationalError:
        pass

    triggered = _evaluate_alert_rules(snapshot, inc_data)
    triggered_by_rule = {a["rule_id"]: a for a in triggered}

    opened = 0
    updated = 0
    auto_resolved = 0
    suppressed = 0
    try:
        active_rows = rw_conn.execute(
            "SELECT id, rule_id, status, domain, severity, title FROM alerts WHERE status IN ('open', 'acked')"
        ).fetchall()
        active_by_rule = {r["rule_id"]: r for r in active_rows}

        # Auto-resolve alerts whose rule is no longer firing
        for rule_id, row in active_by_rule.items():
            if rule_id not in triggered_by_rule:
                rw_conn.execute(
                    "UPDATE alerts SET status = 'resolved', resolved_ts = ? WHERE id = ?",
                    (now, row["id"]),
                )
                auto_resolved += 1
                _append_timeline_safe(
                    rw_conn,
                    row["domain"],
                    "alert_auto_resolved",
                    "info",
                    f"Auto-resolved alert #{row['id']}: {row['title']}",
                    {"rule_id": rule_id},
                    epoch=now,
                )

        # Open or update firing alerts with deduplication and cooldown
        for rule_id, spec in triggered_by_rule.items():
            detail_s = json.dumps(spec["detail"], separators=(",", ":"))
            if rule_id in active_by_rule:
                row = active_by_rule[rule_id]
                rw_conn.execute(
                    "UPDATE alerts SET epoch = ?, ts_iso = ?, title = ?, detail_json = ? WHERE id = ?",
                    (now, ts_iso, spec["title"], detail_s, row["id"]),
                )
                updated += 1
                continue

            recent_res = rw_conn.execute(
                """
                SELECT resolved_ts FROM alerts
                WHERE rule_id = ? AND status = 'resolved' AND resolved_ts IS NOT NULL
                ORDER BY resolved_ts DESC LIMIT 1
                """,
                (rule_id,),
            ).fetchone()
            if (
                recent_res
                and (now - int(recent_res["resolved_ts"])) < _ALERT_COOLDOWN_SEC
                and spec["severity"] != "critical"
            ):
                suppressed += 1
                continue

            rw_conn.execute(
                """
                INSERT INTO alerts(epoch, ts_iso, domain, severity, rule_id, title, detail_json, status, ack_ts, resolved_ts)
                VALUES(?, ?, ?, ?, ?, ?, ?, 'open', NULL, NULL)
                """,
                (now, ts_iso, spec["domain"], spec["severity"], rule_id, spec["title"], detail_s),
            )
            opened += 1
            _append_timeline_safe(
                rw_conn,
                spec["domain"],
                "alert_opened",
                spec["severity"],
                spec["title"],
                {"rule_id": rule_id},
                epoch=now,
            )
    except sqlite3.OperationalError as exc:
        return {
            "ok": False,
            "error": f"v3 alert/incident tables unavailable: {exc}",
            "incidents_synced": incidents_added,
            "opened": 0,
            "updated": 0,
            "auto_resolved": 0,
            "suppressed_cooldown": 0,
            "active_alerts": [],
        }

    return {
        "ok": True,
        "incidents_synced": incidents_added,
        "opened": opened,
        "updated": updated,
        "auto_resolved": auto_resolved,
        "suppressed_cooldown": suppressed,
        "active_alerts": list_alerts(rw_conn, status="open", limit=50),
    }
