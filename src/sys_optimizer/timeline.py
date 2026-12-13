"""Unified chronological cross-domain timeline across SQLite tables and live boot history."""

import json
import sqlite3
import time
from typing import Any, Dict, List, Optional, Tuple

from sys_optimizer.core import format_bytes, run_cmd


def _ro_query(conn: Optional[sqlite3.Connection], sql: str, params: Tuple[Any, ...] = ()) -> List[sqlite3.Row]:
    if conn is None:
        return []
    try:
        return conn.execute(sql, params).fetchall()
    except sqlite3.Error:
        return []


def record_timeline_event(
    conn: sqlite3.Connection,
    domain: str,
    kind: str,
    severity: str,
    summary: str,
    detail: Optional[Dict[str, Any]] = None,
    epoch: Optional[int] = None,
) -> Optional[int]:
    """Insert a chronological event into `timeline_events` safely."""
    ep = int(time.time()) if epoch is None else int(epoch)
    ts_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ep))
    try:
        cur = conn.execute(
            """
            INSERT INTO timeline_events(epoch, ts_iso, domain, kind, severity, summary, detail_json)
            VALUES(?, ?, ?, ?, ?, ?, ?)
            """,
            (
                ep,
                ts_iso,
                str(domain),
                str(kind),
                str(severity),
                str(summary),
                json.dumps(detail or {}, separators=(",", ":")),
            ),
        )
        return cur.lastrowid
    except sqlite3.OperationalError:
        return None


def _parse_last_boot_epoch(ts_text: str, now: int) -> int:
    """Convert `last -10 reboot` timestamp (`Wed Dec  9 03:50`) into best-effort local epoch."""
    cur_year = time.localtime(now).tm_year
    cleaned = " ".join(ts_text.split())
    for yr in (cur_year, cur_year - 1):
        try:
            tm = time.strptime(f"{cleaned} {yr}", "%a %b %d %H:%M %Y")
            ep = int(time.mktime(tm))
            if ep <= now + 86400:
                return ep
        except ValueError:
            continue
    return 0


def _collect_boot_timeline_events(cutoff: int, now: int) -> List[Dict[str, Any]]:
    rc, out, _ = run_cmd(["last", "-10", "reboot"], timeout=3.0)
    if rc != 0 or not out:
        return []
    events: List[Dict[str, Any]] = []
    for ln in out.splitlines():
        s = ln.strip()
        if not s or s.startswith("wtmp begins"):
            continue
        if s.startswith("reboot"):
            kind = "reboot"
            ts_text = s.split("time", 1)[1].strip() if "time" in s else s
            sev = "info"
        elif s.startswith("shutdown"):
            kind = "shutdown"
            ts_text = s.split("time", 1)[1].strip() if "time" in s else s
            sev = "info"
        else:
            continue
        ep = _parse_last_boot_epoch(ts_text, now)
        if ep == 0 or ep < cutoff:
            continue
        events.append(
            {
                "epoch": ep,
                "ts_iso": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ep)),
                "domain": "boot",
                "kind": kind,
                "severity": sev,
                "summary": f"System {kind} ({ts_text})",
                "source_table": "last_reboot",
                "detail": {"raw": s, "timestamp_text": ts_text},
            }
        )
    return events


def _safe_json_dict(raw: Optional[str]) -> Dict[str, Any]:
    if not raw:
        return {}
    try:
        obj = json.loads(raw)
        return obj if isinstance(obj, dict) else {"value": obj}
    except ValueError:
        return {}


def collect_timeline(
    ro_conn: Optional[sqlite3.Connection] = None,
    limit: int = 50,
    hours: int = 168,
    domain: Optional[str] = None,
) -> Dict[str, Any]:
    """Aggregate chronological events across timeline_events, cleanup_events, alerts, incidents, approvals, backups, and boots."""
    now = int(time.time())
    cutoff = now - max(1, int(hours)) * 3600
    events: List[Dict[str, Any]] = []
    source_counts: Dict[str, int] = {}

    # 1. timeline_events (v3)
    t_rows = _ro_query(
        ro_conn,
        "SELECT epoch, ts_iso, domain, kind, severity, summary, detail_json FROM timeline_events WHERE epoch >= ? ORDER BY epoch DESC LIMIT ?",
        (cutoff, max(limit * 2, 100)),
    )
    for r in t_rows:
        events.append(
            {
                "epoch": int(r["epoch"]),
                "ts_iso": r["ts_iso"],
                "domain": r["domain"],
                "kind": r["kind"],
                "severity": r["severity"],
                "summary": r["summary"],
                "source_table": "timeline_events",
                "detail": _safe_json_dict(r["detail_json"]),
            }
        )
    source_counts["timeline_events"] = len(t_rows)

    # 2. cleanup_events (v2+)
    c_rows = _ro_query(
        ro_conn,
        "SELECT epoch, ts_iso, source, rule_id, action, target, bytes_reclaimed, status, detail_json FROM cleanup_events WHERE epoch >= ? ORDER BY epoch DESC LIMIT ?",
        (cutoff, max(limit * 2, 100)),
    )
    for r in c_rows:
        saved = int(r["bytes_reclaimed"] or 0)
        saved_txt = f" (saved {format_bytes(saved)})" if saved > 0 else ""
        events.append(
            {
                "epoch": int(r["epoch"]),
                "ts_iso": r["ts_iso"],
                "domain": "cleanup",
                "kind": r["rule_id"],
                "severity": "warning" if r["status"] not in ("ok", "applied", "dry_run") else "info",
                "summary": f"{r['source']}:{r['rule_id']} -> {r['action']} [{r['status']}]{saved_txt}",
                "source_table": "cleanup_events",
                "detail": {"target": r["target"], "bytes_reclaimed": saved, **_safe_json_dict(r["detail_json"])},
            }
        )
    source_counts["cleanup_events"] = len(c_rows)

    # 3. alerts (v3)
    a_rows = _ro_query(
        ro_conn,
        "SELECT id, epoch, ts_iso, domain, severity, rule_id, title, detail_json, status FROM alerts WHERE epoch >= ? ORDER BY epoch DESC LIMIT ?",
        (cutoff, max(limit * 2, 100)),
    )
    for r in a_rows:
        events.append(
            {
                "epoch": int(r["epoch"]),
                "ts_iso": r["ts_iso"],
                "domain": r["domain"],
                "kind": f"alert:{r['rule_id']}",
                "severity": r["severity"],
                "summary": f"[{r['status']}] {r['title']}",
                "source_table": "alerts",
                "detail": {"alert_id": r["id"], "status": r["status"], **_safe_json_dict(r["detail_json"])},
            }
        )
    source_counts["alerts"] = len(a_rows)

    # 4. incidents (v3)
    i_rows = _ro_query(
        ro_conn,
        "SELECT id, epoch, ts_iso, kind, subject, path, summary, detail_json FROM incidents WHERE epoch >= ? ORDER BY epoch DESC LIMIT ?",
        (cutoff, max(limit * 2, 100)),
    )
    for r in i_rows:
        events.append(
            {
                "epoch": int(r["epoch"]),
                "ts_iso": r["ts_iso"],
                "domain": "incidents",
                "kind": r["kind"],
                "severity": "warning",
                "summary": r["summary"],
                "source_table": "incidents",
                "detail": {"incident_id": r["id"], "subject": r["subject"], "path": r["path"], **_safe_json_dict(r["detail_json"])},
            }
        )
    source_counts["incidents"] = len(i_rows)

    # 5. approvals (v3)
    p_rows = _ro_query(
        ro_conn,
        "SELECT id, created_epoch, updated_epoch, risk_class, rule_id, title, status, decision_note FROM approvals WHERE updated_epoch >= ? ORDER BY updated_epoch DESC LIMIT ?",
        (cutoff, max(limit * 2, 100)),
    )
    for r in p_rows:
        ep = int(r["updated_epoch"])
        events.append(
            {
                "epoch": ep,
                "ts_iso": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ep)),
                "domain": "approvals",
                "kind": f"class_{r['risk_class']}:{r['rule_id']}",
                "severity": "info",
                "summary": f"Approval #{r['id']} [{r['status']}]: {r['title']}",
                "source_table": "approvals",
                "detail": {"approval_id": r["id"], "status": r["status"], "note": r["decision_note"]},
            }
        )
    source_counts["approvals"] = len(p_rows)

    # 6. backups (v2+)
    b_rows = _ro_query(
        ro_conn,
        "SELECT backup_id, created_at, epoch, reason, path, item_count, verified FROM backups WHERE epoch >= ? ORDER BY epoch DESC LIMIT ?",
        (cutoff, max(limit * 2, 50)),
    )
    for r in b_rows:
        events.append(
            {
                "epoch": int(r["epoch"]),
                "ts_iso": r["created_at"],
                "domain": "backups",
                "kind": "snapshot_backup",
                "severity": "info",
                "summary": f"Backup {r['backup_id']} ({r['reason'] or 'manual'}, {r['item_count']} items, verified={bool(r['verified'])})",
                "source_table": "backups",
                "detail": {"backup_id": r["backup_id"], "path": r["path"]},
            }
        )
    source_counts["backups"] = len(b_rows)

    # 7. last -10 reboot
    boot_evs = _collect_boot_timeline_events(cutoff=cutoff, now=now)
    events.extend(boot_evs)
    source_counts["last_reboot"] = len(boot_evs)

    # Filter by domain if requested, deduplicate near-identical entries, sort newest-first
    if domain:
        d_low = domain.strip().lower()
        events = [e for e in events if str(e["domain"]).lower() == d_low]

    seen: set = set()
    deduped: List[Dict[str, Any]] = []
    events.sort(key=lambda e: (e["epoch"], 0 if e["source_table"] == "timeline_events" else 1), reverse=True)
    for ev in events:
        sig = (ev["epoch"] // 2, ev["domain"], ev["summary"])
        if sig in seen:
            continue
        seen.add(sig)
        deduped.append(ev)

    return {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
        "epoch": now,
        "window_hours": int(hours),
        "domain_filter": domain,
        "total_events": len(deduped),
        "source_counts": source_counts,
        "events": deduped[: max(1, int(limit))],
    }
