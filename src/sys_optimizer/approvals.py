"""3-Tier Class A/B/C policy enforcement and SQLite Approval Center lifecycle."""

import json
import os
import re
import sqlite3
import time
from typing import Any, Dict, List, Optional, Tuple

from sys_optimizer.core import HOME, PROTECTED_PATHS

VALID_RISK_CLASSES = ("A", "B", "C")
VALID_STATUSES = ("pending", "approved", "rejected", "executed", "expired")

# A pending proposal describes the system state when it was queued; approving
# it weeks later would act on stale context. Pending approvals older than
# this are auto-expired (never executed) -- the one autonomous transition
# here, and it only ever removes the ability to act.
PENDING_APPROVAL_TTL_SEC = 7 * 86400

_TCC_SENSITIVE_FRAGMENTS = (
    os.path.join(HOME, "Library", "Mail"),
    os.path.join(HOME, "Library", "Messages"),
    os.path.join(HOME, "Library", "Safari"),
    os.path.join(HOME, "Library", "Cookies"),
    os.path.join(HOME, "Library", "HomeKit"),
    "/Library/Application Support/com.apple.TCC",
    "TCC.db",
)

_HARD_BLOCKED_CMD_PATTERNS = (
    re.compile(r"(^|\s)sudo(\s|$)"),
    re.compile(r"\bcsrutil\b"),
    re.compile(r"\bspctl\s+--master-disable\b"),
    re.compile(r"\bfdesetup\b"),
    re.compile(r"\bpfctl\b"),
    re.compile(r"\brm\s+-[a-zA-Z]*r[a-zA-Z]*f?\s+(/|~/?(\s|$)|\$HOME)"),
)


def _ro_query(conn: Optional[sqlite3.Connection], sql: str, params: Tuple[Any, ...] = ()) -> List[sqlite3.Row]:
    if conn is None:
        return []
    try:
        return conn.execute(sql, params).fetchall()
    except sqlite3.Error:
        return []


def _append_timeline_safe(
    conn: sqlite3.Connection,
    kind: str,
    severity: str,
    summary: str,
    detail: Dict[str, Any],
    epoch: int,
) -> None:
    ts_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch))
    try:
        conn.execute(
            """
            INSERT INTO timeline_events(epoch, ts_iso, domain, kind, severity, summary, detail_json)
            VALUES(?, ?, 'approvals', ?, ?, ?, ?)
            """,
            (epoch, ts_iso, kind, severity, summary, json.dumps(detail, separators=(",", ":"))),
        )
    except sqlite3.Error:
        pass


def _iter_param_strings(obj: Any) -> List[str]:
    """Extract all string values recursively from params for path/token inspection."""
    out: List[str] = []
    if isinstance(obj, str):
        out.append(obj)
    elif isinstance(obj, dict):
        for k, v in obj.items():
            out.append(str(k))
            out.extend(_iter_param_strings(v))
    elif isinstance(obj, (list, tuple, set)):
        for item in obj:
            out.extend(_iter_param_strings(item))
    return out


def _normalize_candidate_paths(command: str, params: Optional[Dict[str, Any]]) -> List[str]:
    """Build normalized/realpath candidate strings from command tokens and params."""
    raw_tokens: List[str] = []
    for tok in re.split(r"[\s;|&]+", command or ""):
        t = tok.strip("\"'`,()[]{}")
        if t:
            raw_tokens.append(t)
    if params:
        for s in _iter_param_strings(params):
            for tok in re.split(r"[\s;|&]+", s):
                t = tok.strip("\"'`,()[]{}")
                if t:
                    raw_tokens.append(t)

    normed: List[str] = []
    for t in raw_tokens:
        normed.append(t)
        if t.startswith("~") or "/" in t:
            exp = os.path.expanduser(t)
            normed.append(os.path.abspath(exp))
            try:
                normed.append(os.path.realpath(exp))
            except OSError:
                pass
    return normed


def _check_policy_block(
    risk_class: str,
    command: str,
    params: Optional[Dict[str, Any]] = None,
) -> Optional[str]:
    """Return block reason if operation violates Class C / PROTECTED_PATHS / TCC policy."""
    rc = (risk_class or "").strip().upper()
    if rc not in VALID_RISK_CLASSES:
        return f"Invalid risk_class '{risk_class}' (expected A, B, or C)"
    if rc == "C":
        return "Class C operations are hard-blocked and can never be queued or automated"

    blob_parts = [command or ""]
    if params:
        blob_parts.append(json.dumps(params, sort_keys=True))
    blob = " ".join(blob_parts)
    candidates = _normalize_candidate_paths(command or "", params)
    candidates_blob = " ".join(candidates)

    for pat in _HARD_BLOCKED_CMD_PATTERNS:
        if pat.search(command or ""):
            return f"Command matches Class C hard-blocked pattern: {pat.pattern}"

    # Always enforce PROTECTED_PATHS and TCC boundaries across both command and params
    for p in PROTECTED_PATHS:
        if not p:
            continue
        p_real = os.path.realpath(p)
        if p in blob or p_real in candidates_blob or any(
            c == p or c == p_real or c.startswith(p + os.sep) or c.startswith(p_real + os.sep)
            for c in candidates
        ):
            return f"Target references protected Class C boundary '{p}'"
        bname = os.path.basename(p.rstrip("/"))
        if bname in ("ms-playwright", ".colima", "pgdata", "Postgres.app"):
            if bname in blob or any(
                bname == os.path.basename(c.rstrip("/")) or f"/{bname}/" in c or c.endswith(f"/{bname}")
                for c in candidates
            ):
                return f"Target references protected Class C asset '{bname}'"

    for tcc in _TCC_SENSITIVE_FRAGMENTS:
        if tcc in blob or tcc in candidates_blob or any(
            c == tcc or c.startswith(tcc + os.sep) for c in candidates
        ):
            return f"Target references protected TCC boundary '{tcc}'"
    return None


def list_approvals(
    ro_conn: Optional[sqlite3.Connection] = None,
    status: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """List approval proposals from SQLite (returns [] gracefully if v3 table is missing)."""
    if status:
        if status not in VALID_STATUSES:
            return []
        rows = _ro_query(
            ro_conn,
            """
            SELECT id, created_epoch, updated_epoch, risk_class, rule_id, title, command,
                   reason, params_json, status, decision_note, executed_epoch
            FROM approvals
            WHERE status = ?
            ORDER BY updated_epoch DESC, id DESC
            """,
            (status,),
        )
    else:
        rows = _ro_query(
            ro_conn,
            """
            SELECT id, created_epoch, updated_epoch, risk_class, rule_id, title, command,
                   reason, params_json, status, decision_note, executed_epoch
            FROM approvals
            ORDER BY CASE status WHEN 'pending' THEN 0 WHEN 'approved' THEN 1 ELSE 2 END,
                     updated_epoch DESC, id DESC
            """,
        )

    out: List[Dict[str, Any]] = []
    for r in rows:
        d = dict(r)
        try:
            d["params"] = json.loads(d.get("params_json") or "{}")
        except ValueError:
            d["params"] = {}
        d["created_iso"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(d["created_epoch"])))
        d["updated_iso"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(d["updated_epoch"])))
        out.append(d)
    return out


def expire_stale_approvals(
    rw_conn: sqlite3.Connection,
    max_age_sec: int = PENDING_APPROVAL_TTL_SEC,
    now: Optional[int] = None,
) -> Dict[str, Any]:
    """Auto-expire pending approvals older than max_age_sec (verified, bounded).

    Only 'pending' rows transition, only to 'expired'; nothing is executed
    or deleted, and a timeline entry records the sweep. Safe to call on any
    existing write path.
    """
    ts_now = int(time.time()) if now is None else int(now)
    cutoff = ts_now - max(0, int(max_age_sec))
    try:
        cur = rw_conn.execute(
            """
            UPDATE approvals
            SET status = 'expired', updated_epoch = ?,
                decision_note = 'auto-expired: pending beyond TTL (stale context)'
            WHERE status = 'pending' AND updated_epoch < ?
            """,
            (ts_now, cutoff),
        )
        expired = int(cur.rowcount or 0)
    except sqlite3.OperationalError as exc:
        return {"ok": False, "expired": 0, "error": f"approvals table unavailable: {exc}"}
    if expired:
        _append_timeline_safe(
            rw_conn,
            "approvals_auto_expired",
            "info",
            f"Auto-expired {expired} stale pending approval(s) beyond {int(max_age_sec)}s TTL",
            {"expired": expired, "cutoff_epoch": cutoff},
            epoch=ts_now,
        )
    return {"ok": True, "expired": expired, "cutoff_epoch": cutoff}


def queue_approval(
    rw_conn: sqlite3.Connection,
    risk_class: str,
    rule_id: str,
    title: str,
    command: str,
    reason: str,
    params: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Queue a Class A/B proposal in SQLite approvals while hard-blocking Class C operations."""
    rc = (risk_class or "").strip().upper()
    block_reason = _check_policy_block(rc, command, params)
    if block_reason:
        return {
            "ok": False,
            "blocked": True,
            "risk_class": rc,
            "rule_id": rule_id,
            "error": block_reason,
        }

    now = int(time.time())
    expire_stale_approvals(rw_conn, now=now)
    params_s = json.dumps(params or {}, separators=(",", ":"))
    try:
        existing = rw_conn.execute(
            """
            SELECT id, status FROM approvals
            WHERE rule_id = ? AND command = ? AND status = 'pending'
            ORDER BY id DESC LIMIT 1
            """,
            (rule_id, command),
        ).fetchone()
        if existing:
            rw_conn.execute(
                "UPDATE approvals SET updated_epoch = ?, reason = ?, params_json = ? WHERE id = ?",
                (now, reason, params_s, existing["id"]),
            )
            return {
                "ok": True,
                "id": int(existing["id"]),
                "status": "pending",
                "risk_class": rc,
                "deduplicated": True,
            }

        cur = rw_conn.execute(
            """
            INSERT INTO approvals(
                created_epoch, updated_epoch, risk_class, rule_id, title, command,
                reason, params_json, status, decision_note, executed_epoch
            ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, 'pending', '', NULL)
            """,
            (now, now, rc, rule_id, title, command, reason, params_s),
        )
        aid = int(cur.lastrowid)
        _append_timeline_safe(
            rw_conn,
            "approval_queued",
            "info",
            f"Queued Class {rc} approval #{aid}: {title}",
            {"approval_id": aid, "rule_id": rule_id, "risk_class": rc},
            epoch=now,
        )
        return {
            "ok": True,
            "id": aid,
            "status": "pending",
            "risk_class": rc,
            "deduplicated": False,
        }
    except sqlite3.OperationalError as exc:
        return {"ok": False, "error": f"approvals table unavailable: {exc}"}


def decide_approval(
    rw_conn: sqlite3.Connection,
    approval_id: Any,
    approve: bool = True,
    note: str = "",
) -> Dict[str, Any]:
    """Transition a pending approval to 'approved' or 'rejected' with Class C re-verification."""
    now = int(time.time())
    try:
        aid = int(approval_id)
    except (TypeError, ValueError):
        return {"ok": False, "error": f"Invalid approval_id '{approval_id}'"}

    try:
        row = rw_conn.execute(
            """
            SELECT id, risk_class, rule_id, title, command, params_json, status, updated_epoch
            FROM approvals WHERE id = ?
            """,
            (aid,),
        ).fetchone()
        if not row:
            return {"ok": False, "error": f"Approval #{aid} not found"}
        if row["status"] != "pending":
            return {
                "ok": False,
                "id": aid,
                "status": row["status"],
                "error": f"Approval #{aid} cannot transition from '{row['status']}' (must be 'pending')",
            }

        if int(row["updated_epoch"]) < now - PENDING_APPROVAL_TTL_SEC:
            rw_conn.execute(
                "UPDATE approvals SET status = 'expired', updated_epoch = ?, decision_note = ? WHERE id = ?",
                (now, "auto-expired at decision time: pending beyond TTL (stale context)", aid),
            )
            _append_timeline_safe(
                rw_conn,
                "approval_expired",
                "info",
                f"Approval #{aid} auto-expired at decision time: {row['title']}",
                {"approval_id": aid},
                epoch=now,
            )
            return {
                "ok": False,
                "expired": True,
                "id": aid,
                "status": "expired",
                "error": f"Approval #{aid} expired (pending beyond {PENDING_APPROVAL_TTL_SEC}s TTL); re-queue against current state",
            }

        if approve:
            try:
                p_obj = json.loads(row["params_json"] or "{}")
            except ValueError:
                p_obj = {}
            block_reason = _check_policy_block(row["risk_class"], row["command"], p_obj)
            if block_reason:
                rw_conn.execute(
                    "UPDATE approvals SET status = 'rejected', updated_epoch = ?, decision_note = ? WHERE id = ?",
                    (now, f"Blocked by policy: {block_reason}", aid),
                )
                return {
                    "ok": False,
                    "blocked": True,
                    "id": aid,
                    "status": "rejected",
                    "error": block_reason,
                }

        new_status = "approved" if approve else "rejected"
        rw_conn.execute(
            "UPDATE approvals SET status = ?, updated_epoch = ?, decision_note = ? WHERE id = ?",
            (new_status, now, note or ("approved_by_user" if approve else "rejected_by_user"), aid),
        )
        _append_timeline_safe(
            rw_conn,
            f"approval_{new_status}",
            "info",
            f"Approval #{aid} {new_status}: {row['title']}",
            {"approval_id": aid, "rule_id": row["rule_id"], "note": note},
            epoch=now,
        )
        return {
            "ok": True,
            "id": aid,
            "status": new_status,
            "risk_class": row["risk_class"],
            "rule_id": row["rule_id"],
            "command": row["command"],
            "note": note,
        }
    except sqlite3.OperationalError as exc:
        return {"ok": False, "error": f"approvals table unavailable: {exc}"}


def mark_approval_executed(
    rw_conn: sqlite3.Connection,
    approval_id: Any,
    note: str = "",
) -> Dict[str, Any]:
    """Transition an 'approved' proposal to 'executed' after controlled execution."""
    now = int(time.time())
    try:
        aid = int(approval_id)
        row = rw_conn.execute("SELECT id, status, title FROM approvals WHERE id = ?", (aid,)).fetchone()
        if not row:
            return {"ok": False, "error": f"Approval #{aid} not found"}
        if row["status"] != "approved":
            return {"ok": False, "error": f"Approval #{aid} is '{row['status']}', expected 'approved'"}
        rw_conn.execute(
            "UPDATE approvals SET status = 'executed', updated_epoch = ?, executed_epoch = ?, decision_note = COALESCE(NULLIF(?, ''), decision_note) WHERE id = ?",
            (now, now, note, aid),
        )
        return {"ok": True, "id": aid, "status": "executed", "executed_epoch": now}
    except (TypeError, ValueError, sqlite3.OperationalError) as exc:
        return {"ok": False, "error": str(exc)}
