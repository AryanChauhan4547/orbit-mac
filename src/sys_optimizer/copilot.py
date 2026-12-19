"""Deterministic local-first Q&A Copilot with evidence citations and zero external calls."""

import json
import os
import re
import sqlite3
import time
from typing import Any, Dict, List, Optional, Tuple

from sys_optimizer.core import (
    COLIMA_ACTIVE_DIR,
    HOME,
    PROTECTED_PATHS,
    format_bytes,
    open_readonly_db,
    run_cmd,
)


def _ro_query(conn: Optional[sqlite3.Connection], sql: str, params: Tuple[Any, ...] = ()) -> List[sqlite3.Row]:
    if conn is None:
        return []
    try:
        return conn.execute(sql, params).fetchall()
    except sqlite3.Error:
        return []


def _quick_live_fallback() -> Dict[str, Any]:
    """Gather lightweight read-only facts when caller supplies snapshot=None."""
    mem_free_pct = None
    load_1m = None
    ncpu = 8
    rc_n, out_n, _ = run_cmd(["sysctl", "-n", "hw.ncpu"], timeout=2.0)
    if rc_n == 0 and out_n.strip().isdigit():
        ncpu = int(out_n.strip())
    rc_l, out_l, _ = run_cmd(["sysctl", "-n", "vm.loadavg"], timeout=2.0)
    if rc_l == 0 and out_l:
        m = re.search(r"\{\s*([0-9.]+)", out_l)
        if m:
            load_1m = float(m.group(1))
    rc_m, out_m, _ = run_cmd(["memory_pressure"], timeout=2.0)
    if rc_m == 0 and out_m:
        m = re.search(r"System-wide memory free percentage:\s*(\d+)%", out_m)
        if m:
            mem_free_pct = int(m.group(1))
    return {
        "ncpu": ncpu,
        "load_1m": load_1m,
        "mem_free_pct": mem_free_pct,
    }


def _classify_intent(q: str) -> str:
    """Deterministic keyword/phrase intent classifier covering all ORBIT Copilot queries."""
    s = (q or "").strip().lower()
    if any(k in s for k in ("crash", "incident", "panic", "shutdownstall", "jetsam", "diag", "fail")):
        return "crashes_incidents"
    if any(k in s for k in ("backup", "time machine", "tmutil", "snapshot", "rollback")):
        return "backups_health"
    if any(k in s for k in ("docker", "colima", "container")):
        return "docker_why"
    if any(k in s for k in ("ram", "memory", "swap", "leak", "footprint")):
        return "ram_consumption"
    if any(k in s for k in ("disk", "space", "recover", "reclaim", "storage", "cache", "clean")):
        return "disk_recoverable"
    if any(k in s for k in ("changed", "yesterday", "delta", "diff", "since", "timeline", "recent")):
        return "changes_yesterday"
    if any(k in s for k in ("optimize", "recommend", "improve", "fix", "should i")):
        return "optimize_recommendations"
    if any(k in s for k in ("slow", "lag", "sluggish", "freeze", "hot", "throttle")):
        return "slowness_diagnosis"
    if any(k in s for k in ("resource", "cpu", "which app", "apps", "process", "consuming")):
        return "top_resources"
    if any(k in s for k in ("healthy", "health", "status", "score", "overall")):
        return "system_health"
    if any(k in s for k in ("network", "wifi", "wi-fi", "dns", "ip", "internet", "proxy")):
        return "network_status"
    if any(k in s for k in ("rosetta", "intel", "x86", "compatibility", "arm64")):
        return "rosetta_compat"
    if any(k in s for k in ("battery", "power", "watt", "sleep", "darkwake", "wake", "drain")):
        return "battery_sleep"
    if any(k in s for k in ("security", "privacy", "firewall", "filevault", "ssh", "sip", "port")):
        return "security_privacy"
    return "system_health"


def _ev(source: str, value: Any, ts: str = "live") -> Dict[str, Any]:
    return {"source": source, "timestamp": ts, "value": value}


def _latest_db_row(ro_conn: Optional[sqlite3.Connection]) -> Optional[Dict[str, Any]]:
    rows = _ro_query(ro_conn, "SELECT * FROM telemetry_samples ORDER BY epoch DESC LIMIT 1")
    return dict(rows[0]) if rows else None


def _top_processes_from_db(ro_conn: Optional[sqlite3.Connection]) -> List[Dict[str, Any]]:
    rows = _ro_query(
        ro_conn,
        """
        SELECT display_name, category, proc_count, phys_footprint_bytes, rss_bytes, cpu_pct
        FROM process_samples
        WHERE sample_id = (SELECT MAX(sample_id) FROM process_samples)
        ORDER BY phys_footprint_bytes DESC
        LIMIT 8
        """,
    )
    return [dict(r) for r in rows]


def _answer_slowness(snap: Dict[str, Any], ro_conn: Optional[sqlite3.Connection], now_iso: str) -> Tuple[str, float, List[Dict[str, Any]], List[str], str]:
    tel = snap.get("telemetry") or {}
    mem = tel.get("memory") or snap.get("memory") or {}
    cpu = tel.get("cpu") or {}
    cu = snap.get("cpu_usage") or {}
    sysload = tel.get("sysload") or snap.get("sysload") or {}
    procs = snap.get("processes") or {}
    db_row = _latest_db_row(ro_conn) if not mem else None
    fb = _quick_live_fallback() if not mem and not db_row else {}

    free_pct = mem.get("free_pct") if mem else (db_row.get("free_pct") if db_row else fb.get("mem_free_pct"))
    vm_label = mem.get("vm_pressure_label") or ("normal" if (db_row or {}).get("vm_pressure") == 1 else "unknown")
    swap_used = mem.get("swap_used") or (format_bytes((db_row or {}).get("swap_used_bytes") or 0) if db_row else "unknown")
    load_1m = cpu.get("load_1m") if cpu else ((db_row or {}).get("load_1m") or fb.get("load_1m") or 0.0)
    ncpu = cpu.get("hw_ncpu") or fb.get("ncpu") or 8
    thermal = sysload.get("thermal") or (db_row or {}).get("thermal_label") or "unknown"
    busy = cu.get("busy_pct")

    top_cpu = procs.get("top_cpu") or []
    top_ram = procs.get("top_coalitions") or procs.get("top_apps") or []
    if not top_ram and ro_conn is not None:
        for pr in _top_processes_from_db(ro_conn):
            top_ram.append(
                {
                    "name": pr["display_name"],
                    "phys_footprint_mb": round(pr["phys_footprint_bytes"] / (1024**2), 1),
                    "cpu_pct": pr["cpu_pct"],
                }
            )

    causes: List[str] = []
    if isinstance(free_pct, (int, float)) and free_pct < 18:
        causes.append(f"tight free RAM ({free_pct}%, pressure={vm_label}, swap={swap_used})")
    if ncpu and float(load_1m or 0.0) / ncpu >= 1.2:
        causes.append(f"high CPU load ({load_1m:.2f} across {ncpu} cores)")
    if str(thermal).lower() not in ("great", "ok", "nominal", "unknown"):
        causes.append(f"thermal elevation (sysload={thermal})")
    if top_cpu and float(top_cpu[0].get("cpu_pct") or 0) >= 40.0:
        causes.append(f"CPU hotspot '{top_cpu[0]['name']}' at {top_cpu[0]['cpu_pct']}% CPU")

    ts = snap.get("timestamp") or (db_row or {}).get("ts_iso") or now_iso
    ev = [
        _ev("memory", f"free={free_pct}%, pressure={vm_label}, swap={swap_used}", ts),
        _ev("cpu_thermal", f"load_1m={load_1m}, ncpu={ncpu}, busy_pct={busy}, thermal={thermal}", ts),
    ]
    if top_ram:
        ev.append(_ev("top_memory_coalition", f"{top_ram[0].get('name')}: {top_ram[0].get('phys_footprint_mb')} MiB", ts))
    if top_cpu:
        ev.append(_ev("top_cpu_coalition", f"{top_cpu[0].get('name')}: {top_cpu[0].get('cpu_pct')}% CPU", ts))

    if causes:
        ans = "Observed slowness drivers: " + "; ".join(causes) + "."
    else:
        ans = (
            f"No severe bottleneck is currently observed: RAM free is {free_pct}% ({vm_label}, swap {swap_used}), "
            f"load_1m is {load_1m} on {ncpu} cores, and thermal state is '{thermal}'."
        )
        if top_ram:
            ans += f" Largest active coalition is {top_ram[0].get('name')} ({top_ram[0].get('phys_footprint_mb')} MiB)."

    return ans, 0.9 if (mem or db_row) else 0.7, ev, ["sysopt --performance", "sysopt --thermal", "sysopt --incidents"], "READ_ONLY"


def _answer_ram(snap: Dict[str, Any], ro_conn: Optional[sqlite3.Connection], now_iso: str) -> Tuple[str, float, List[Dict[str, Any]], List[str], str]:
    tel = snap.get("telemetry") or {}
    mem = tel.get("memory") or snap.get("memory") or {}
    procs = snap.get("processes") or {}
    db_row = _latest_db_row(ro_conn) if not mem else None
    ts = snap.get("timestamp") or (db_row or {}).get("ts_iso") or now_iso

    coalitions = procs.get("top_coalitions") or procs.get("top_apps") or []
    if not coalitions and ro_conn is not None:
        for pr in _top_processes_from_db(ro_conn):
            coalitions.append(
                {
                    "name": pr["display_name"],
                    "phys_footprint_mb": round(pr["phys_footprint_bytes"] / (1024**2), 1),
                    "rss_mb": round(pr["rss_bytes"] / (1024**2), 1),
                    "procs": pr["proc_count"],
                }
            )

    free_pct = mem.get("free_pct") if mem else (db_row.get("free_pct") if db_row else None)
    total_gib = mem.get("total_gib") or 16
    swap_used = mem.get("swap_used") or (format_bytes((db_row or {}).get("swap_used_bytes") or 0) if db_row else "0")
    pressure = mem.get("vm_pressure_label") or "unknown"

    ev = [_ev("telemetry.memory", f"{free_pct}% free of {total_gib} GiB (pressure={pressure}, swap={swap_used})", ts)]
    top_parts: List[str] = []
    for c in coalitions[:5]:
        line = f"{c['name']} ({c.get('phys_footprint_mb', '?')} MiB footprint, {c.get('procs', 1)} procs)"
        top_parts.append(line)
        ev.append(_ev("process_coalition", line, ts))

    if top_parts:
        ans = f"RAM is {free_pct}% free ({pressure}, swap {swap_used}). Top consumers: " + "; ".join(top_parts) + "."
    else:
        ans = f"RAM is {free_pct}% free ({pressure}, swap {swap_used}). Run `sysopt --performance` for live per-coalition breakdown."

    return ans, 0.92 if coalitions else 0.72, ev, ["sysopt --performance", "sysopt --twin --what-if idle_all_dev"], "READ_ONLY"


def _answer_top_resources(snap: Dict[str, Any], ro_conn: Optional[sqlite3.Connection], now_iso: str) -> Tuple[str, float, List[Dict[str, Any]], List[str], str]:
    procs = snap.get("processes") or {}
    ts = snap.get("timestamp") or now_iso
    top_ram = procs.get("top_coalitions") or procs.get("top_apps") or []
    top_cpu = procs.get("top_cpu") or []
    if not top_ram and ro_conn is not None:
        for pr in _top_processes_from_db(ro_conn):
            top_ram.append(
                {
                    "name": pr["display_name"],
                    "phys_footprint_mb": round(pr["phys_footprint_bytes"] / (1024**2), 1),
                    "cpu_pct": pr["cpu_pct"],
                    "procs": pr["proc_count"],
                }
            )
    ev: List[Dict[str, Any]] = []
    for c in top_ram[:5]:
        ev.append(_ev("ram_coalition", f"{c['name']}: {c.get('phys_footprint_mb')} MiB, {c.get('cpu_pct', 0)}% CPU", ts))
    for c in top_cpu[:3]:
        ev.append(_ev("cpu_coalition", f"{c['name']}: {c.get('cpu_pct')}% CPU", ts))

    if top_ram:
        ram_str = ", ".join(f"{c['name']} ({c.get('phys_footprint_mb')} MiB)" for c in top_ram[:3])
        cpu_str = ", ".join(f"{c['name']} ({c.get('cpu_pct')}%)" for c in top_cpu[:3]) if top_cpu else "none >0%"
        ans = f"Highest memory coalitions: {ram_str}. Highest CPU coalitions: {cpu_str}."
        conf = 0.92
    else:
        ans = "No live or cached process coalition samples available yet; run `sysopt --performance` or `sysopt --collect`."
        conf = 0.55
    return ans, conf, ev, ["sysopt --performance", "sysopt --status"], "READ_ONLY"


def _answer_docker(snap: Dict[str, Any], ro_conn: Optional[sqlite3.Connection], now_iso: str) -> Tuple[str, float, List[Dict[str, Any]], List[str], str]:
    col = snap.get("colima") or (snap.get("services") or {}).get("colima") or {}
    ts = snap.get("timestamp") or now_iso
    ev: List[Dict[str, Any]] = []

    if not col:
        sock = os.path.exists(os.path.join(HOME, ".colima", "default", "docker.sock"))
        active_cmds = 0
        if os.path.isdir(COLIMA_ACTIVE_DIR):
            active_cmds = len([f for f in os.listdir(COLIMA_ACTIVE_DIR) if f.endswith(".cmd")])
        running = sock
        containers = None
        idle_s = None
        idle_lim = None
        ev.append(_ev("colima_socket", f"exists={sock}", ts))
        ev.append(_ev("colima_active_cmds", f"markers={active_cmds}", ts))
    else:
        running = bool(col.get("running"))
        containers = col.get("containers_running", 0)
        active_cmds = col.get("active_docker_cmds", 0)
        idle_s = col.get("idle_seconds")
        idle_lim = col.get("idle_limit")
        ev.append(_ev("services.colima", f"running={running}, containers={containers}, active_cmds={active_cmds}, idle={idle_s}/{idle_lim}s", ts))

    if not running:
        ans = "Colima/Docker VM is currently stopped (zero VM memory or CPU overhead right now)."
    else:
        reasons: List[str] = []
        if active_cmds:
            reasons.append(f"{active_cmds} active wrapped `docker` command marker(s) in /tmp/colima-active-cmds")
        if containers:
            reasons.append(f"{containers} running container(s)")
        if idle_s is not None and idle_lim is not None and idle_s < idle_lim:
            reasons.append(f"within idle grace window ({idle_s}s / {idle_lim}s)")
        ans = "Colima/Docker VM is running" + (f" because: {', '.join(reasons)}." if reasons else " (unstamped or manual launch; check `sysopt --docker`).")

    return ans, 0.9, ev, ["sysopt --docker", "sysopt --services"], "READ_ONLY"


def _answer_disk_recoverable(snap: Dict[str, Any], ro_conn: Optional[sqlite3.Connection], now_iso: str) -> Tuple[str, float, List[Dict[str, Any]], List[str], str]:
    sto = snap.get("storage") or {}
    ts = snap.get("timestamp") or now_iso
    ev: List[Dict[str, Any]] = []

    if not sto and ro_conn is not None:
        rows = _ro_query(ro_conn, "SELECT payload_json, updated_ts FROM kv_cache WHERE key = 'storage_caches_v2'")
        if rows:
            try:
                sto = json.loads(rows[0]["payload_json"])
            except ValueError:
                sto = {}

    if sto:
        total_h = sto.get("total_reclaimable_human") or format_bytes(sto.get("total_reclaimable_bytes") or 0)
        ckb = sto.get("caches_kb") or {}
        top_items = sorted(
            [(k, v) for k, v in ckb.items() if not k.startswith("protected_") and v > 0],
            key=lambda kv: kv[1],
            reverse=True,
        )[:5]
        ev.append(_ev("storage.total_reclaimable", total_h, ts))
        for k, v in top_items:
            ev.append(_ev(f"storage.{k}", format_bytes(v * 1024), ts))
        parts = ", ".join(f"{k}={format_bytes(v * 1024)}" for k, v in top_items)
        ans = (
            f"Approximately {total_h} is safely reclaimable across caches/logs ({parts or 'minimal caches'}), "
            "while strictly preserving all protected paths (ms-playwright, ~/.colima, ~/.local/pgdata, Postgres.app, Antigravity, Cursor)."
        )
        conf = 0.92
    else:
        rc_df, out_df, _ = run_cmd(["df", "-P", "-k", HOME], timeout=2.0)
        if rc_df == 0 and out_df:
            lines_df = [ln for ln in out_df.splitlines() if ln.strip()]
            if len(lines_df) >= 2:
                ev.append(_ev("df -P -k ~", lines_df[-1].strip(), ts))
        ans = "No cached storage scan available yet; run `sysopt --storage` to inspect exact reclaimable cache sizes."
        conf = 0.6

    return ans, conf, ev, ["sysopt --storage", "sysopt --clean --dry-run", "sysopt --deep-clean --dry-run"], "CLASS_A"


def _answer_health(snap: Dict[str, Any], ro_conn: Optional[sqlite3.Connection], now_iso: str) -> Tuple[str, float, List[Dict[str, Any]], List[str], str]:
    hs = snap.get("health_score") or {}
    sec = (snap.get("security") or {}).get("posture") or {}
    ts = snap.get("timestamp") or now_iso
    ev: List[Dict[str, Any]] = []
    open_alerts = _ro_query(ro_conn, "SELECT severity, title FROM alerts WHERE status = 'open' ORDER BY epoch DESC LIMIT 5")

    if hs:
        cats = hs.get("categories") or {}
        cat_txt = ", ".join(f"{k}={v['score']}/{v['max']}" for k, v in cats.items())
        ev.append(_ev("health_score", f"{hs.get('total')}/100 ({hs.get('grade')}): {cat_txt}", ts))
        ans = f"System Health Score is {hs.get('total')}/100 ({hs.get('grade')}). Breakdown: {cat_txt}."
        if sec and not sec.get("filevault_enabled"):
            ans += " Advisory: FileVault is Off (-2 Security pts)."
        if open_alerts:
            ans += f" Active open alerts: {len(open_alerts)}."
            for al in open_alerts[:3]:
                ev.append(_ev("alert", f"[{al['severity']}] {al['title']}", ts))
        conf = 0.95
    else:
        db_row = _latest_db_row(ro_conn)
        if db_row:
            ev.append(_ev("telemetry_samples", f"score={db_row.get('health_score')}, free={db_row.get('free_pct')}%, disk_cap={db_row.get('disk_cap_pct')}%", db_row.get("ts_iso", ts)))
            ans = f"Latest recorded Health Score is {db_row.get('health_score')}/100 (free RAM {db_row.get('free_pct')}%, disk {db_row.get('disk_cap_pct')}% used)."
            conf = 0.85
        else:
            ans = "No snapshot or SQLite sample loaded; run `sysopt --health` for live 0-100 Health Score."
            conf = 0.55

    return ans, conf, ev, ["sysopt --health", "sysopt --alerts"], "READ_ONLY"


def _answer_changes(snap: Dict[str, Any], ro_conn: Optional[sqlite3.Connection], now_iso: str) -> Tuple[str, float, List[Dict[str, Any]], List[str], str]:
    now = int(time.time())
    day_ago = now - 86400
    ev: List[Dict[str, Any]] = []
    notes: List[str] = []

    rows = _ro_query(
        ro_conn,
        "SELECT epoch, ts_iso, health_score, free_pct, disk_avail_bytes, caches_total_bytes FROM telemetry_samples WHERE epoch >= ? ORDER BY epoch ASC",
        (day_ago,),
    )
    if len(rows) >= 2:
        first, last = rows[0], rows[-1]
        d_avail_mb = round(((last["disk_avail_bytes"] or 0) - (first["disk_avail_bytes"] or 0)) / (1024**2), 1)
        d_free = round((last["free_pct"] or 0) - (first["free_pct"] or 0), 1)
        d_score = round((last["health_score"] or 0) - (first["health_score"] or 0), 1)
        ev.append(_ev("telemetry_24h_delta", f"samples={len(rows)}, disk_avail_delta={d_avail_mb:+} MiB, free_ram_delta={d_free:+}%, score_delta={d_score:+}", last["ts_iso"]))
        notes.append(f"Over {len(rows)} samples in 24h: disk avail {d_avail_mb:+} MiB, free RAM {d_free:+}%, score {d_score:+}")

    cln = _ro_query(
        ro_conn,
        "SELECT ts_iso, rule_id, action, bytes_reclaimed FROM cleanup_events WHERE epoch >= ? ORDER BY epoch DESC LIMIT 5",
        (day_ago,),
    )
    if cln:
        total_saved = sum(int(r["bytes_reclaimed"] or 0) for r in cln)
        ev.append(_ev("cleanup_events_24h", f"count={len(cln)}, reclaimed={format_bytes(total_saved)}", cln[0]["ts_iso"]))
        notes.append(f"{len(cln)} cleanup/heal event(s) reclaimed {format_bytes(total_saved)}")

    al_rows = _ro_query(ro_conn, "SELECT ts_iso, severity, title, status FROM alerts WHERE epoch >= ? ORDER BY epoch DESC LIMIT 5", (day_ago,))
    if al_rows:
        notes.append(f"{len(al_rows)} alert(s) triggered in 24h (latest: {al_rows[0]['title']})")
        ev.append(_ev("alerts_24h", al_rows[0]["title"], al_rows[0]["ts_iso"]))

    sec = snap.get("security") or {}
    diffs = sec.get("diffs") or {}
    if diffs.get("new_listeners") or diffs.get("new_persistence") or (sec.get("integrity") or {}).get("drift_count"):
        notes.append(
            f"security diffs: {len(diffs.get('new_listeners', []))} new listeners, "
            f"{len(diffs.get('new_persistence', []))} new persistence items"
        )
        ev.append(_ev("security_diffs", notes[-1], now_iso))

    if not notes:
        rc_b, out_b, _ = run_cmd(["last", "-3", "reboot"], timeout=2.0)
        if rc_b == 0 and out_b:
            first_line = next((ln.strip() for ln in out_b.splitlines() if ln.strip()), "")
            if first_line:
                ev.append(_ev("last -3 reboot", first_line, now_iso))

    ans = "Changes in past 24h: " + ("; ".join(notes) + "." if notes else "No significant SQLite deltas or alerts recorded yet (history still accumulating).")
    return ans, 0.88 if rows else 0.65, ev, ["sysopt --timeline --hours 24", "sysopt --history --hours 24"], "READ_ONLY"


def _answer_optimize(snap: Dict[str, Any], ro_conn: Optional[sqlite3.Connection], now_iso: str) -> Tuple[str, float, List[Dict[str, Any]], List[str], str]:
    recs = list(snap.get("recommendations") or [])
    ts = snap.get("timestamp") or now_iso
    ev: List[Dict[str, Any]] = []
    cmds: List[str] = []

    pending_app = _ro_query(ro_conn, "SELECT id, risk_class, title, command FROM approvals WHERE status = 'pending' ORDER BY id DESC LIMIT 5")
    open_alerts = _ro_query(ro_conn, "SELECT severity, domain, title FROM alerts WHERE status = 'open' ORDER BY epoch DESC LIMIT 5")

    if not recs and ro_conn is not None:
        db_row = _latest_db_row(ro_conn)
        if db_row:
            ts = db_row.get("ts_iso") or ts
            recl_b = int(db_row.get("caches_total_bytes") or 0)
            ev.append(_ev("telemetry_samples", f"health_score={db_row.get('health_score')}, free_ram={db_row.get('free_pct')}%, disk_cap={db_row.get('disk_cap_pct')}%, reclaimable={format_bytes(recl_b)}", ts))
            if recl_b >= 256 * 1024**2:
                recs.append({"priority": "medium", "category": "storage", "title": f"Reclaim {format_bytes(recl_b)} of aged caches/logs", "command": "sysopt --clean --dry-run"})
            if (db_row.get("vm_pressure") or 1) >= 2 or (db_row.get("free_pct") or 100) < 15:
                recs.append({"priority": "high", "category": "memory", "title": "Inspect memory pressure coalitions", "command": "sysopt --performance"})
        sec_cache = _ro_query(ro_conn, "SELECT payload_json FROM kv_cache WHERE key = 'security_posture_v2'")
        if sec_cache:
            try:
                post = json.loads(sec_cache[0]["payload_json"])
                if not post.get("filevault_enabled", True):
                    ev.append(_ev("kv_cache.security_posture_v2", "FileVault=Off", ts))
                    recs.append({"priority": "medium", "category": "security", "title": "Enable FileVault full-disk encryption (+2 Security pts)", "command": "System Settings > Privacy & Security > FileVault"})
            except ValueError:
                pass

    for r in recs[:4]:
        ev.append(_ev(f"recommendation.{r.get('category')}", f"[{r.get('priority')}] {r.get('title')} -> {r.get('command')}", ts))
        if r.get("command") and r["command"] not in cmds and r["command"].startswith("sysopt"):
            cmds.append(r["command"])
    for al in open_alerts[:3]:
        ev.append(_ev(f"alerts.{al['domain']}", f"[{al['severity']}] {al['title']}", ts))
    for ap in pending_app:
        ev.append(_ev("approvals.pending", f"#{ap['id']} (Class {ap['risk_class']}): {ap['title']}", ts))
        cmds.append(f"sysopt --approvals --approve {ap['id']}")

    if not ev:
        fb = _quick_live_fallback()
        ev.append(_ev("live_sysctl", f"ncpu={fb.get('ncpu')}, load_1m={fb.get('load_1m')}, mem_free_pct={fb.get('mem_free_pct')}", now_iso))

    if recs or pending_app or open_alerts:
        parts = [f"[{r['priority']}] {r['title']} ({r['command']})" for r in recs[:3]]
        if open_alerts:
            parts.append(f"{len(open_alerts)} active alert(s) to review (`sysopt --alerts`)")
        if pending_app:
            parts.append(f"{len(pending_app)} pending Class B approval(s) (`sysopt --approvals`)")
        ans = "Top deterministic optimizations: " + "; ".join(parts) + "."
        tier = "CLASS_B" if pending_app else "CLASS_A"
    else:
        ans = "System is in optimal posture based on latest telemetry; preview safe cache pruning anytime via `sysopt --clean --dry-run`."
        cmds = ["sysopt --recommend", "sysopt --clean --dry-run"]
        tier = "READ_ONLY"

    return ans, 0.9, ev, cmds or ["sysopt --recommend"], tier


def _answer_crashes(snap: Dict[str, Any], ro_conn: Optional[sqlite3.Connection], now_iso: str) -> Tuple[str, float, List[Dict[str, Any]], List[str], str]:
    inc = snap.get("incidents") or {}
    ev: List[Dict[str, Any]] = []
    reports: List[Dict[str, Any]] = list(inc.get("reports") or [])

    if not reports:
        # Lightweight direct read-only scan of DiagnosticReports dirs
        for d in (os.path.join(HOME, "Library", "Logs", "DiagnosticReports"), "/Library/Logs/DiagnosticReports"):
            if not os.path.isdir(d):
                continue
            try:
                for root, dirs, files in os.walk(d):
                    dirs[:] = [x for x in dirs if x not in ("Retired", "DiagnosticLogs")]
                    for fn in files:
                        if fn.endswith((".ips", ".diag", ".crash", ".shutdownStall")):
                            fp = os.path.join(root, fn)
                            try:
                                mtime = int(os.stat(fp).st_mtime)
                                reports.append({"filename": fn, "path": fp, "epoch": mtime, "ts_iso": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(mtime)), "summary": fn})
                            except OSError:
                                pass
            except OSError:
                pass
        reports.sort(key=lambda r: r["epoch"], reverse=True)

    for r in reports[:5]:
        ev.append(_ev(r["path"], r.get("summary") or r["filename"], r["ts_iso"]))

    if reports:
        latest = reports[0]
        rep_fail = inc.get("repeated_failures") or []
        ans = (
            f"Observed {len(reports)} recent DiagnosticReports artifact(s). Latest: {latest.get('summary') or latest['filename']} "
            f"at {latest['ts_iso']} ({latest['path']})."
        )
        if rep_fail:
            ans += f" Repeated failure pattern observed on {rep_fail[0]['subject']} ({rep_fail[0]['count']}x)."
        ans += " Note: exact root cause requires inspecting the full report stacktrace (only observed crash metadata is reported here)."
    else:
        ans = "No crash, Jetsam, shutdownStall, or resource diagnostic reports found in user/system DiagnosticReports."

    return ans, 0.9, ev, ["sysopt --incidents", "sysopt --timeline"], "READ_ONLY"


def _answer_backups(snap: Dict[str, Any], ro_conn: Optional[sqlite3.Connection], now_iso: str) -> Tuple[str, float, List[Dict[str, Any]], List[str], str]:
    bkp = snap.get("backups") or {}
    ev: List[Dict[str, Any]] = []
    b_rows = _ro_query(ro_conn, "SELECT backup_id, created_at, item_count, verified FROM backups ORDER BY epoch DESC LIMIT 5")

    tm_dest = bkp.get("time_machine", {}).get("destination_configured")
    tm_latest = bkp.get("time_machine", {}).get("latest_backup")
    if tm_dest is None:
        rc_d, out_d, _ = run_cmd(["tmutil", "destinationinfo"], timeout=3.0)
        tm_dest = not (rc_d == 0 and "No destinations configured" in (out_d or ""))
        ev.append(_ev("tmutil destinationinfo", (out_d or "").strip() or f"rc={rc_d}", now_iso))
    else:
        ev.append(_ev("backups.time_machine", f"destination_configured={tm_dest}, latest={tm_latest}", now_iso))

    bdir = os.path.join(HOME, ".local", "share", "sys-optimizer", "backups")
    local_snaps = len([e for e in os.scandir(bdir) if e.is_dir()]) if os.path.isdir(bdir) else 0
    ev.append(_ev("sys_optimizer.backups", f"dirs={local_snaps}, db_rows={len(b_rows)}", now_iso))

    tm_msg = "Time Machine has no destination configured (external/network backup unavailable)" if not tm_dest else f"Time Machine destination configured (latest={tm_latest or 'check tmutil'})"
    cfg_msg = f"{local_snaps} SHA-256 config backup snapshot(s) present under ~/.local/share/sys-optimizer/backups"
    ans = f"Backup posture: {cfg_msg}. {tm_msg}."
    return ans, 0.9, ev, ["sysopt --backups", "sysopt --backup --reason manual"], "READ_ONLY"


def answer_question(
    question: str,
    snapshot: Optional[Dict[str, Any]] = None,
    ro_conn: Optional[sqlite3.Connection] = None,
) -> Dict[str, Any]:
    """Deterministically answer system questions with cited local/SQLite evidence and zero external calls."""
    now_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    snap = snapshot if isinstance(snapshot, dict) else {}
    own_conn: Optional[sqlite3.Connection] = None
    conn = ro_conn
    if conn is None:
        own_conn = open_readonly_db()
        conn = own_conn

    try:
        intent = _classify_intent(question)
        if intent == "slowness_diagnosis":
            ans, conf, ev, cmds, tier = _answer_slowness(snap, conn, now_iso)
        elif intent == "ram_consumption":
            ans, conf, ev, cmds, tier = _answer_ram(snap, conn, now_iso)
        elif intent == "top_resources":
            ans, conf, ev, cmds, tier = _answer_top_resources(snap, conn, now_iso)
        elif intent == "docker_why":
            ans, conf, ev, cmds, tier = _answer_docker(snap, conn, now_iso)
        elif intent == "disk_recoverable":
            ans, conf, ev, cmds, tier = _answer_disk_recoverable(snap, conn, now_iso)
        elif intent == "changes_yesterday":
            ans, conf, ev, cmds, tier = _answer_changes(snap, conn, now_iso)
        elif intent == "optimize_recommendations":
            ans, conf, ev, cmds, tier = _answer_optimize(snap, conn, now_iso)
        elif intent == "crashes_incidents":
            ans, conf, ev, cmds, tier = _answer_crashes(snap, conn, now_iso)
        elif intent == "backups_health":
            ans, conf, ev, cmds, tier = _answer_backups(snap, conn, now_iso)
        elif intent == "network_status":
            net = snap.get("network") or {}
            dr = net.get("default_route") or {}
            ev = [_ev("network", f"primary={net.get('primary_interface')}, gateway={dr.get('gateway')}, flows={net.get('flows', {}).get('external_flow_count')}", now_iso)]
            ans = f"Network summary: primary={(net.get('primary_interface') or 'unavailable')}, gateway={dr.get('gateway', 'run --network')}, packet_capture=disabled."
            conf, cmds, tier = (0.85 if net else 0.65), ["sysopt --network"], "READ_ONLY"
        elif intent == "rosetta_compat":
            compat = snap.get("compatibility") or {}
            ev = [_ev("compatibility", f"rosetta_only={compat.get('rosetta_only_count')}, total={compat.get('total_apps')}", now_iso)]
            ans = f"Apple Silicon compatibility: {compat.get('rosetta_only_count', 'run --compatibility')} Rosetta-only app(s) out of {compat.get('total_apps', '?')} scanned."
            conf, cmds, tier = (0.88 if compat else 0.65), ["sysopt --compatibility", "sysopt --applications"], "READ_ONLY"
        elif intent == "battery_sleep":
            pwr = (snap.get("telemetry") or {}).get("power") or snap.get("power") or {}
            pdet = snap.get("battery_detail") or {}
            ev = [_ev("power", f"source={pwr.get('source')}, pct={pwr.get('battery_pct')}%, health={pdet.get('effective_health_pct')}%", now_iso)]
            ans = f"Power & Sleep: source={pwr.get('source', '?')}, charge={pwr.get('battery_pct', '?')}%, battery_health={pdet.get('effective_health_pct', '?')}%, power={pdet.get('power_watts', '?')}W."
            conf, cmds, tier = (0.88 if pwr else 0.65), ["sysopt --battery", "sysopt --sleep-wake"], "READ_ONLY"
        elif intent == "security_privacy":
            sec = (snap.get("security") or {}).get("posture") or {}
            ev = [_ev("security.posture", f"SIP={sec.get('sip_enabled')}, GK={sec.get('gatekeeper_enabled')}, FW={sec.get('firewall_enabled')}, FV={sec.get('filevault_enabled')}", now_iso)]
            ans = f"Security posture: SIP={sec.get('sip_enabled')}, Gatekeeper={sec.get('gatekeeper_enabled')}, Firewall={sec.get('firewall_enabled')}, FileVault={sec.get('filevault_enabled')}."
            conf, cmds, tier = (0.88 if sec else 0.65), ["sysopt --security", "sysopt --privacy"], "READ_ONLY"
        else:
            ans, conf, ev, cmds, tier = _answer_health(snap, conn, now_iso)

        return {
            "question": question,
            "intent": intent,
            "answer": ans,
            "confidence": round(conf, 2),
            "evidence": ev,
            "commands": cmds,
            "safety_tier": tier,
            "mode": "local_deterministic",
            "external_calls": 0,
        }
    finally:
        if own_conn is not None:
            own_conn.close()
