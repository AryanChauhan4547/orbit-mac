"""Strictly read-only security watchdog: netstat sockets, LaunchAgents, posture, perms, SHA-256 baseline."""

import hashlib
import json
import os
import re
import stat
import time
from typing import Any, Dict, List, Optional, Set, Tuple

from sys_optimizer.core import (
    CONF_FILE,
    DOCKER_WRAPPER,
    HOME,
    LAUNCHAGENT_PLIST,
    LOCAL_BIN,
    LOCAL_LIB_PKG,
    ORBIT_SYMLINK,
    PROTECTED_PATHS,
    RUNTIME_CONF,
    SYSOPT_BIN,
    SYSOPT_SYMLINK,
    TCC_LAUNCHAGENT_SKIP_DIRS,
    get_cached,
    run_cmd,
)

_LOOPBACK_ADDRS = ("127.0.0.1.", "::1.", "[::1].")


def _split_netstat_addr(addr: str) -> Tuple[str, str]:
    """Split netstat address like '127.0.0.1.5432', '::1.5432', or '*.5353' into (host, port)."""
    if addr in ("*.*", "*"):
        return "*", "*"
    idx = addr.rfind(".")
    if idx <= 0:
        return addr, ""
    return addr[:idx], addr[idx + 1 :]


def collect_network_listeners() -> Dict[str, Any]:
    """Inspect ALL TCP LISTEN & bound UDP kernel sockets via netstat -anv."""
    listeners: List[Dict[str, Any]] = []
    for proto_flag in ("tcp", "udp"):
        rc, out, _ = run_cmd(["netstat", "-anv", "-p", proto_flag], timeout=3.0)
        if rc != 0 or not out:
            continue
        for ln in out.splitlines():
            s = ln.strip()
            if not s or s.startswith("Active ") or s.startswith("Proto "):
                continue
            tokens = s.split()
            # At least 5 head cols + 4 byte/buf cols + 1 process:pid + 8 trailing cols = 18
            if len(tokens) < 18:
                continue
            proto = tokens[0]
            local_addr = tokens[3]
            mid = tokens[5:-8]
            if len(mid) < 5:
                continue
            if not mid[0].isdigit():
                state = mid[0]
                proc_pid = " ".join(mid[5:]) if len(mid) > 5 else ""
            else:
                state = ""
                proc_pid = " ".join(mid[4:]) if len(mid) > 4 else ""

            is_tcp_listen = proto_flag == "tcp" and state == "LISTEN"
            is_udp_bound = proto_flag == "udp" and local_addr not in ("*.*", "*")
            if not (is_tcp_listen or is_udp_bound):
                continue

            host, port = _split_netstat_addr(local_addr)
            if ":" in proc_pid:
                pname, pid_str = proc_pid.rsplit(":", 1)
                pid = int(pid_str) if pid_str.isdigit() else 0
            else:
                pname, pid = proc_pid, 0

            is_loopback = host in ("127.0.0.1", "::1", "[::1]")
            is_wildcard = host in ("*", "0.0.0.0", "::")
            listeners.append(
                {
                    "proto": proto,
                    "local_addr": local_addr,
                    "host": host,
                    "port": port,
                    "state": state or "UDP",
                    "process": pname.strip(),
                    "pid": pid,
                    "loopback": is_loopback,
                    "wildcard": is_wildcard,
                    "subject": f"{proto}|{local_addr}|{pname.strip()}",
                }
            )

    listeners.sort(key=lambda x: (x["proto"], x["port"], x["process"]))
    wildcard_items = [x for x in listeners if x["wildcard"]]
    return {
        "total_listeners": len(listeners),
        "wildcard_count": len(wildcard_items),
        "listeners": listeners,
    }


def collect_persistence() -> Dict[str, Any]:
    """Inventory user/system LaunchAgents, LaunchDaemons, non-Apple jobs, and shell rc files."""
    plist_dirs = [
        ("user_launch_agent", os.path.join(HOME, "Library", "LaunchAgents")),
        ("system_launch_agent", "/Library/LaunchAgents"),
        ("system_launch_daemon", "/Library/LaunchDaemons"),
    ]
    items: List[Dict[str, Any]] = []
    for kind, dpath in plist_dirs:
        if not os.path.isdir(dpath):
            continue
        try:
            with os.scandir(dpath) as it:
                for entry in sorted(it, key=lambda e: e.name):
                    if not entry.name.endswith(".plist"):
                        continue
                    items.append(
                        {
                            "scope": kind,
                            "name": entry.name,
                            "path": entry.path,
                            "subject": f"{kind}:{entry.path}",
                        }
                    )
        except OSError:
            continue

    rc, out, _ = run_cmd(["launchctl", "list"], timeout=3.0)
    non_apple_jobs: List[Dict[str, Any]] = []
    if rc == 0 and out:
        for ln in out.splitlines()[1:]:
            parts = ln.split("\t")
            if len(parts) < 3:
                continue
            pid_str, status_str, label = parts[0].strip(), parts[1].strip(), parts[2].strip()
            if label.startswith("com.apple.") or label.startswith("application.com.apple."):
                continue
            non_apple_jobs.append(
                {
                    "label": label,
                    "pid": int(pid_str) if pid_str.isdigit() else None,
                    "last_status": int(status_str) if status_str.lstrip("-").isdigit() else status_str,
                }
            )

    shell_files = [
        p
        for p in (
            os.path.join(HOME, ".zshenv"),
            os.path.join(HOME, ".zshrc"),
            os.path.join(HOME, ".zprofile"),
            os.path.join(HOME, ".zlogin"),
        )
        if os.path.lexists(p)
    ]

    return {
        "plist_items": items,
        "non_apple_launchctl": non_apple_jobs,
        "shell_startup_files": shell_files,
    }


def collect_posture(ro_conn=None, force_live: bool = False) -> Dict[str, Any]:
    """Inspect SIP, Gatekeeper, macOS Firewall, and FileVault status (cached 900s on hot path)."""
    now = int(time.time())
    if not force_live and ro_conn is not None:
        cached = get_cached(ro_conn, "security_posture_v2", now=now)
        if isinstance(cached, dict) and "sip_enabled" in cached:
            return cached

    rc_sip, out_sip, _ = run_cmd(["csrutil", "status"], timeout=3.0)
    sip_enabled = "enabled" in (out_sip or "").lower()

    rc_gk, out_gk, err_gk = run_cmd(["spctl", "--status"], timeout=3.0)
    gk_text = f"{out_gk} {err_gk}".lower()
    gatekeeper_enabled = "assessments enabled" in gk_text

    rc_fw, out_fw, _ = run_cmd(
        ["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"],
        timeout=3.0,
    )
    fw_enabled = ("enabled" in (out_fw or "").lower()) or ("state = 1" in (out_fw or "").lower()) or ("state = 2" in (out_fw or "").lower())

    rc_fv, out_fv, _ = run_cmd(["fdesetup", "status"], timeout=3.0)
    fv_text = (out_fv or "").strip()
    filevault_enabled = "filevault is on" in fv_text.lower()

    return {
        "updated_epoch": now,
        "sip_enabled": sip_enabled,
        "sip_detail": (out_sip or "").strip(),
        "gatekeeper_enabled": gatekeeper_enabled,
        "gatekeeper_detail": (out_gk or err_gk or "").strip(),
        "firewall_enabled": fw_enabled,
        "firewall_detail": (out_fw or "").strip(),
        "filevault_enabled": filevault_enabled,
        "filevault_detail": fv_text or ("unknown" if rc_fv != 0 else ""),
    }


def _monitored_integrity_paths() -> List[str]:
    paths: List[str] = []
    if os.path.isdir(LOCAL_BIN):
        try:
            for entry in sorted(os.scandir(LOCAL_BIN), key=lambda e: e.name):
                if not entry.is_symlink() and entry.is_file(follow_symlinks=False):
                    paths.append(entry.path)
        except OSError:
            pass
    if os.path.isdir(LOCAL_LIB_PKG):
        try:
            for entry in sorted(os.scandir(LOCAL_LIB_PKG), key=lambda e: e.name):
                if entry.name.endswith(".py") and not entry.is_symlink() and entry.is_file(follow_symlinks=False):
                    paths.append(entry.path)
        except OSError:
            pass
    for extra in (
        os.path.join(HOME, ".zshenv"),
        os.path.join(HOME, ".zshrc"),
        LAUNCHAGENT_PLIST,
    ):
        if os.path.isfile(extra) and not os.path.islink(extra):
            paths.append(extra)
    return paths


def _sha256_file(path: str) -> Optional[str]:
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def audit_permissions() -> Dict[str, Any]:
    """Check sensitive scripts, dotfiles, plist, and ~/.ssh for unsafe permissions."""
    uid = os.getuid()
    issues: List[Dict[str, Any]] = []
    checked = 0

    candidates = _monitored_integrity_paths()
    for p in candidates:
        try:
            st = os.lstat(p)
        except OSError:
            continue
        checked += 1
        mode = stat.S_IMODE(st.st_mode)
        if st.st_uid != uid:
            issues.append({"path": p, "issue": f"unexpected_owner_uid_{st.st_uid}", "mode": oct(mode)})
        if mode & 0o022:
            issues.append({"path": p, "issue": "group_or_world_writable", "mode": oct(mode)})

    ssh_dir = os.path.join(HOME, ".ssh")
    if os.path.isdir(ssh_dir):
        try:
            st_ssh = os.lstat(ssh_dir)
            checked += 1
            mode_ssh = stat.S_IMODE(st_ssh.st_mode)
            if mode_ssh & 0o077:
                issues.append({"path": ssh_dir, "issue": "ssh_dir_too_permissive", "mode": oct(mode_ssh)})
            with os.scandir(ssh_dir) as it:
                for entry in it:
                    if entry.name.startswith("id_") and not entry.name.endswith(".pub") and entry.is_file(follow_symlinks=False):
                        checked += 1
                        km = stat.S_IMODE(entry.stat(follow_symlinks=False).st_mode)
                        if km & 0o077:
                            issues.append({"path": entry.path, "issue": "ssh_private_key_too_permissive", "mode": oct(km)})
        except OSError:
            pass

    return {"checked_count": checked, "issue_count": len(issues), "issues": issues}


def audit_security(
    ro_conn=None,
    force_live: bool = False,
    verify_hashes: bool = False,
) -> Dict[str, Any]:
    """Run full strictly read-only security watchdog audit and baseline diff."""
    posture = collect_posture(ro_conn=ro_conn, force_live=force_live)
    perms = audit_permissions()
    monitored = _monitored_integrity_paths()

    # Load baselines if history.db exists
    base_files: Dict[str, Dict[str, Any]] = {}
    base_nets: Set[str] = set()
    base_launch: Set[str] = set()
    if ro_conn is not None:
        try:
            for row in ro_conn.execute(
                "SELECT kind, subject, mtime_ns, size_bytes, mode, sha256 FROM security_baselines"
            ).fetchall():
                k = row["kind"]
                s = row["subject"]
                if k == "file_integrity":
                    base_files[s] = {
                        "mtime_ns": row["mtime_ns"],
                        "size_bytes": row["size_bytes"],
                        "mode": row["mode"],
                        "sha256": row["sha256"],
                    }
                elif k == "net_listener":
                    base_nets.add(s)
                elif k == "launch_item":
                    base_launch.add(s)
        except Exception:
            pass

    baseline_initialized = bool(base_files or base_nets or base_launch)

    # Full listener/persistence details on --security or when live, fast summary on hot path
    net_info = collect_network_listeners()
    persist_info = collect_persistence()

    file_drift: List[Dict[str, Any]] = []
    new_files: List[str] = []
    missing_files: List[str] = []
    hashed_count = 0

    monitored_set = set(monitored)
    for p in monitored:
        try:
            st = os.lstat(p)
        except OSError:
            continue
        mode = stat.S_IMODE(st.st_mode)
        meta_cur = (int(st.st_mtime_ns), int(st.st_size), int(mode))
        prev = base_files.get(p)
        if prev is None:
            if baseline_initialized:
                new_files.append(p)
            continue
        meta_prev = (prev["mtime_ns"], prev["size_bytes"], prev["mode"])
        if verify_hashes or meta_cur != meta_prev:
            sha_cur = _sha256_file(p)
            hashed_count += 1
            if sha_cur != prev["sha256"] or meta_cur != meta_prev:
                file_drift.append(
                    {
                        "path": p,
                        "reason": "sha256_changed" if sha_cur != prev["sha256"] else "metadata_changed",
                        "expected_sha256": prev["sha256"],
                        "actual_sha256": sha_cur,
                    }
                )

    if baseline_initialized:
        for prev_p in sorted(base_files):
            if prev_p not in monitored_set:
                missing_files.append(prev_p)

    cur_net_subjects = {x["subject"] for x in net_info["listeners"]}
    new_listeners = (
        [x for x in net_info["listeners"] if x["subject"] not in base_nets]
        if baseline_initialized
        else []
    )
    missing_listeners = sorted(base_nets - cur_net_subjects) if baseline_initialized else []

    cur_launch_subjects = {x["subject"] for x in persist_info["plist_items"]}
    new_persistence = (
        [x for x in persist_info["plist_items"] if x["subject"] not in base_launch]
        if baseline_initialized
        else []
    )

    return {
        "baseline_initialized": baseline_initialized,
        "posture": posture,
        "permissions": perms,
        "network": net_info,
        "persistence": persist_info,
        "integrity": {
            "monitored_count": len(monitored),
            "hashed_count": hashed_count,
            "drift_count": len(file_drift),
            "drift": file_drift,
            "new_files": new_files,
            "missing_files": missing_files,
        },
        "diffs": {
            "new_listeners": new_listeners,
            "missing_listeners": missing_listeners,
            "new_persistence": new_persistence,
        },
    }


def accept_security_baseline(conn, now: Optional[int] = None) -> Dict[str, Any]:
    """Explicitly record/accept current files, listeners, and persistence as baseline."""
    ts_now = int(time.time()) if now is None else now
    monitored = _monitored_integrity_paths()
    net_info = collect_network_listeners()
    persist_info = collect_persistence()

    conn.execute("DELETE FROM security_baselines")

    file_count = 0
    for p in monitored:
        try:
            st = os.lstat(p)
        except OSError:
            continue
        sha = _sha256_file(p)
        if not sha:
            continue
        conn.execute(
            """
            INSERT INTO security_baselines(
                kind, subject, first_seen_ts, last_seen_ts, mtime_ns, size_bytes, mode, sha256, meta_json
            ) VALUES('file_integrity', ?, ?, ?, ?, ?, ?, ?, '{}')
            """,
            (p, ts_now, ts_now, int(st.st_mtime_ns), int(st.st_size), int(stat.S_IMODE(st.st_mode)), sha),
        )
        file_count += 1

    net_count = 0
    for item in net_info["listeners"]:
        conn.execute(
            """
            INSERT OR REPLACE INTO security_baselines(
                kind, subject, first_seen_ts, last_seen_ts, mtime_ns, size_bytes, mode, sha256, meta_json
            ) VALUES('net_listener', ?, ?, ?, NULL, NULL, NULL, NULL, ?)
            """,
            (item["subject"], ts_now, ts_now, json.dumps(item, separators=(",", ":"))),
        )
        net_count += 1

    launch_count = 0
    for item in persist_info["plist_items"]:
        conn.execute(
            """
            INSERT OR REPLACE INTO security_baselines(
                kind, subject, first_seen_ts, last_seen_ts, mtime_ns, size_bytes, mode, sha256, meta_json
            ) VALUES('launch_item', ?, ?, ?, NULL, NULL, NULL, NULL, ?)
            """,
            (item["subject"], ts_now, ts_now, json.dumps(item, separators=(",", ":"))),
        )
        launch_count += 1

    return {
        "accepted_epoch": ts_now,
        "files_baselined": file_count,
        "listeners_baselined": net_count,
        "launch_items_baselined": launch_count,
    }


def _collect_outbound_flows() -> Dict[str, Any]:
    """Summarize active outbound TCP/UDP flows via netstat -anv (read-only)."""
    flows: List[Dict[str, Any]] = []
    by_proc: Dict[str, Dict[str, Any]] = {}
    unique_remotes: Set[str] = set()
    external_count = 0
    loopback_count = 0
    established_count = 0
    total_rx = 0
    total_tx = 0

    for proto_flag in ("tcp", "udp"):
        rc, out, _ = run_cmd(["netstat", "-anv", "-p", proto_flag], timeout=3.0)
        if rc != 0 or not out:
            continue
        for ln in out.splitlines():
            s = ln.strip()
            if not s or s.startswith("Active ") or s.startswith("Proto "):
                continue
            tokens = s.split()
            if len(tokens) < 18:
                continue
            proto = tokens[0]
            local_addr = tokens[3]
            foreign_addr = tokens[4]
            if foreign_addr in ("*.*", "*"):
                continue
            mid = tokens[5:-8]
            if len(mid) < 5:
                continue

            rxbytes = txbytes = 0
            if not mid[0].isdigit():
                state = mid[0]
                if state == "LISTEN":
                    continue
                rxbytes = int(mid[1]) if len(mid) > 1 and mid[1].isdigit() else 0
                txbytes = int(mid[2]) if len(mid) > 2 and mid[2].isdigit() else 0
                proc_pid = " ".join(mid[5:]) if len(mid) > 5 else ""
            else:
                state = "CONNECTED"
                rxbytes = int(mid[0]) if mid[0].isdigit() else 0
                txbytes = int(mid[1]) if len(mid) > 1 and mid[1].isdigit() else 0
                proc_pid = " ".join(mid[4:]) if len(mid) > 4 else ""

            if ":" in proc_pid:
                pname, pid_str = proc_pid.rsplit(":", 1)
                pid = int(pid_str) if pid_str.isdigit() else 0
            else:
                pname, pid = proc_pid, 0
            pname = pname.strip() or "unknown"

            fhost, fport = _split_netstat_addr(foreign_addr)
            lhost, lport = _split_netstat_addr(local_addr)
            is_loopback = fhost in ("127.0.0.1", "::1", "[::1]")
            is_external = not is_loopback and fhost not in ("*", "0.0.0.0", "::")

            if state == "ESTABLISHED":
                established_count += 1
            if is_loopback:
                loopback_count += 1
            elif is_external:
                external_count += 1
                unique_remotes.add(fhost)

            total_rx += rxbytes
            total_tx += txbytes

            flows.append(
                {
                    "proto": proto,
                    "local_addr": local_addr,
                    "local_port": lport,
                    "foreign_addr": foreign_addr,
                    "foreign_host": fhost,
                    "foreign_port": fport,
                    "state": state,
                    "rx_bytes": rxbytes,
                    "tx_bytes": txbytes,
                    "process": pname,
                    "pid": pid,
                    "loopback": is_loopback,
                    "external": is_external,
                }
            )

            pgrp = by_proc.setdefault(
                pname,
                {
                    "process": pname,
                    "flows": 0,
                    "external_flows": 0,
                    "rx_bytes": 0,
                    "tx_bytes": 0,
                },
            )
            pgrp["flows"] += 1
            if is_external:
                pgrp["external_flows"] += 1
            pgrp["rx_bytes"] += rxbytes
            pgrp["tx_bytes"] += txbytes

    flows.sort(key=lambda x: (x["external"], x["rx_bytes"] + x["tx_bytes"]), reverse=True)
    proc_summary = sorted(
        by_proc.values(),
        key=lambda x: (x["external_flows"], x["rx_bytes"] + x["tx_bytes"]),
        reverse=True,
    )
    return {
        "total_flows": len(flows),
        "established_count": established_count,
        "external_flows_count": external_count,
        "loopback_flows_count": loopback_count,
        "unique_remote_hosts_count": len(unique_remotes),
        "total_rx_bytes": total_rx,
        "total_tx_bytes": total_tx,
        "by_process": proc_summary[:12],
        "top_flows": flows[:25],
    }


def _check_symlink_target(link_path: str, expected_target_path: str, uid: int) -> Dict[str, Any]:
    exists = os.path.lexists(link_path)
    if not exists:
        return {
            "path": link_path,
            "exists": False,
            "is_symlink": False,
            "target": None,
            "resolved_target": None,
            "expected_target": os.path.realpath(expected_target_path),
            "target_valid": False,
            "executable": False,
            "status": "missing",
        }
    is_link = os.path.islink(link_path)
    target = os.readlink(link_path) if is_link else None
    try:
        st = os.lstat(link_path)
        owner_ok = st.st_uid == uid
    except OSError:
        owner_ok = False
    try:
        resolved = os.path.realpath(link_path)
    except OSError:
        resolved = None
    expected_real = os.path.realpath(expected_target_path)
    executable = os.access(link_path, os.X_OK)
    valid = bool(is_link and owner_ok and executable and resolved == expected_real)
    return {
        "path": link_path,
        "exists": True,
        "is_symlink": is_link,
        "target": target,
        "resolved_target": resolved,
        "expected_target": expected_real,
        "target_valid": valid,
        "owner_ok": owner_ok,
        "executable": executable,
        "status": "ok" if valid else "invalid",
    }


def collect_privacy_posture(
    ro_conn=None,
    force_live: bool = False,
) -> Dict[str, Any]:
    """Read-only privacy & boundary posture audit (SSH, dotfiles, stealth, sharing, TCC bounds, symlinks, outbound flows)."""
    uid = os.getuid()
    now = int(time.time())

    # 1. SSH directory, private key permissions, and ssh-add -l count
    ssh_dir = os.path.join(HOME, ".ssh")
    ssh_issues: List[Dict[str, Any]] = []
    ssh_keys_checked = 0
    ssh_dir_mode: Optional[str] = None
    ssh_dir_exists = os.path.isdir(ssh_dir)
    if ssh_dir_exists:
        try:
            st_ssh = os.lstat(ssh_dir)
            m_ssh = stat.S_IMODE(st_ssh.st_mode)
            ssh_dir_mode = oct(m_ssh)
            if st_ssh.st_uid != uid:
                ssh_issues.append({"path": ssh_dir, "issue": f"unexpected_uid_{st_ssh.st_uid}", "mode": ssh_dir_mode})
            if m_ssh & 0o077:
                ssh_issues.append({"path": ssh_dir, "issue": "ssh_dir_too_permissive", "mode": ssh_dir_mode})
            with os.scandir(ssh_dir) as it:
                for entry in it:
                    if entry.is_symlink() or not entry.is_file(follow_symlinks=False):
                        continue
                    est = entry.stat(follow_symlinks=False)
                    em = stat.S_IMODE(est.st_mode)
                    n = entry.name
                    is_priv = (
                        (n.startswith("id_") and not n.endswith(".pub"))
                        or n.endswith((".pem", ".key"))
                    )
                    if is_priv:
                        ssh_keys_checked += 1
                        if em & 0o077:
                            ssh_issues.append({"path": entry.path, "issue": "ssh_private_key_too_permissive", "mode": oct(em)})
                    elif n in ("config", "authorized_keys") and (em & 0o022):
                        ssh_issues.append({"path": entry.path, "issue": "ssh_file_group_world_writable", "mode": oct(em)})
                    if est.st_uid != uid:
                        ssh_issues.append({"path": entry.path, "issue": f"unexpected_uid_{est.st_uid}", "mode": oct(em)})
        except OSError:
            pass

    rc_sa, out_sa, err_sa = run_cmd(["ssh-add", "-l"], timeout=2.0)
    sa_text = f"{out_sa or ''} {err_sa or ''}".lower()
    if rc_sa == 0:
        agent_identities = len([ln for ln in (out_sa or "").splitlines() if ln.strip()])
        agent_status = "unlocked"
    elif "no identities" in sa_text:
        agent_identities = 0
        agent_status = "no_identities"
    else:
        agent_identities = 0
        agent_status = "unavailable"

    # 2. Sensitive dotfile permissions (stat-only, zero content reads)
    secret_dotfiles = [
        (".netrc", True),
        (".pgpass", True),
        (".npmrc", True),
        (".pypirc", True),
        (".env", True),
        (os.path.join(".aws", "credentials"), True),
        (os.path.join(".aws", "config"), True),
        (os.path.join(".docker", "config.json"), True),
        (os.path.join(".config", "gh", "hosts.yml"), True),
        (".zshenv", False),
        (".zshrc", False),
        (".zprofile", False),
        (".zlogin", False),
        (".gitconfig", False),
        (os.path.join(".config", "sys-optimizer.conf"), False),
        (os.path.join(".config", "sys-optimizer.runtime"), False),
    ]
    dotfiles_checked: List[Dict[str, Any]] = []
    dotfile_issues: List[Dict[str, Any]] = []
    for rel, strict_private in secret_dotfiles:
        fp = os.path.join(HOME, rel)
        if not os.path.lexists(fp):
            continue
        try:
            st = os.lstat(fp)
            if stat.S_ISLNK(st.st_mode):
                dotfiles_checked.append({"path": fp, "is_symlink": True, "secure": True})
                continue
            mode = stat.S_IMODE(st.st_mode)
            bad_uid = st.st_uid != uid
            bad_perm = bool(mode & 0o077) if strict_private else bool(mode & 0o022)
            issue_str = ""
            if bad_uid:
                issue_str = f"unexpected_uid_{st.st_uid}"
            elif bad_perm:
                issue_str = "secret_file_readable_by_group_world" if strict_private else "dotfile_group_world_writable"
            rec = {
                "path": fp,
                "mode": oct(mode),
                "strict_private": strict_private,
                "secure": not (bad_uid or bad_perm),
                "issue": issue_str,
            }
            dotfiles_checked.append(rec)
            if issue_str:
                dotfile_issues.append(rec)
        except OSError:
            continue

    # 3. Firewall stealth mode
    rc_st, out_st, _ = run_cmd(
        ["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getstealthmode"],
        timeout=3.0,
    )
    st_text = (out_st or "").strip()
    stealth_enabled = ("enabled" in st_text.lower()) or ("stealth mode is on" in st_text.lower())

    # 4. AirDrop & sharing non-root state
    rc_ad, out_ad, _ = run_cmd(["defaults", "read", "com.apple.sharingd", "DiscoverableMode"], timeout=2.0)
    airdrop_mode = out_ad.strip() if rc_ad == 0 and out_ad.strip() else "system_default"
    rc_da, out_da, _ = run_cmd(["defaults", "read", "com.apple.NetworkBrowser", "DisableAirDrop"], timeout=2.0)
    airdrop_disabled = out_da.strip() if rc_da == 0 and out_da.strip() else "not_set"
    rc_hn, out_hn, _ = run_cmd(["scutil", "--get", "LocalHostName"], timeout=2.0)
    local_hostname = out_hn.strip() if rc_hn == 0 else ""

    sharing_daemons = {"sharingd": False, "rapportd": False, "sshd": False, "smbd": False, "screensharingd": False}
    rc_ps, out_ps, _ = run_cmd(["ps", "-axo", "comm="], timeout=2.0)
    if rc_ps == 0 and out_ps:
        comms = {os.path.basename(ln.strip()) for ln in out_ps.splitlines() if ln.strip()}
        for k in list(sharing_daemons):
            sharing_daemons[k] = k in comms

    # 5. TCC protected-boundary status WITHOUT reading TCC.db
    tcc_bounds: List[Dict[str, Any]] = []
    for d in sorted(TCC_LAUNCHAGENT_SKIP_DIRS):
        exists_d = False
        mode_d = None
        try:
            st_d = os.lstat(d)
            exists_d = True
            mode_d = oct(stat.S_IMODE(st_d.st_mode))
        except OSError:
            pass
        tcc_bounds.append(
            {
                "path": d,
                "exists": exists_d,
                "mode": mode_d,
                "excluded_from_scans": True,
            }
        )

    # 6. Symlink target integrity for sysopt & orbit
    symlinks = {
        "sysopt": _check_symlink_target(SYSOPT_SYMLINK, SYSOPT_BIN, uid),
        "orbit": _check_symlink_target(ORBIT_SYMLINK, SYSOPT_BIN, uid),
    }

    # 7. Active outbound flows summary via netstat -anv
    outbound_flows = _collect_outbound_flows()

    return {
        "updated_epoch": now,
        "read_only": True,
        "ssh": {
            "dir_exists": ssh_dir_exists,
            "dir_mode": ssh_dir_mode,
            "private_keys_checked": ssh_keys_checked,
            "agent_status": agent_status,
            "agent_identities_count": agent_identities,
            "issues": ssh_issues,
            "healthy": len(ssh_issues) == 0,
        },
        "dotfiles": {
            "checked_count": len(dotfiles_checked),
            "issue_count": len(dotfile_issues),
            "items": dotfiles_checked,
            "issues": dotfile_issues,
        },
        "firewall_stealth": {
            "enabled": stealth_enabled,
            "detail": st_text or ("unavailable" if rc_st != 0 else ""),
        },
        "sharing": {
            "airdrop_discoverable_mode": airdrop_mode,
            "airdrop_disabled_pref": airdrop_disabled,
            "local_hostname": local_hostname,
            "daemons": sharing_daemons,
        },
        "tcc_boundaries": {
            "tcc_db_read_attempted": False,
            "tcc_db_note": "TCC.db intentionally not opened (FDA/root boundary preserved)",
            "protected_user_dirs": tcc_bounds,
            "protected_app_paths_count": len(PROTECTED_PATHS),
            "protected_app_paths_present": sum(1 for p in PROTECTED_PATHS if os.path.lexists(p)),
        },
        "symlinks": symlinks,
        "outbound_flows": outbound_flows,
    }
