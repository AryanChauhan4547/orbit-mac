"""Sandboxed READ_ONLY plugin discovery, manifest/ownership validation, and isolated execution."""

import hashlib
import json
import os
import re
import selectors
import signal
import sqlite3
import stat
import subprocess
import sys
import time
from typing import Any, Dict, List, Optional, Tuple

from sys_optimizer import core as _core
from sys_optimizer.core import HOME, OPT_DIR, run_cmd

PLUGINS_DIR = getattr(_core, "PLUGINS_DIR", os.path.join(OPT_DIR, "plugins"))

_PLUGIN_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,47}$")
_MAX_STDOUT_BYTES = 65536
_SCRIPT_TIMEOUT_SEC = 3.0

_ALLOWED_READONLY_CMDS = {
    "uname": None,
    "sw_vers": None,
    "uptime": None,
    "vm_stat": None,
    "sysctl": {"-n"},
    "df": {"-P", "-k", "-h"},
    "pmset": {"-g"},
    "scutil": {"--dns", "--nwi", "--proxy"},
    "ifconfig": None,
    "netstat": {"-ibn", "-anv"},
    "launchctl": {"list"},
}
_SYSCTL_KEY_RE = re.compile(r"^[a-z0-9_.]{1,64}$")
_IFACE_RE = re.compile(r"^[a-z]{2,8}[0-9]{1,2}$")


def _sha256_fd(fd: int) -> Tuple[os.stat_result, str]:
    """Stat and SHA-256 hash an already-opened file descriptor (O_NOFOLLOW safe)."""
    st = os.fstat(fd)
    h = hashlib.sha256()
    while True:
        chunk = os.read(fd, 65536)
        if not chunk:
            break
        h.update(chunk)
    return st, h.hexdigest()


def _validate_readonly_cmd(cmd: List[str]) -> Optional[str]:
    """Strictly validate executable and all arguments for read_only_cmd probes."""
    exe = os.path.basename(cmd[0])
    args = cmd[1:]
    if exe not in _ALLOWED_READONLY_CMDS:
        return f"Executable '{exe}' not in READ_ONLY allowlist"
    if exe == "uname":
        if len(args) > 1 or (args and args[0] not in {"-a", "-m", "-r", "-s", "-p"}):
            return "Arguments for 'uname' not allowlisted"
    elif exe == "sw_vers":
        if len(args) > 1 or (args and args[0] not in {"-productName", "-productVersion", "-buildVersion"}):
            return "Arguments for 'sw_vers' not allowlisted"
    elif exe in ("uptime", "vm_stat"):
        if args:
            return f"Arguments for '{exe}' are not permitted"
    elif exe == "sysctl":
        if len(args) != 2 or args[0] != "-n" or not _SYSCTL_KEY_RE.match(args[1]):
            return "Arguments for 'sysctl' must be ['-n', '<key>']"
    elif exe == "df":
        if not args or len(args) > 2 or not all(a in {"-P", "-k", "-h", "/"} for a in args):
            return "Arguments for 'df' not allowlisted"
    elif exe == "pmset":
        if not args or args[0] != "-g" or len(args) > 2:
            return "Arguments for 'pmset' must start with '-g'"
        if len(args) == 2 and args[1] not in {"batt", "ps", "thermlog", "assertions", "sysload", "sched", "ups"}:
            return "Subcommand for 'pmset -g' not allowlisted"
    elif exe == "scutil":
        if len(args) != 1 or args[0] not in {"--dns", "--nwi", "--proxy"}:
            return "Arguments for 'scutil' not allowlisted"
    elif exe == "ifconfig":
        if len(args) > 1 or (args and args[0] != "-l" and not _IFACE_RE.match(args[0])):
            return "Arguments for 'ifconfig' not allowlisted"
    elif exe == "netstat":
        if len(args) != 1 or args[0] not in {"-ibn", "-anv"}:
            return "Arguments for 'netstat' not allowlisted"
    elif exe == "launchctl":
        if args != ["list"]:
            return "Arguments for 'launchctl' must be ['list']"
    return None


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _validate_path_safety(path: str, expect_dir: bool) -> Optional[str]:
    """Verify path exists, is not a symlink, matches current UID, and is not group/world writable (0o022)."""
    try:
        st = os.lstat(path)
    except OSError as exc:
        return f"Missing or inaccessible path: {exc}"
    if stat.S_ISLNK(st.st_mode):
        return f"Symlink rejected: {path}"
    if expect_dir and not stat.S_ISDIR(st.st_mode):
        return f"Expected directory: {path}"
    if not expect_dir and not stat.S_ISREG(st.st_mode):
        return f"Expected regular file: {path}"
    uid = os.getuid()
    if st.st_uid != uid:
        return f"Untrusted owner uid={st.st_uid} (expected {uid}): {path}"
    if (st.st_mode & 0o022) != 0:
        return f"Unsafe group/world-writable permissions ({oct(stat.S_IMODE(st.st_mode))}): {path}"
    return None


def _validate_plugin_dir(pdir: str, dirname: str, verify: bool) -> Dict[str, Any]:
    """Validate one plugin directory and its manifest.json without executing code."""
    entry: Dict[str, Any] = {
        "id": dirname,
        "path": pdir,
        "valid": False,
        "verified": False,
        "errors": [],
        "manifest": None,
        "script_path": None,
        "sha256": None,
    }

    if not _PLUGIN_ID_RE.match(dirname):
        entry["errors"].append(f"Invalid plugin id '{dirname}'")
        return entry

    dir_err = _validate_path_safety(pdir, expect_dir=True)
    if dir_err:
        entry["errors"].append(dir_err)
        return entry

    mpath = os.path.join(pdir, "manifest.json")
    m_err = _validate_path_safety(mpath, expect_dir=False)
    if m_err:
        entry["errors"].append(m_err)
        return entry

    try:
        mfd = os.open(mpath, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError as exc:
        entry["errors"].append(f"Cannot open manifest.json safely: {exc}")
        return entry
    try:
        with os.fdopen(mfd, "r", encoding="utf-8") as f:
            manifest = json.load(f)
    except Exception as exc:
        entry["errors"].append(f"Invalid manifest.json: {exc}")
        return entry

    if not isinstance(manifest, dict):
        entry["errors"].append("manifest.json must be a JSON object")
        return entry

    if manifest.get("id") != dirname:
        entry["errors"].append(f"manifest.id '{manifest.get('id')}' must match directory '{dirname}'")
        return entry

    scope = str(manifest.get("permission_scope") or "").strip().upper()
    if scope != "READ_ONLY":
        entry["errors"].append(f"Unsupported permission_scope '{scope}' (only READ_ONLY permitted)")
        return entry

    kind = str(manifest.get("kind") or "").strip().lower()
    if kind not in ("declarative", "script"):
        entry["errors"].append(f"Invalid plugin kind '{kind}' (expected declarative or script)")
        return entry

    if not manifest.get("name") or not manifest.get("version"):
        entry["errors"].append("manifest.json requires 'name' and 'version'")
        return entry

    if kind == "declarative":
        probes = manifest.get("probes")
        if not isinstance(probes, list) or not probes:
            entry["errors"].append("Declarative plugin requires non-empty 'probes' list")
            return entry
        entry["verified"] = True
    else:
        ep = manifest.get("entrypoint")
        if not isinstance(ep, str) or not ep or ep.startswith("/") or "\\" in ep:
            entry["errors"].append("Script plugin requires relative 'entrypoint' inside plugin directory")
            return entry
        ep_parts = [part for part in ep.split("/") if part not in ("", ".")]
        if not ep_parts or ".." in ep_parts:
            entry["errors"].append("Script plugin requires relative 'entrypoint' inside plugin directory")
            return entry
        pdir_real = os.path.realpath(pdir)
        cur_dir = pdir
        for sub in ep_parts[:-1]:
            cur_dir = os.path.join(cur_dir, sub)
            sub_err = _validate_path_safety(cur_dir, expect_dir=True)
            if sub_err:
                entry["errors"].append(sub_err)
                return entry
        cand = os.path.join(cur_dir, ep_parts[-1])
        s_err = _validate_path_safety(cand, expect_dir=False)
        if s_err:
            entry["errors"].append(s_err)
            return entry
        cand_real = os.path.realpath(cand)
        if not cand_real.startswith(pdir_real + os.sep):
            entry["errors"].append("Script entrypoint escapes plugin directory via realpath")
            return entry
        try:
            sfd = os.open(cand_real, os.O_RDONLY | os.O_NOFOLLOW)
        except OSError as exc:
            entry["errors"].append(f"Cannot open script safely: {exc}")
            return entry
        try:
            st_s, actual_sha = _sha256_fd(sfd)
        finally:
            os.close(sfd)
        entry["script_path"] = cand_real
        entry["sha256"] = actual_sha
        entry["st_ino"] = int(st_s.st_ino)
        entry["st_size"] = int(st_s.st_size)
        expected_sha = manifest.get("sha256")
        if expected_sha is not None:
            if str(expected_sha).lower() != actual_sha.lower():
                entry["errors"].append("SHA-256 mismatch against manifest.sha256")
                return entry
            entry["verified"] = True
        elif verify:
            entry["errors"].append("Verification requested (--verify-plugins) but manifest.sha256 is missing")
            return entry
        else:
            entry["verified"] = False

    entry["valid"] = True
    entry["manifest"] = manifest
    return entry


def list_plugins(
    ro_conn: Optional[sqlite3.Connection] = None,
    verify: bool = False,
) -> Dict[str, Any]:
    """Discover and validate plugins under ~/.local/share/sys-optimizer/plugins/ without creating directories."""
    _ = ro_conn  # Reserved for future read-only trust metadata lookup
    now = int(time.time())
    if not os.path.exists(PLUGINS_DIR):
        return {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
            "epoch": now,
            "plugins_dir": PLUGINS_DIR,
            "exists": False,
            "dir_safe": True,
            "valid_count": 0,
            "rejected_count": 0,
            "plugins": [],
        }

    root_err = _validate_path_safety(PLUGINS_DIR, expect_dir=True)
    if root_err:
        return {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
            "epoch": now,
            "plugins_dir": PLUGINS_DIR,
            "exists": True,
            "dir_safe": False,
            "security_error": root_err,
            "valid_count": 0,
            "rejected_count": 0,
            "plugins": [],
        }

    plugins: List[Dict[str, Any]] = []
    try:
        entries = sorted(os.scandir(PLUGINS_DIR), key=lambda e: e.name)
    except OSError as exc:
        return {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
            "epoch": now,
            "plugins_dir": PLUGINS_DIR,
            "exists": True,
            "dir_safe": False,
            "security_error": str(exc),
            "valid_count": 0,
            "rejected_count": 0,
            "plugins": [],
        }

    for ent in entries:
        if ent.name.startswith("."):
            continue
        plugins.append(_validate_plugin_dir(ent.path, ent.name, verify=verify))

    return {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
        "epoch": now,
        "plugins_dir": PLUGINS_DIR,
        "exists": True,
        "dir_safe": True,
        "valid_count": sum(1 for p in plugins if p["valid"]),
        "rejected_count": sum(1 for p in plugins if not p["valid"]),
        "plugins": plugins,
    }


def _is_stat_path_blocked(real_p: str) -> bool:
    """Return True if real_p is inside TCC-restricted or SSH directories."""
    blocked_roots = [
        os.path.realpath(os.path.join(HOME, "Library", d))
        for d in ("Mail", "Messages", "Safari", "Cookies", "HomeKit")
    ]
    blocked_roots.append(os.path.realpath("/Library/Application Support/com.apple.TCC"))
    blocked_roots.append(os.path.realpath(os.path.join(HOME, ".ssh")))
    return any(real_p == b or real_p.startswith(b + os.sep) for b in blocked_roots)


def _run_declarative_probes(probes: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Execute allowlisted declarative READ_ONLY probes safely."""
    results: List[Dict[str, Any]] = []
    for probe in probes[:16]:
        if not isinstance(probe, dict):
            results.append({"ok": False, "error": "Invalid probe entry"})
            continue
        ptype = str(probe.get("type") or "").strip().lower()
        if ptype == "stat_path":
            raw_p = os.path.expanduser(str(probe.get("path") or ""))
            real_p = os.path.realpath(raw_p) if raw_p else ""
            if not raw_p or _is_stat_path_blocked(real_p):
                results.append({"type": ptype, "ok": False, "error": "Path missing or TCC-restricted"})
                continue
            try:
                st = os.lstat(raw_p)
                results.append(
                    {
                        "type": ptype,
                        "ok": True,
                        "path": raw_p,
                        "exists": True,
                        "size": int(st.st_size),
                        "mtime": int(st.st_mtime),
                    }
                )
            except OSError:
                results.append({"type": ptype, "ok": True, "path": raw_p, "exists": False})
        elif ptype == "read_only_cmd":
            cmd = probe.get("cmd")
            if not isinstance(cmd, list) or not cmd or not all(isinstance(x, str) for x in cmd):
                results.append({"type": ptype, "ok": False, "error": "cmd must be list of strings"})
                continue
            cmd_err = _validate_readonly_cmd(cmd)
            if cmd_err:
                results.append({"type": ptype, "ok": False, "error": cmd_err})
                continue
            exe = os.path.basename(cmd[0])
            rc, out, err = run_cmd([exe] + cmd[1:], timeout=_SCRIPT_TIMEOUT_SEC)
            clipped = (out or "")[:_MAX_STDOUT_BYTES]
            results.append(
                {
                    "type": ptype,
                    "ok": rc == 0,
                    "rc": rc,
                    "stdout": clipped,
                    "stderr": (err or "")[:1024],
                }
            )
        else:
            results.append({"type": ptype, "ok": False, "error": f"Unsupported declarative probe type '{ptype}'"})
    return results


def _kill_proc_group(proc: subprocess.Popen) -> None:
    """Terminate the entire isolated process group safely."""
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except OSError:
        try:
            proc.kill()
        except OSError:
            pass


def _reverify_script_before_exec(p: Dict[str, Any]) -> Optional[str]:
    """Re-verify script inode, size, ownership, permissions, and SHA-256 via O_NOFOLLOW."""
    script_path = p.get("script_path")
    if not script_path:
        return "Missing script_path"
    s_err = _validate_path_safety(script_path, expect_dir=False)
    if s_err:
        return s_err
    try:
        fd = os.open(script_path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError as exc:
        return f"Cannot open script safely: {exc}"
    try:
        st, actual_sha = _sha256_fd(fd)
    finally:
        os.close(fd)
    if int(st.st_ino) != p.get("st_ino") or int(st.st_size) != p.get("st_size"):
        return "Script inode/size changed since validation (TOCTOU rejected)"
    if actual_sha != p.get("sha256"):
        return "Script SHA-256 changed since validation (TOCTOU rejected)"
    return None


def _run_isolated_script(script_path: str, cwd: str) -> Dict[str, Any]:
    """Execute script plugin via `env -i python3 -B -s -I` with 3.0s timeout, pgid kill, and 64 KiB stdout cap."""
    t0 = time.monotonic()
    cmd = [
        "/usr/bin/env",
        "-i",
        "PATH=/usr/bin:/bin",
        sys.executable,
        "-B",
        "-s",
        "-I",
        script_path,
    ]
    proc = subprocess.Popen(
        cmd,
        cwd=cwd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        close_fds=True,
        start_new_session=True,
    )
    out_buf = bytearray()
    err_buf = bytearray()
    truncated = False
    timed_out = False
    deadline = t0 + _SCRIPT_TIMEOUT_SEC

    sel = selectors.DefaultSelector()
    assert proc.stdout is not None and proc.stderr is not None
    sel.register(proc.stdout, selectors.EVENT_READ, "stdout")
    sel.register(proc.stderr, selectors.EVENT_READ, "stderr")

    try:
        while sel.get_map():
            rem = deadline - time.monotonic()
            if rem <= 0:
                timed_out = True
                _kill_proc_group(proc)
                break
            events = sel.select(timeout=rem)
            if not events:
                timed_out = True
                _kill_proc_group(proc)
                break
            for key, _ in events:
                chunk = os.read(key.fd, 8192)
                if not chunk:
                    sel.unregister(key.fileobj)
                    continue
                if key.data == "stdout":
                    room = _MAX_STDOUT_BYTES - len(out_buf)
                    if room > 0:
                        out_buf.extend(chunk[:room])
                    if len(chunk) > room:
                        truncated = True
                        _kill_proc_group(proc)
                        break
                else:
                    if len(err_buf) < 4096:
                        err_buf.extend(chunk[: 4096 - len(err_buf)])
            if truncated or timed_out:
                break
        rc = proc.wait(timeout=1.0)
    except Exception:
        try:
            _kill_proc_group(proc)
            proc.wait(timeout=1.0)
        except Exception:
            pass
        rc = -1
    finally:
        sel.close()
        for pipe in (proc.stdout, proc.stderr):
            try:
                pipe.close()
            except Exception:
                pass

    dur_ms = round((time.monotonic() - t0) * 1000.0, 2)
    out_text = out_buf.decode("utf-8", errors="replace").strip()
    err_text = err_buf.decode("utf-8", errors="replace").strip()

    parsed_json: Optional[Any] = None
    if out_text and not truncated:
        try:
            parsed_json = json.loads(out_text)
        except ValueError:
            parsed_json = None

    if timed_out:
        status = "timeout"
        ok = False
    elif truncated:
        status = "output_limit_exceeded"
        ok = False
    elif rc != 0:
        status = "error"
        ok = False
    else:
        status = "ok"
        ok = True

    return {
        "ok": ok,
        "status": status,
        "rc": rc,
        "duration_ms": dur_ms,
        "truncated": truncated,
        "data": parsed_json if parsed_json is not None else out_text,
        "stderr": err_text,
    }


def run_plugins(
    ro_conn: Optional[sqlite3.Connection] = None,
    plugin_id: Optional[str] = None,
    verify: bool = False,
) -> Dict[str, Any]:
    """Run validated READ_ONLY plugins with strict timeout, output cap, and exception isolation."""
    inventory = list_plugins(ro_conn=ro_conn, verify=verify)
    results: List[Dict[str, Any]] = []

    if not inventory["exists"] or not inventory["dir_safe"]:
        return {
            "timestamp": inventory["timestamp"],
            "epoch": inventory["epoch"],
            "plugins_dir": PLUGINS_DIR,
            "dir_safe": inventory["dir_safe"],
            "security_error": inventory.get("security_error"),
            "executed_count": 0,
            "results": results,
        }

    candidates = inventory["plugins"]
    if plugin_id:
        candidates = [p for p in candidates if p["id"] == plugin_id]
        if not candidates:
            return {
                "timestamp": inventory["timestamp"],
                "epoch": inventory["epoch"],
                "plugins_dir": PLUGINS_DIR,
                "dir_safe": True,
                "error": f"Plugin '{plugin_id}' not found",
                "executed_count": 0,
                "results": [],
            }

    for p in candidates:
        if not p["valid"]:
            results.append(
                {
                    "id": p["id"],
                    "ok": False,
                    "status": "rejected",
                    "errors": p["errors"],
                    "data": None,
                }
            )
            continue

        manifest = p["manifest"]
        try:
            if manifest["kind"] == "declarative":
                t0 = time.monotonic()
                probe_res = _run_declarative_probes(manifest["probes"])
                dur_ms = round((time.monotonic() - t0) * 1000.0, 2)
                ok = all(item.get("ok", False) for item in probe_res)
                results.append(
                    {
                        "id": p["id"],
                        "name": manifest["name"],
                        "version": manifest["version"],
                        "kind": "declarative",
                        "permission_scope": "READ_ONLY",
                        "ok": ok,
                        "status": "ok" if ok else "partial",
                        "duration_ms": dur_ms,
                        "data": probe_res,
                    }
                )
            else:
                if verify and not p.get("verified"):
                    results.append(
                        {
                            "id": p["id"],
                            "ok": False,
                            "status": "rejected",
                            "errors": ["Verification requested (--verify-plugins) but script plugin is unverified"],
                            "data": None,
                        }
                    )
                    continue
                toctou_err = _reverify_script_before_exec(p)
                if toctou_err:
                    results.append(
                        {
                            "id": p["id"],
                            "ok": False,
                            "status": "rejected",
                            "errors": [toctou_err],
                            "data": None,
                        }
                    )
                    continue
                exec_res = _run_isolated_script(p["script_path"], cwd=os.path.realpath(p["path"]))
                results.append(
                    {
                        "id": p["id"],
                        "name": manifest["name"],
                        "version": manifest["version"],
                        "kind": "script",
                        "permission_scope": "READ_ONLY",
                        **exec_res,
                    }
                )
        except Exception as exc:
            # Exception isolation: a faulty plugin must NEVER crash ORBIT
            results.append(
                {
                    "id": p["id"],
                    "ok": False,
                    "status": "isolated_exception",
                    "error": str(exc),
                    "data": None,
                }
            )

    return {
        "timestamp": inventory["timestamp"],
        "epoch": inventory["epoch"],
        "plugins_dir": PLUGINS_DIR,
        "dir_safe": True,
        "executed_count": len(results),
        "ok_count": sum(1 for r in results if r.get("ok")),
        "failed_count": sum(1 for r in results if not r.get("ok")),
        "results": results,
    }
