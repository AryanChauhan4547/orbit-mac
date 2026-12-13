"""Read-only macOS application inventory, Mach-O architecture parser, and Rosetta 2 compatibility audit."""

import json
import os
import platform
import plistlib
import sqlite3
import struct
import time
from typing import Any, Dict, List, Optional, Tuple

from sys_optimizer.core import HOME, get_cached, run_cmd

_APP_ROOTS = (
    "/Applications",
    os.path.join(HOME, "Applications"),
    "/System/Applications",
)

_CPU_ARCH_NAMES = {
    0x0100000C: "arm64",
    0x0200000C: "arm64_32",
    0x01000007: "x86_64",
    0x00000007: "i386",
    0x0000000C: "arm",
    0x00000012: "ppc",
    0x01000012: "ppc64",
}

_FAT_MAGIC = 0xCAFEBABE
_FAT_MAGIC_64 = 0xCAFEBABF
_MH_MAGIC_64 = 0xFEEDFACF
_MH_CIGAM_64 = 0xCFFAEDFE
_MH_MAGIC = 0xFEEDFACE
_MH_CIGAM = 0xCEFAEDFE


def _decode_arch(cputype: int, cpusubtype: int) -> str:
    base = _CPU_ARCH_NAMES.get(cputype, f"unknown_0x{cputype:x}")
    if cputype == 0x0100000C and (cpusubtype & 0x00FFFFFF) in (2, 12):
        return "arm64e"
    return base


def _parse_macho_archs(binary_path: str) -> List[str]:
    """Parse Mach-O thin or FAT universal binary headers cleanly in pure Python."""
    if not binary_path or not os.path.isfile(binary_path):
        return []
    try:
        with open(binary_path, "rb") as f:
            hdr = f.read(1024)
    except OSError:
        return []
    if len(hdr) < 12:
        return []

    magic_be = struct.unpack(">I", hdr[:4])[0]
    magic_le = struct.unpack("<I", hdr[:4])[0]
    archs: List[str] = []

    if magic_be in (_FAT_MAGIC, _FAT_MAGIC_64):
        nfat = struct.unpack(">I", hdr[4:8])[0]
        # Reject Java .class (same 0xcafebabe magic, large constant pool count)
        if nfat == 0 or nfat > 20:
            return []
        stride = 20 if magic_be == _FAT_MAGIC else 32
        needed = 8 + nfat * stride
        if len(hdr) < needed:
            try:
                with open(binary_path, "rb") as f:
                    hdr = f.read(needed)
            except OSError:
                return []
        if len(hdr) < needed:
            return []
        for idx in range(nfat):
            off = 8 + idx * stride
            cputype, cpusubtype = struct.unpack(">II", hdr[off : off + 8])
            arch = _decode_arch(cputype, cpusubtype)
            if arch not in archs:
                archs.append(arch)
        return archs

    if magic_le in (_MH_MAGIC_64, _MH_MAGIC):
        cputype, cpusubtype = struct.unpack("<II", hdr[4:12])
        return [_decode_arch(cputype, cpusubtype)]

    if magic_be in (_MH_MAGIC_64, _MH_MAGIC):
        cputype, cpusubtype = struct.unpack(">II", hdr[4:12])
        return [_decode_arch(cputype, cpusubtype)]

    return []


def _scan_app_bundles() -> List[Dict[str, Any]]:
    """Walk /Applications, ~/Applications, and /System/Applications at depth < 2."""
    bundles: List[Dict[str, Any]] = []
    seen_real: set = set()

    for root_dir in _APP_ROOTS:
        if not os.path.isdir(root_dir):
            continue
        root_depth = root_dir.rstrip(os.sep).count(os.sep)
        for cur_root, dirs, files in os.walk(root_dir):
            cur_depth = cur_root.rstrip(os.sep).count(os.sep) - root_depth
            app_names = [d for d in dirs if d.endswith(".app")] + [
                fn for fn in files if fn.endswith(".app")
            ]
            # Never walk inside .app bundles and enforce depth < 2 (depth 0 + depth 1 subdirs)
            if cur_depth >= 1:
                dirs[:] = []
            else:
                dirs[:] = [d for d in dirs if not d.endswith(".app")]

            for name in sorted(app_names):
                bpath = os.path.join(cur_root, name)
                is_sym = os.path.islink(bpath)
                real_p = os.path.realpath(bpath)
                if real_p in seen_real:
                    continue
                seen_real.add(real_p)
                bundles.append(
                    {
                        "path": bpath,
                        "realpath": real_p,
                        "source_root": root_dir,
                        "bundle_name": name,
                        "is_symlink": is_sym,
                    }
                )
    return bundles


def _read_bundle_info(bundle: Dict[str, Any]) -> Dict[str, Any]:
    """Read Info.plist metadata and executable Mach-O architectures."""
    real_p = bundle["realpath"]
    plist_path = os.path.join(real_p, "Contents", "Info.plist")
    info: Dict[str, Any] = {}
    if os.path.isfile(plist_path):
        try:
            with open(plist_path, "rb") as f:
                loaded = plistlib.load(f)
                if isinstance(loaded, dict):
                    info = loaded
        except Exception:
            info = {}

    display_name = (
        info.get("CFBundleDisplayName")
        or info.get("CFBundleName")
        or bundle["bundle_name"][:-4]
    )
    bundle_id = str(info.get("CFBundleIdentifier") or "")
    short_ver = str(info.get("CFBundleShortVersionString") or "")
    build_ver = str(info.get("CFBundleVersion") or "")
    min_macos = str(info.get("LSMinimumSystemVersion") or "")
    exe_name = str(info.get("CFBundleExecutable") or "")

    exe_path = ""
    if exe_name:
        candidate = os.path.join(real_p, "Contents", "MacOS", exe_name)
        if os.path.isfile(candidate):
            exe_path = candidate

    archs = _parse_macho_archs(exe_path)
    has_arm64 = any(a.startswith("arm64") for a in archs)
    has_x86_64 = "x86_64" in archs
    has_legacy = any(a in ("i386", "ppc", "ppc64", "arm") for a in archs)

    if has_arm64 and has_x86_64:
        compat_class = "universal"
    elif has_arm64:
        compat_class = "apple_silicon_native"
    elif has_x86_64:
        compat_class = "rosetta_only"
    elif has_legacy:
        compat_class = "legacy_unsupported"
    else:
        compat_class = "unknown"

    return {
        "name": str(display_name),
        "bundle_name": bundle["bundle_name"],
        "path": bundle["path"],
        "realpath": real_p,
        "source_root": bundle["source_root"],
        "is_symlink": bundle["is_symlink"],
        "bundle_id": bundle_id,
        "version": short_ver or build_ver,
        "build_version": build_ver,
        "min_macos": min_macos,
        "executable": exe_name,
        "archs": archs,
        "compat_class": compat_class,
        "rosetta_only": compat_class == "rosetta_only",
        "universal": compat_class == "universal",
        "apple_silicon_native": compat_class == "apple_silicon_native",
        "last_used": None,
        "obtained_from": None,
        "signed_by": None,
    }


def _collect_mdls_last_used(
    paths: List[str],
    ro_conn: Optional[sqlite3.Connection] = None,
) -> Dict[str, Optional[str]]:
    """Query kMDItemLastUsedDate via batched `mdls -plist -`, cached 1800s in kv_cache."""
    now = int(time.time())
    if ro_conn is not None:
        cached = get_cached(ro_conn, "apps_last_used_v3", now=now, max_age_override=1800)
        if isinstance(cached, dict):
            return cached

    if not paths:
        return {}

    result: Dict[str, Optional[str]] = {}
    chunk_size = 150
    for idx in range(0, len(paths), chunk_size):
        chunk = paths[idx : idx + chunk_size]
        rc, out, _ = run_cmd(
            ["mdls", "-plist", "-", "-name", "kMDItemLastUsedDate"] + chunk,
            timeout=5.0,
            text=False,
        )
        if rc != 0 or not out:
            continue
        try:
            items = plistlib.loads(out)
        except Exception:
            continue
        if not isinstance(items, list):
            continue
        for p, entry in zip(chunk, items):
            val = entry.get("kMDItemLastUsedDate") if isinstance(entry, dict) else None
            if hasattr(val, "strftime"):
                result[p] = val.strftime("%Y-%m-%dT%H:%M:%SZ")
            elif val is not None:
                result[p] = str(val)
            else:
                result[p] = None
    return result


def _collect_rosetta_status() -> Dict[str, Any]:
    """Check Rosetta 2 binaries, daemon, and sysctl without ever invoking `arch -x86_64`."""
    rosetta_dir = "/usr/libexec/rosetta"
    oahd_bin = os.path.join(rosetta_dir, "oahd")
    runtime_bin = os.path.join(rosetta_dir, "runtime")
    translate_bin = os.path.join(rosetta_dir, "translate_tool")

    rc_pt, out_pt, _ = run_cmd(["sysctl", "-n", "sysctl.proc_translated"], timeout=2.0)
    proc_translated = int(out_pt.strip()) if rc_pt == 0 and out_pt.strip().isdigit() else None

    rc_oahd, out_oahd, _ = run_cmd(["pgrep", "-x", "oahd"], timeout=2.0)
    oahd_pids = [int(x) for x in (out_oahd or "").splitlines() if x.strip().isdigit()] if rc_oahd == 0 else []

    rc_pkg, _, _ = run_cmd(["pkgutil", "--pkg-info", "com.apple.pkg.RosettaUpdateAuto"], timeout=2.0)

    return {
        "host_arch": platform.machine(),
        "rosetta_binaries_present": os.path.isdir(rosetta_dir) and os.path.isfile(oahd_bin),
        "oahd_binary_exists": os.path.isfile(oahd_bin),
        "runtime_binary_exists": os.path.isfile(runtime_bin),
        "translate_tool_exists": os.path.isfile(translate_bin),
        "rosetta_linux_exists": os.path.exists("/Library/Apple/usr/libexec/oah/RosettaLinux"),
        "rosetta_pkg_registered": rc_pkg == 0,
        "oahd_running": len(oahd_pids) > 0,
        "oahd_pids": oahd_pids,
        "current_proc_translated": proc_translated,
        "safe_probe_note": "Verified without invoking arch -x86_64",
    }


def _collect_sp_applications(
    ro_conn: Optional[sqlite3.Connection] = None,
) -> Tuple[Dict[str, Dict[str, Any]], bool]:
    """Run `system_profiler SPApplicationsDataType -json` strictly when deep=True (3600s cache)."""
    now = int(time.time())
    if ro_conn is not None:
        cached = get_cached(ro_conn, "sp_applications_v3", now=now, max_age_override=3600)
        if isinstance(cached, dict):
            return cached, True

    rc, out, _ = run_cmd(["system_profiler", "SPApplicationsDataType", "-json"], timeout=12.0)
    if rc != 0 or not out:
        return {}, False
    try:
        raw = json.loads(out)
    except ValueError:
        return {}, False

    by_path: Dict[str, Dict[str, Any]] = {}
    for item in raw.get("SPApplicationsDataType", []):
        p = item.get("path")
        if not p:
            continue
        by_path[os.path.realpath(p)] = {
            "obtained_from": item.get("obtained_from"),
            "signed_by": item.get("signed_by"),
            "lastModified": item.get("lastModified"),
            "arch_kind": item.get("arch_kind"),
        }
    return by_path, False


def collect_applications(
    ro_conn: Optional[sqlite3.Connection] = None,
    deep: bool = False,
) -> Dict[str, Any]:
    """Inventory macOS .app bundles with Info.plist, Mach-O architectures, Spotlight LastUsedDate, and optional deep provenance."""
    now = int(time.time())
    bundles = _scan_app_bundles()
    apps = [_read_bundle_info(b) for b in bundles]

    last_used_map = _collect_mdls_last_used([a["path"] for a in apps], ro_conn=ro_conn)
    for app in apps:
        app["last_used"] = last_used_map.get(app["path"])

    sp_used_cache = False
    if deep:
        sp_map, sp_used_cache = _collect_sp_applications(ro_conn=ro_conn)
        for app in apps:
            extra = sp_map.get(app["realpath"])
            if extra:
                app["obtained_from"] = extra.get("obtained_from")
                app["signed_by"] = extra.get("signed_by")
                app["last_modified"] = extra.get("lastModified")

    by_source: Dict[str, int] = {}
    by_compat: Dict[str, int] = {
        "apple_silicon_native": 0,
        "universal": 0,
        "rosetta_only": 0,
        "legacy_unsupported": 0,
        "unknown": 0,
    }
    for app in apps:
        src = app["source_root"]
        by_source[src] = by_source.get(src, 0) + 1
        cc = app["compat_class"]
        by_compat[cc] = by_compat.get(cc, 0) + 1

    apps.sort(key=lambda a: (0 if a["rosetta_only"] else 1, a["name"].lower()))
    rosetta = _collect_rosetta_status()
    return {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
        "epoch": now,
        "deep": deep,
        "sp_applications_cached": sp_used_cache if deep else None,
        "total_apps": len(apps),
        "by_source_root": by_source,
        "compat_counts": by_compat,
        "rosetta": rosetta,
        "apps": apps,
    }


def collect_compatibility(
    ro_conn: Optional[sqlite3.Connection] = None,
    deep: bool = False,
) -> Dict[str, Any]:
    """Summarize Apple Silicon native vs Universal vs Rosetta-only compatibility posture."""
    inv = collect_applications(ro_conn=ro_conn, deep=deep)
    apps = inv["apps"]
    counts = inv["compat_counts"]
    rosetta_only_apps = [a for a in apps if a["compat_class"] == "rosetta_only"]
    legacy_apps = [a for a in apps if a["compat_class"] == "legacy_unsupported"]
    universal_apps = [a for a in apps if a["compat_class"] == "universal"]

    total_classified = max(
        1,
        counts["apple_silicon_native"] + counts["universal"] + counts["rosetta_only"] + counts["legacy_unsupported"],
    )
    native_or_univ = counts["apple_silicon_native"] + counts["universal"]
    native_pct = round((native_or_univ * 100.0) / total_classified, 1)

    return {
        "timestamp": inv["timestamp"],
        "epoch": inv["epoch"],
        "deep": deep,
        "host_arch": inv["rosetta"]["host_arch"],
        "rosetta": inv["rosetta"],
        "total_apps": inv["total_apps"],
        "compat_counts": counts,
        "apple_silicon_ready_pct": native_pct,
        "rosetta_only_count": len(rosetta_only_apps),
        "rosetta_only_apps": rosetta_only_apps,
        "legacy_unsupported_count": len(legacy_apps),
        "legacy_unsupported_apps": legacy_apps,
        "universal_sample": [a["name"] for a in universal_apps[:15]],
    }
