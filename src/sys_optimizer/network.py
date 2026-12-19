"""Read-only network interface, routing, DNS, proxy, Wi-Fi TCC-safe summary, and flow telemetry."""

import json
import os
import re
import shutil
import sqlite3
import time
from typing import Any, Dict, List, Optional, Tuple

from sys_optimizer.core import format_bytes, get_cached, run_cmd, set_cached

_NO_CAPTURE_POLICY = "disabled (zero packet capture policy)"
# Earlier rows could silently turn missing netstat output into zero. Keep
# them intact for historical/contextual data, not as measured rate baselines.
COUNTER_SOURCE = "passive_v4_measured_counters"
PARTIAL_PROBE_KEY = "orbit_network_partial_observation_v1"
MAX_COUNTER_INTERVAL_SEC = 2 * 300  # allow one missed scheduled 5-minute observation


def observed_counter(value: Any) -> Optional[int]:
    """SQLite-compatible, actually observed nonnegative integer; zero is valid."""
    return value if type(value) is int and 0 <= value <= 2**63 - 1 else None


def _counter_token(token: str) -> Optional[int]:
    if not token.isascii() or not token.isdecimal():
        return None
    digits = token.lstrip("0") or "0"
    return observed_counter(int(digits)) if len(digits) <= 19 else None


def counter_delta(now: int, iface: Optional[str], current: Dict[str, Any],
                  prev: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Mean interface bytes/s over two measured observations, not link speed."""
    result = {"available": False, "iface": iface}
    if not iface:
        return dict(result, reason="default_route_unavailable")
    rx, tx = observed_counter(current.get("rx_bytes")), observed_counter(current.get("tx_bytes"))
    if rx is None or tx is None:
        return dict(result, reason="current_counters_unavailable")
    if not prev:
        return dict(result, reason="no_prior_sample")
    prx, ptx = observed_counter(prev.get("rx_bytes")), observed_counter(prev.get("tx_bytes"))
    then = observed_counter(prev.get("epoch"))
    if (prev.get("quality_source") != COUNTER_SOURCE or prev.get("iface") != iface or
            prx is None or ptx is None or then is None):
        return dict(result, reason="prior_unverified")
    if observed_counter(now) is None or now <= then:
        return dict(result, reason="invalid_interval")
    if now - then > MAX_COUNTER_INTERVAL_SEC:
        return dict(result, reason="prior_stale")
    if rx < prx or tx < ptx:
        return dict(result, reason="counter_reset")
    dt = now - then
    # Preserve small positive activity (e.g. one byte over ten minutes);
    # rounding at the measurement boundary would misrepresent it as idle.
    rxrate, txrate = (rx-prx)/dt, (tx-ptx)/dt
    return {"available": True, "iface": iface, "elapsed_seconds": dt,
            "rx_delta_bytes": rx-prx, "tx_delta_bytes": tx-ptx, "rate_unit": "bytes/second",
            "rx_bytes_per_second": rxrate, "tx_bytes_per_second": txrate,
            "rx_rate_bps": rxrate, "tx_rate_bps": txrate}



def _ro_query(conn: Optional[sqlite3.Connection], sql: str, params: Tuple[Any, ...] = ()) -> List[sqlite3.Row]:
    if conn is None:
        return []
    try:
        return conn.execute(sql, params).fetchall()
    except sqlite3.Error:
        return []


def _parse_netstat_ibn() -> Dict[str, Dict[str, Any]]:
    """Parse `<Link#N>` rows from `netstat -ibn` to avoid per-address duplicate totals."""
    rc, out, _ = run_cmd(["netstat", "-ibn"], timeout=3.0)
    if rc != 0 or not out:
        return {}
    stats: Dict[str, Dict[str, Any]] = {}
    header_seen = False
    for ln in out.splitlines():
        s = ln.strip()
        if not s:
            continue
        tokens = s.split()
        if tokens[0] == "Name":
            header_seen = (tokens[:4] == ["Name", "Mtu", "Network", "Address"]
                           and tokens[4:] == ["Ipkts", "Ierrs", "Ibytes", "Opkts", "Oerrs", "Obytes", "Coll"])
            continue
        # A link row may omit its address; a truncated/extended row may
        # not shift packet/error/byte columns into one another.
        if (not header_seen or len(tokens) not in (10, 11)
                or (len(tokens) == 10 and ":" in tokens[3])):
            continue
        network = tokens[2]
        if not network.startswith("<Link#"):
            continue
        iface = tokens[0].rstrip("*")
        if iface in stats:
            continue
        try:
            mtu = int(tokens[1]) if tokens[1].isdigit() else None
            # Trailing 7 cols are always: Ipkts Ierrs Ibytes Opkts Oerrs Obytes Coll
            tail = tokens[-7:]
            ipkts, ierrs, ibytes, opkts, oerrs, obytes, coll = [
                _counter_token(x) for x in tail
            ]
        except (ValueError, IndexError):
            continue
        mac = tokens[3] if len(tokens) >= 11 and ":" in tokens[3] else ""
        stats[iface] = {
            "iface": iface,
            "mtu": mtu,
            "link_id": network,
            "link_mac": mac,
            "rx_packets": ipkts,
            "rx_errors": ierrs,
            "rx_bytes": ibytes,
            "tx_packets": opkts,
            "tx_errors": oerrs,
            "tx_bytes": obytes,
            "collisions": coll,
        }
    return stats


def _parse_hardware_ports() -> Dict[str, Dict[str, str]]:
    """Map BSD interface name (e.g., en0) to hardware port name and burned-in MAC."""
    rc, out, _ = run_cmd(["networksetup", "-listallhardwareports"], timeout=3.0)
    if rc != 0 or not out:
        return {}
    ports: Dict[str, Dict[str, str]] = {}
    cur_port = ""
    cur_dev = ""
    cur_mac = ""

    def _flush() -> None:
        if cur_dev:
            ports[cur_dev] = {
                "hardware_port": cur_port,
                "hardware_mac": "" if cur_mac.upper() in ("", "(N/A)", "N/A") else cur_mac,
            }

    for ln in out.splitlines():
        s = ln.strip()
        if not s:
            _flush()
            cur_port = ""
            cur_dev = ""
            cur_mac = ""
            continue
        if s.startswith("Hardware Port:"):
            cur_port = s.split(":", 1)[1].strip()
        elif s.startswith("Device:"):
            cur_dev = s.split(":", 1)[1].strip()
        elif s.startswith("Ethernet Address:"):
            cur_mac = s.split(":", 1)[1].strip()
    _flush()
    return ports


def _parse_ifconfig() -> Dict[str, Dict[str, Any]]:
    """Parse `ifconfig` blocks for MTU, flags, constrained bit, active status, MAC, IPv4, IPv6."""
    rc, out, _ = run_cmd(["ifconfig"], timeout=3.0)
    if rc != 0 or not out:
        return {}
    ifaces: Dict[str, Dict[str, Any]] = {}
    cur: Optional[Dict[str, Any]] = None
    hdr_re = re.compile(r"^([A-Za-z0-9_]+):\s+flags=\d+<([^>]*)>\s+mtu\s+(\d+)(.*)$")
    for ln in out.splitlines():
        m = hdr_re.match(ln)
        if m:
            name = m.group(1)
            flags = [f.strip() for f in m.group(2).split(",") if f.strip()]
            mtu = int(m.group(3))
            trailing = m.group(4).strip().lower()
            cur = {
                "iface": name,
                "flags": flags,
                "is_up": "UP" in flags,
                "is_running": "RUNNING" in flags,
                "constrained": "constrained" in trailing,
                "mtu": mtu,
                "ether": "",
                "inet4": [],
                "inet6": [],
                "status": "unknown",
                "media": "",
            }
            ifaces[name] = cur
            continue
        if cur is None:
            continue
        s = ln.strip()
        if s.startswith("ether "):
            cur["ether"] = s.split()[1]
        elif s.startswith("inet "):
            parts = s.split()
            addr = parts[1] if len(parts) >= 2 else ""
            netmask = ""
            if "netmask" in parts:
                idx = parts.index("netmask")
                if idx + 1 < len(parts):
                    netmask = parts[idx + 1]
            cur["inet4"].append({"address": addr, "netmask": netmask})
        elif s.startswith("inet6 "):
            parts = s.split()
            addr = parts[1] if len(parts) >= 2 else ""
            cur["inet6"].append(
                {
                    "address": addr,
                    "temporary": "temporary" in parts,
                    "secured": "secured" in parts,
                    "deprecated": "deprecated" in parts,
                }
            )
        elif s.startswith("status:"):
            cur["status"] = s.split(":", 1)[1].strip()
        elif s.startswith("media:"):
            cur["media"] = s.split(":", 1)[1].strip()
    return ifaces


def _parse_default_route() -> Dict[str, Any]:
    """Parse `route -n get default` safely."""
    rc, out, err = run_cmd(["route", "-n", "get", "default"], timeout=3.0)
    if rc != 0 or not out:
        return {
            "available": False,
            "gateway": None,
            "interface": None,
            "mtu": None,
            "flags": [],
            "error": (err or "").strip() or "no_default_route",
        }
    info: Dict[str, Any] = {
        "available": True,
        "gateway": None,
        "interface": None,
        "mtu": None,
        "flags": [],
    }
    for ln in out.splitlines():
        s = ln.strip()
        if s.startswith("gateway:"):
            info["gateway"] = s.split(":", 1)[1].strip()
        elif s.startswith("interface:"):
            info["interface"] = s.split(":", 1)[1].strip()
        elif s.startswith("flags:"):
            raw = s.split(":", 1)[1].strip().strip("<>")
            info["flags"] = [x.strip() for x in raw.split(",") if x.strip()]
    # Last numeric line in route output holds recvpipe sendpipe ssthresh rtt rttvar hopcount mtu expire
    for ln in reversed(out.splitlines()):
        toks = ln.strip().split()
        if len(toks) == 8 and all(t.isdigit() for t in toks):
            info["mtu"] = int(toks[6])
            break
    return info


def _parse_scutil_dns() -> Dict[str, Any]:
    """Parse `scutil --dns` resolvers and active primary nameservers."""
    rc, out, _ = run_cmd(["scutil", "--dns"], timeout=3.0)
    if rc != 0 or not out:
        return {"available": False, "resolvers": [], "primary_nameservers": []}
    resolvers: List[Dict[str, Any]] = []
    cur: Optional[Dict[str, Any]] = None
    for ln in out.splitlines():
        s = ln.strip()
        if s.startswith("resolver #"):
            if cur is not None:
                resolvers.append(cur)
            cur = {
                "id": s.split("#", 1)[1].strip(),
                "domain": None,
                "nameservers": [],
                "if_index": None,
                "options": None,
                "reach": None,
                "flags": None,
            }
            continue
        if cur is None or " : " not in s:
            continue
        k, v = s.split(" : ", 1)
        ks = k.strip()
        vs = v.strip()
        if ks.startswith("nameserver["):
            cur["nameservers"].append(vs)
        elif ks == "domain":
            cur["domain"] = vs
        elif ks == "if_index":
            cur["if_index"] = vs
        elif ks == "options":
            cur["options"] = vs
        elif ks == "reach":
            cur["reach"] = vs
        elif ks == "flags":
            cur["flags"] = vs
    if cur is not None:
        resolvers.append(cur)

    primary_ns: List[str] = []
    seen_ns = set()
    for r in resolvers:
        if r.get("options") == "mdns":
            continue
        reach = r.get("reach") or ""
        if "Reachable" in reach or not r.get("domain"):
            for ns in r["nameservers"]:
                if ns not in seen_ns:
                    seen_ns.add(ns)
                    primary_ns.append(ns)
    return {
        "available": True,
        "resolver_count": len(resolvers),
        "mdns_resolvers": sum(1 for r in resolvers if r.get("options") == "mdns"),
        "primary_nameservers": primary_ns,
        "resolvers": [r for r in resolvers if r.get("options") != "mdns"][:8],
    }


def _parse_scutil_nwi() -> Dict[str, Any]:
    """Parse `scutil --nwi` primary IPv4/IPv6 reachability."""
    rc, out, _ = run_cmd(["scutil", "--nwi"], timeout=3.0)
    if rc != 0 or not out:
        return {"available": False, "ipv4": None, "ipv6": None, "interfaces": []}
    res: Dict[str, Any] = {"available": True, "ipv4": None, "ipv6": None, "interfaces": []}
    section: Optional[str] = None
    cur_entry: Optional[Dict[str, Any]] = None
    for ln in out.splitlines():
        s = ln.strip()
        if s.startswith("IPv4 network interface information"):
            section = "ipv4"
            cur_entry = None
        elif s.startswith("IPv6 network interface information"):
            section = "ipv6"
            cur_entry = None
        elif s.startswith("Network interfaces:"):
            res["interfaces"] = [x.strip() for x in s.split(":", 1)[1].split() if x.strip()]
            section = None
        elif section and " : " in s:
            lhs, rhs = s.split(" : ", 1)
            ls = lhs.strip()
            rs = rhs.strip()
            if ls == "flags" and cur_entry is None:
                # Could be "<iface> : flags : ..." -> handle split(":", 2)
                pass
            if ":" in s and not s.startswith(("address", "reach", "flags")) and ls != "REACH":
                parts = [p.strip() for p in s.split(":", 2)]
                if len(parts) == 3 and parts[1] == "flags":
                    cur_entry = {"interface": parts[0], "flags": parts[2], "address": None, "reach": None}
                    if res[section] is None:
                        res[section] = cur_entry
            elif cur_entry is not None:
                if ls == "address":
                    cur_entry["address"] = rs
                elif ls == "reach":
                    cur_entry["reach"] = rs
    return res


def _parse_scutil_proxy() -> Dict[str, Any]:
    """Parse `scutil --proxy` OpenStep dictionary."""
    rc, out, _ = run_cmd(["scutil", "--proxy"], timeout=3.0)
    if rc != 0 or not out:
        return {"available": False, "proxy_active": False, "settings": {}}
    settings: Dict[str, Any] = {}
    exceptions: List[str] = []
    in_exc = False
    for ln in out.splitlines():
        s = ln.strip()
        if s.startswith("ExceptionsList"):
            in_exc = True
            continue
        if in_exc:
            if s == "}":
                in_exc = False
                continue
            if " : " in s:
                exceptions.append(s.split(" : ", 1)[1].strip())
            continue
        if " : " in s:
            k, v = s.split(" : ", 1)
            ks = k.strip()
            vs = v.strip()
            if vs.startswith("<"):
                continue
            settings[ks] = int(vs) if vs.isdigit() else vs
    if exceptions:
        settings["ExceptionsList"] = exceptions
    proxy_active = any(
        settings.get(k) == 1
        for k in ("HTTPEnable", "HTTPSEnable", "SOCKSEnable", "ProxyAutoConfigEnable", "ProxyAutoDiscoveryEnable")
    )
    return {"available": True, "proxy_active": proxy_active, "settings": settings}


def _parse_ipconfig_summary(iface: str = "en0") -> Dict[str, Any]:
    """Parse `ipconfig getsummary <iface>`, explicitly marking `<redacted>` TCC fields."""
    rc, out, _ = run_cmd(["ipconfig", "getsummary", iface], timeout=3.0)
    if rc != 0 or not out:
        return {
            "interface": iface,
            "available": False,
            "link_status_active": False,
            "redacted_fields": [],
            "tcc_note": "Interface inactive or absent",
        }
    info: Dict[str, Any] = {
        "interface": iface,
        "available": True,
        "interface_type": None,
        "is_expensive": None,
        "link_status_active": None,
        "security": None,
        "connection_id": None,
        "ssid": None,
        "bssid": None,
        "network_id": None,
        "ipv4_addresses": [],
        "ipv4_router": None,
        "ipv4_subnet_mask": None,
        "dhcp_server_name": None,
        "dhcp_lease_start": None,
        "dhcp_lease_expiration": None,
        "ipv6_config_method": None,
        "redacted_fields": [],
    }
    in_ipv4 = False
    in_ipv6 = False
    in_subnet = False
    in_addrs = False
    for ln in out.splitlines():
        s = ln.strip()
        if s.startswith("IPv4 : <array>"):
            in_ipv4, in_ipv6 = True, False
            continue
        if s.startswith("IPv6 : <array>"):
            in_ipv4, in_ipv6 = False, True
            continue
        if s.startswith("InterfaceType :"):
            in_ipv4 = in_ipv6 = False
            info["interface_type"] = s.split(":", 1)[1].strip()
        elif s.startswith("IsExpensive :"):
            info["is_expensive"] = s.split(":", 1)[1].strip().upper() == "TRUE"
        elif s.startswith("LinkStatusActive :"):
            info["link_status_active"] = s.split(":", 1)[1].strip().upper() == "TRUE"
        elif s.startswith("Security :"):
            info["security"] = s.split(":", 1)[1].strip()
        elif s.startswith("ConnectionID :"):
            val = s.split(":", 1)[1].strip()
            info["connection_id"] = int(val) if val.isdigit() else val
        elif s.startswith("SSID :"):
            val = s.split(":", 1)[1].strip()
            info["ssid"] = val
            if val == "<redacted>":
                info["redacted_fields"].append("SSID")
        elif s.startswith("BSSID :"):
            val = s.split(":", 1)[1].strip()
            info["bssid"] = val
            if val == "<redacted>":
                info["redacted_fields"].append("BSSID")
        elif s.startswith("NetworkID :"):
            val = s.split(":", 1)[1].strip()
            info["network_id"] = val
            if val == "<redacted>":
                info["redacted_fields"].append("NetworkID")
        elif in_ipv4:
            if s.startswith("Addresses : <array>"):
                in_addrs = True
                continue
            if s.startswith("SubnetMasks : <array>"):
                in_subnet = True
                continue
            if s == "}":
                in_addrs = False
                in_subnet = False
                continue
            if in_addrs and " : " in s:
                info["ipv4_addresses"].append(s.split(" : ", 1)[1].strip())
            elif in_subnet and " : " in s and info["ipv4_subnet_mask"] is None:
                info["ipv4_subnet_mask"] = s.split(" : ", 1)[1].strip()
            elif s.startswith("Router :") and info["ipv4_router"] is None:
                info["ipv4_router"] = s.split(":", 1)[1].strip()
            elif s.startswith("LeaseStartTime :"):
                info["dhcp_lease_start"] = s.split(":", 1)[1].strip()
            elif s.startswith("LeaseExpirationTime :"):
                info["dhcp_lease_expiration"] = s.split(":", 1)[1].strip()
            elif s.startswith("sname ="):
                info["dhcp_server_name"] = s.split("=", 1)[1].strip()
        elif in_ipv6:
            if s.startswith("ConfigMethod :") and info["ipv6_config_method"] is None:
                info["ipv6_config_method"] = s.split(":", 1)[1].strip()

    if info["redacted_fields"]:
        info["tcc_note"] = (
            "macOS Location Services TCC redacts SSID/BSSID/NetworkID as '<redacted>' for non-location-entitled tools"
        )
    else:
        info["tcc_note"] = None
    return info


def _is_local_addr(addr: str) -> bool:
    return (
        addr.startswith("*.")
        or addr == "*"
        or addr.startswith("127.0.0.1.")
        or addr.startswith("::1.")
        or addr.startswith("[::1].")
        or addr.startswith("fe80:")
    )


def _collect_flows() -> Dict[str, Any]:
    """Summarize TCP/UDP socket states, per-process byte counters, and external flows."""
    tcp_states: Dict[str, int] = {}
    udp_count = udp_bound = 0
    flows: List[Dict[str, Any]] = []
    by_proc: Dict[Tuple[str, Optional[int]], Dict[str, Any]] = {}
    seen: Dict[str, bool] = {}
    known_states = {"CLOSED", "LISTEN", "SYN_SENT", "SYN_RCVD", "SYN_RECEIVED",
                    "ESTABLISHED", "CLOSE_WAIT", "FIN_WAIT_1", "FIN_WAIT_2",
                    "FIN_WAIT1", "FIN_WAIT2", "CLOSING", "LAST_ACK", "TIME_WAIT"}

    for family in ("tcp", "udp"):
        rc, out, _ = run_cmd(["netstat", "-anv", "-p", family], timeout=3.0)
        seen[family] = False
        if rc != 0 or not out.strip():
            continue
        header = []
        bad = False
        for ln in out.splitlines():
            s = ln.strip()
            if not s or s.startswith("Active "):
                continue
            if s.startswith("Proto "):
                # Some Darwin releases omit per-socket byte columns. The
                # socket count can still be known without inventing bytes.
                h = re.sub(r"(Local|Foreign)\s+Address", r"\1Address", s, flags=re.I)
                candidate = [re.sub(r"[^a-z0-9]", "", col.lower()) for col in h.split()]
                if candidate[:5] != ["proto", "recvq", "sendq", "localaddress", "foreignaddress"]:
                    bad = True
                else:
                    header = candidate
                continue
            cols = s.split()
            if (not header or len(cols) < 5 or not re.fullmatch(family+r"(?:4|6|46)?", cols[0])
                    or any(_counter_token(v) is None for v in cols[1:3])
                    or any("." not in v or (v.rsplit(".", 1)[-1] != "*" and
                           _counter_token(v.rsplit(".", 1)[-1]) is None) for v in cols[3:5])):
                bad = True
                continue
            state = cols[5] if family == "tcp" and len(cols) > 5 else "UDP"
            if family == "tcp" and state not in known_states:
                bad = True
                continue
            if family == "tcp":
                tcp_states[state] = tcp_states.get(state, 0) + 1
            else:
                udp_count += 1
                udp_bound += int(cols[3] not in ("*.*", "*"))

            # UDP omits the TCP state field while some versions print the
            # same header. Read byte columns by label, never assume offsets.
            names = header
            if family == "udp" and len(names) > 5 and names[5] == "state":
                names = names[:5] + names[6:]
            def byte_value(labels):
                idx = next((i for i, name in enumerate(names) if name in labels), None)
                return _counter_token(cols[idx]) if idx is not None and idx < len(cols) else None
            rx = byte_value(("rxbytes", "rcvbytes"))
            tx = byte_value(("txbytes", "sndbytes"))
            local, foreign = cols[3:5]
            # Current Darwin shows name:pid; older output only exposes PID.
            owner = next((v for v in cols[6:] if re.fullmatch(r".+:\d+", v)), "")
            pname, _, pid_str = owner.rpartition(":")
            pid = _counter_token(pid_str) if pid_str else None
            if pid is None:
                i = next((i for i, n in enumerate(names) if n == "pid"), None)
                pid = _counter_token(cols[i]) if i is not None and i < len(cols) else None
            external = not _is_local_addr(foreign)
            key = (pname, pid)
            entry = by_proc.setdefault(key, {"process": pname or "unknown", "pid": pid,
                        "sockets": 0, "rx_bytes": 0, "tx_bytes": 0, "external_flows": 0})
            entry["sockets"] += 1
            entry["external_flows"] += int(external)
            for k, n in (("rx_bytes", rx), ("tx_bytes", tx)):
                entry[k] = (entry[k]+n if n is not None and entry[k] is not None else None)
            if state != "LISTEN" and (external or (rx or 0) + (tx or 0) > 0):
                flows.append({"proto": cols[0], "local_addr": local, "foreign_addr": foreign,
                              "state": state, "rx_bytes": rx, "tx_bytes": tx,
                              "process": pname or "unknown", "pid": pid, "external": external})
        seen[family] = bool(header) and not bad

    def weight(v):
        return ((v["rx_bytes"] + v["tx_bytes"]) if
                v["rx_bytes"] is not None and v["tx_bytes"] is not None else -1)
    flows.sort(key=weight, reverse=True)
    return {
        "available": all(seen.values()), "tcp_available": seen["tcp"], "udp_available": seen["udp"],
        "tcp_total": sum(tcp_states.values()) if seen["tcp"] else None,
        "tcp_states": tcp_states if seen["tcp"] else None,
        "total_established": tcp_states.get("ESTABLISHED", 0) if seen["tcp"] else None,
        "udp_total": udp_count if seen["udp"] else None, "udp_bound": udp_bound if seen["udp"] else None,
        "external_flow_count": sum(int(f["external"]) for f in flows) if all(seen.values()) else None,
        "top_talkers": sorted(by_proc.values(),key=weight,reverse=True)[:10], "top_flows": flows[:15],
    }


def _probe_gateway_once(gateway: Optional[str]) -> Dict[str, Any]:
    """Run a single non-flood ICMP probe to the default gateway when deep=True."""
    if not gateway:
        return {"probed": True, "gateway": None, "reachable": False, "rtt_ms": None, "note": "no_default_gateway"}
    cmd = ["ping6", "-c", "1", gateway] if ":" in gateway else ["ping", "-c", "1", "-t", "2", gateway]
    rc, out, _ = run_cmd(cmd, timeout=3.0)
    rtt_ms: Optional[float] = None
    if out:
        m = re.search(r"time[=<]\s*([0-9.]+)\s*ms", out)
        if m:
            try:
                rtt_ms = float(m.group(1))
            except ValueError:
                pass
    return {
        "probed": True,
        "gateway": gateway,
        "reachable": rc == 0,
        "rtt_ms": rtt_ms,
        "note": "single_probe",
    }


def collect_network_intelligence(
    ro_conn: Optional[sqlite3.Connection] = None,
    deep: bool = False,
) -> Dict[str, Any]:
    """Collect interface counters, hardware/private MAC posture, routing, DNS, proxy, Wi-Fi TCC state, and flows."""
    now = int(time.time())
    ibn = _parse_netstat_ibn()
    ifcfg = _parse_ifconfig()
    hw_ports = _parse_hardware_ports()
    default_route = _parse_default_route()
    dns = _parse_scutil_dns()
    nwi = _parse_scutil_nwi()
    proxy = _parse_scutil_proxy()

    primary_iface = default_route.get("interface") if default_route.get("available") is not False else None
    wifi_summary = _parse_ipconfig_summary("en0")
    primary_summary = wifi_summary if primary_iface == "en0" else (_parse_ipconfig_summary(primary_iface) if primary_iface else {})

    all_names = sorted(set(ibn.keys()) | set(ifcfg.keys()))
    interfaces: List[Dict[str, Any]] = []
    for name in all_names:
        c = ibn.get(name, {})
        ic = ifcfg.get(name, {})
        hw = hw_ports.get(name, {})
        active_mac = ic.get("ether") or c.get("link_mac") or ""
        hw_mac = hw.get("hardware_mac", "")
        private_mac_active = bool(active_mac and hw_mac and active_mac.lower() != hw_mac.lower())
        rx_bytes = observed_counter(c.get("rx_bytes"))
        tx_bytes = observed_counter(c.get("tx_bytes"))
        interfaces.append(
            {
                "iface": name,
                "hardware_port": hw.get("hardware_port", ""),
                "mtu": ic.get("mtu") or c.get("mtu"),
                "status": ic.get("status", "unknown"),
                "is_up": ic.get("is_up", False),
                "is_running": ic.get("is_running", False),
                "constrained": ic.get("constrained", False),
                "flags": ic.get("flags", []),
                "active_mac": active_mac,
                "hardware_mac": hw_mac,
                "private_mac_active": private_mac_active,
                "inet4": ic.get("inet4", []),
                "inet6": ic.get("inet6", []),
                "rx_bytes": rx_bytes,
                "tx_bytes": tx_bytes,
                "rx_human": format_bytes(rx_bytes) if rx_bytes is not None else "unavailable",
                "tx_human": format_bytes(tx_bytes) if tx_bytes is not None else "unavailable",
                "rx_packets": observed_counter(c.get("rx_packets")),
                "tx_packets": observed_counter(c.get("tx_packets")),
                "rx_errors": observed_counter(c.get("rx_errors")),
                "tx_errors": observed_counter(c.get("tx_errors")),
                "collisions": observed_counter(c.get("collisions")),
            }
        )

    flows = _collect_flows()
    gateway_probe = (
        _probe_gateway_once(default_route.get("gateway"))
        if deep
        else {
            "probed": False,
            "gateway": default_route.get("gateway"),
            "reachable": None,
            "rtt_ms": None,
            "note": "skipped_unless_deep",
        }
    )

    # Compare against prior network_samples row if v3 DB table exists
    prior_rows = _ro_query(
        ro_conn,
        """
        SELECT epoch, iface, rx_bytes, tx_bytes, quality_source
        FROM network_samples
        WHERE iface = ?
        ORDER BY epoch DESC
        LIMIT 1
        """,
        (primary_iface,),
    )
    primary_stats = next((x for x in interfaces if x["iface"] == primary_iface), None)
    throughput_delta = counter_delta(now, primary_iface, primary_stats or {},
                                     dict(prior_rows[0]) if prior_rows else None)

    unavailable_metrics = [
        {"metric": "wdutil_info", "reason": "requires_sudo"},
        {"metric": "pfctl_state", "reason": "requires_root"},
    ]
    if wifi_summary.get("redacted_fields"):
        unavailable_metrics.append(
            {
                "metric": "wifi_ssid_bssid",
                "reason": "redacted_by_macos_tcc",
                "fields": wifi_summary["redacted_fields"],
            }
        )

    total_errors = (sum(x["rx_errors"] + x["tx_errors"] for x in interfaces)
                    if interfaces and all(x["rx_errors"] is not None and x["tx_errors"] is not None
                                          for x in interfaces) else None)
    return {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
        "epoch": now,
        "deep": deep,
        "packet_capture": _NO_CAPTURE_POLICY,
        "primary_interface": primary_iface,
        "default_route": default_route,
        "nwi": nwi,
        "dns": dns,
        "proxy": proxy,
        "wifi_summary": wifi_summary,
        "primary_summary": primary_summary,
        "interfaces": interfaces,
        "active_interfaces": [x for x in interfaces if x["status"] == "active" or x["inet4"]],
        "total_interface_errors": total_errors,
        "throughput_delta": throughput_delta,
        "flows": flows,
        "gateway_probe": gateway_probe,
        "unavailable_metrics": unavailable_metrics,
    }


# ---------------------------------------------------------------------------
# ORBIT 2.0 M4: Active Network Intelligence & Adaptive Optimization
# ---------------------------------------------------------------------------

NETWORK_PROFILES: Dict[str, Dict[str, Any]] = {
    "balanced": {"name": "balanced", "max_concurrency": 2, "dns_probe": True, "gateway_probe": True, "description": "Normal sampling and moderate ORBIT background workload."},
    "performance": {"name": "performance", "max_concurrency": 4, "dns_probe": True, "gateway_probe": True, "description": "Prioritizes user-requested ORBIT network operations."},
    "low_data": {"name": "low_data", "max_concurrency": 1, "dns_probe": False, "gateway_probe": False, "description": "Reduces optional ORBIT network probes and defers nonessential jobs."},
    "low_latency": {"name": "low_latency", "max_concurrency": 1, "dns_probe": True, "gateway_probe": True, "description": "Prioritizes latency-sensitive ORBIT tasks and monitors DNS/gateway RTT."},
}
_KV_NET_PROFILE_KEY = "orbit_m4_network_profile"
_KV_NET_LAST_BENCH_KEY = "orbit_m4_last_network_quality"


def compute_backoff_sec(attempt: int, base_sec: float = 1.0, max_sec: float = 30.0) -> float:
    """Bounded exponential backoff for ORBIT-owned network requests."""
    return min(max_sec, base_sec * (2 ** max(0, int(attempt))))


def analyze_wifi_conditions(
    wifi_summary: Optional[Dict[str, Any]],
    link_mbps: Optional[float],
    gw_probe: Optional[Dict[str, Any]],
) -> Dict[str, Any]:
    """Diagnose Wi-Fi signal/SNR/band/link conditions without inventing TCC-redacted fields."""
    ws = wifi_summary if isinstance(wifi_summary, dict) else {}
    rssi = ws.get("RSSI") or ws.get("rssi")
    noise = ws.get("Noise") or ws.get("noise")
    snr = (int(rssi) - int(noise)) if isinstance(rssi, (int, float)) and isinstance(noise, (int, float)) else None
    issues: List[str] = []
    if isinstance(rssi, (int, float)) and rssi < -72:
        issues.append("weak_wifi_signal")
    if isinstance(snr, (int, float)) and snr < 20:
        issues.append("low_wifi_snr_interference")
    if isinstance(link_mbps, (int, float)) and link_mbps < 100.0:
        issues.append("low_negotiated_link_speed")
    if isinstance(gw_probe, dict) and isinstance(gw_probe.get("rtt_ms"), (int, float)) and gw_probe["rtt_ms"] > 25.0:
        issues.append("elevated_gateway_rtt")
    return {
        "available": bool(ws) and not bool(ws.get("redacted_fields") and rssi is None),
        "rssi_dbm": rssi,
        "noise_dbm": noise,
        "snr_db": snr,
        "link_speed_mbps": link_mbps,
        "issues": issues,
        "redacted_by_tcc": bool(ws.get("redacted_fields")),
    }


def measure_dns_latency(
    probe_name: str = "example.com",
    timeout_sec: float = 2.0,
) -> Dict[str, Any]:
    """Measure real system DNS resolution latency using monotonic clock and strict timeout."""
    import socket

    if not probe_name or not re.match(r"^[A-Za-z0-9.-]{1,128}$", probe_name) or "." not in probe_name:
        return {"ok": False, "status": "invalid_config", "latency_ms": None, "provenance": "config_validation"}

    t_out = max(0.5, min(15.0, float(timeout_sec)))
    prev_timeout = socket.getdefaulttimeout()
    t0 = time.monotonic()
    try:
        socket.setdefaulttimeout(t_out)
        socket.getaddrinfo(probe_name, 443, type=socket.SOCK_STREAM)
        dt_ms = round((time.monotonic() - t0) * 1000.0, 2)
        return {
            "ok": True,
            "status": "ok",
            "probe_name": probe_name,
            "latency_ms": dt_ms,
            "provenance": "system_getaddrinfo",
        }
    except socket.timeout:
        return {"ok": False, "status": "timeout", "probe_name": probe_name, "latency_ms": None, "provenance": "system_getaddrinfo"}
    except socket.gaierror as exc:
        msg = str(exc).lower()
        st = "nxdomain" if ("nodename" in msg or "not known" in msg or exc.errno == 8) else "resolver_failure"
        return {"ok": False, "status": st, "probe_name": probe_name, "latency_ms": None, "provenance": "system_getaddrinfo"}
    except OSError:
        return {"ok": False, "status": "resolver_failure", "probe_name": probe_name, "latency_ms": None, "provenance": "system_getaddrinfo"}
    finally:
        socket.setdefaulttimeout(prev_timeout)


def measure_gateway_rtt(gateway: Optional[str], timeout_sec: float = 2.0) -> Dict[str, Any]:
    """Perform a single bounded ICMP probe to default gateway; returns None RTT on block/timeout."""
    if not gateway or not re.match(r"^[0-9a-fA-F:.]+$", str(gateway)):
        return {"probed": False, "gateway": gateway, "reachable": None, "rtt_ms": None, "status": "gateway_unavailable"}
    t_int = max(1, min(10, int(round(float(timeout_sec)))))
    cmd = ["ping6", "-c", "1", gateway] if ":" in gateway else ["ping", "-c", "1", "-t", str(t_int), gateway]
    rc, out, _ = run_cmd(cmd, timeout=float(t_int) + 1.0)
    rtt_ms: Optional[float] = None
    if out:
        m = re.search(r"time[=<]\s*([0-9.]+)\s*ms", out)
        if m:
            try:
                val = float(m.group(1))
                if 0.0 < val < 60000.0:
                    rtt_ms = round(val, 2)
            except ValueError:
                pass
    return {
        "probed": True,
        "gateway": gateway,
        "reachable": rc == 0,
        "rtt_ms": rtt_ms,
        "status": "ok" if (rc == 0 and rtt_ms is not None) else "icmp_blocked_or_timeout",
    }


def extract_link_speed_mbps(
    ifcfg: Dict[str, Any],
    primary_iface: Optional[str],
    primary_summary: Optional[Dict[str, Any]] = None,
) -> Optional[float]:
    """Extract plausible negotiated link speed in Mbps (never invented from counters)."""
    # 1. Check ipconfig summary if available (e.g. LinkRate / TxRate)
    if isinstance(primary_summary, dict):
        for k in ("LinkRate", "TxRate", "link_speed_mbps"):
            v = primary_summary.get(k)
            if isinstance(v, (int, float)) and 0.5 <= float(v) <= 100000.0:
                return round(float(v), 2)
    # 2. Check ifconfig media string (e.g. "media: autoselect (1000baseT <full-duplex>)")
    ic = ifcfg.get(primary_iface) or {}
    media = str(ic.get("media") or "")
    m_gb = re.search(r"(\d+(?:\.\d+)?)Gbase", media, re.IGNORECASE)
    if m_gb:
        val = float(m_gb.group(1)) * 1000.0
        if 0.5 <= val <= 100000.0:
            return round(val, 2)
    m_mb = re.search(r"(\d+)base", media, re.IGNORECASE)
    if m_mb:
        val = float(m_mb.group(1))
        if 0.5 <= val <= 100000.0:
            return round(val, 2)
    return None


def detect_vpn_state(
    ifcfg: Dict[str, Any],
    nwi: Optional[Dict[str, Any]] = None,
    scutil_nc_output: Optional[str] = None,
) -> Dict[str, Any]:
    """Conservatively detect VPN state: 1=confirmed active, 0=confirmed inactive, None=indeterminate."""
    # Check scutil --nc list for "(Connected)" VPN services (never expose service names/secrets)
    nc_out = scutil_nc_output
    if nc_out is None:
        rc, out, _ = run_cmd(["scutil", "--nc", "list"], timeout=2.0)
        nc_out = out if rc == 0 else ""

    if nc_out:
        if "(Connected)" in nc_out:
            return {"vpn_active": 1, "confidence": "high", "source": "scutil_nc_connected"}

    # Check utun interfaces with both UP+RUNNING+POINTOPOINT+inet4 (excluding link-local/Private Relay heuristics)
    utun_p2p_inet4 = 0
    utun_any = 0
    for name, ic in ifcfg.items():
        if name.startswith("utun"):
            utun_any += 1
            flags = set(ic.get("flags") or [])
            inet4 = [ip for ip in (ic.get("inet4") or []) if not ip.startswith("169.254.")]
            if "UP" in flags and "RUNNING" in flags and "POINTOPOINT" in flags and inet4:
                utun_p2p_inet4 += 1

    if utun_p2p_inet4 > 0 and nc_out and "(Disconnected)" not in nc_out:
        return {"vpn_active": None, "confidence": "low", "source": "utun_p2p_ambiguous"}
    if nc_out and "(Connected)" not in nc_out and utun_p2p_inet4 == 0:
        return {"vpn_active": 0, "confidence": "high", "source": "scutil_nc_and_ifcfg"}
    if utun_any > 0:
        return {"vpn_active": None, "confidence": "low", "source": "virtual_utun_present"}
    return {"vpn_active": 0, "confidence": "medium", "source": "no_vpn_indicators"}


def parse_network_quality_output(raw_out: str) -> Optional[Dict[str, Any]]:
    """Parse Apple networkQuality -c JSON output safely without inventing unsupported fields."""
    if not raw_out or not raw_out.strip():
        return None
    try:
        data = json.loads(raw_out)
    except ValueError:
        return None
    if not isinstance(data, dict):
        return None

    dl_bps = data.get("dl_throughput")
    ul_bps = data.get("ul_throughput")
    resp = data.get("responsiveness")
    base_rtt = data.get("base_rtt")
    dl_mbps = round(float(dl_bps) / 1_000_000.0, 2) if isinstance(dl_bps, (int, float)) and dl_bps >= 0 else None
    ul_mbps = round(float(ul_bps) / 1_000_000.0, 2) if isinstance(ul_bps, (int, float)) and ul_bps >= 0 else None
    rpm = int(round(float(resp))) if isinstance(resp, (int, float)) and resp >= 0 else None
    if dl_mbps is None and ul_mbps is None and rpm is None:
        return None
    return {
        "download_mbps": dl_mbps,
        "upload_mbps": ul_mbps,
        "responsiveness_rpm": rpm,
        "base_rtt_ms": round(float(base_rtt), 2) if isinstance(base_rtt, (int, float)) else None,
        "interface_name": data.get("interface_name"),
        "os_version": data.get("os_version"),
        "raw": data,
    }


def run_network_quality_on_demand(
    iface: Optional[str] = None,
    confirm: bool = False,
    interactive: bool = False,
    timeout_sec: int = 35,
    governor_state: str = "NORMAL",
    telemetry_valid: bool = True,
    rw_conn: Optional[sqlite3.Connection] = None,
    cfg: Optional[Dict[str, Any]] = None,
    nq_bin: str = "/usr/bin/networkQuality",
) -> Dict[str, Any]:
    """Run Apple networkQuality strictly on-demand with M3 governor check & confirmation.

    Gate order is config -> governor -> confirmation -> binary presence.
    The governor/confirmation contract must not be masked by a missing
    binary (e.g. non-macOS test runners): callers rely on ``deferred`` /
    ``confirmation_required`` to decide what to tell the user, and only
    a confirmed, admitted request should surface binary unavailability.
    On macOS, where the binary exists, outcomes are unchanged.
    """
    c = cfg or {}
    if int(c.get("ORBIT_NETWORK_QUALITY_ON_DEMAND", 1)) == 0:
        return {"ok": False, "error": "network_quality_disabled_in_config"}

    # Respect M3 admission control: defer under severe pressure or unreliable telemetry (never auto-enqueue)
    if not telemetry_valid or governor_state in ("THERMAL_PROTECT", "MEMORY_PROTECT"):
        return {
            "ok": False,
            "deferred": True,
            "governor_state": governor_state,
            "telemetry_valid": telemetry_valid,
            "error": f"Deferred by M3 governor ({governor_state}); re-request manually when system recovers.",
        }

    if not confirm:
        return {
            "ok": False,
            "confirmation_required": True,
            "disclosure": "networkQuality generates real internet upload/download traffic and may briefly affect active network activity.",
            "error": "Explicit --confirm required to execute networkQuality test.",
        }

    if not os.path.isfile(nq_bin) or not os.access(nq_bin, os.X_OK):
        return {"ok": False, "error": f"networkQuality executable unavailable at {nq_bin}"}

    cmd = [nq_bin, "-c", "-M", "15"]
    if iface and re.match(r"^[a-zA-Z0-9]{2,16}$", iface):
        cmd.extend(["-I", iface])

    t0 = time.monotonic()
    rc, out, err = run_cmd(cmd, timeout=float(max(10, min(90, int(timeout_sec)))))
    dur_ms = round((time.monotonic() - t0) * 1000.0, 2)
    now = int(time.time())
    if rc != 0:
        return {"ok": False, "error": f"networkQuality exited with rc={rc}: {(err or '').strip()[:200]}", "duration_ms": dur_ms}

    parsed = parse_network_quality_output(out)
    if parsed is None:
        return {"ok": False, "error": "unsupported_or_malformed_networkQuality_output", "duration_ms": dur_ms, "raw_preview": (out or "")[:200]}

    result = {
        "ok": True,  # The measurement succeeded independently of storage.
        "measured": True,
        "saved": False,
        "epoch": now,
        "duration_ms": dur_ms,
        "source": "apple_networkQuality",
        **parsed,
    }
    if rw_conn is None:
        return dict(result, save_error="benchmark_storage_unavailable")
    # The benchmark history row and its cache entry must succeed together.
    # Never commit or roll back unrelated work in the caller's transaction.
    started = False
    try:
        if rw_conn.in_transaction:
            return dict(result, save_error="benchmark_storage_has_pending_transaction")
        rw_conn.execute("BEGIN")
        started = True
        import platform as _plat
        history_values = (
            now, "network_quality", str(c.get("ORBIT_NETWORK_PROFILE", "balanced")),
            _plat.python_version(), "ok", dur_ms, parsed.get("download_mbps"),
            parsed.get("upload_mbps"), parsed.get("responsiveness_rpm"),
            json.dumps(parsed, separators=(",", ":")),
        )
        row = rw_conn.execute(
            """
            INSERT INTO benchmark_runs(
                epoch, suite, profile, python_version, status, duration_ms,
                network_down_mbps, network_up_mbps, network_rpm, metrics_json
            ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, history_values,
        )
        if row.rowcount != 1 or row.lastrowid is None:
            raise sqlite3.DatabaseError("benchmark insert not recorded")
        run_id = row.lastrowid
        cache_record = {k: v for k, v in result.items() if k != "raw"}
        cache_record.update(saved=True, benchmark_run_id=run_id)
        cache_ttl = 604800
        set_cached(rw_conn, _KV_NET_LAST_BENCH_KEY, cache_ttl, cache_record, now=now)
        # Verify the actual dashboard columns as well as the JSON after both
        # writes. An ignored cache write or stale/suppressed measurement is not a save.
        history = rw_conn.execute(
            "SELECT epoch,suite,profile,python_version,status,duration_ms,"
            "network_down_mbps,network_up_mbps,network_rpm,metrics_json "
            "FROM benchmark_runs WHERE id=?", (run_id,)).fetchone()
        latest = rw_conn.execute("SELECT updated_ts,ttl_sec,payload_json FROM kv_cache WHERE key=?",
                                 (_KV_NET_LAST_BENCH_KEY,)).fetchone()
        if (not history or tuple(history) != history_values or not latest or
                (latest[0], latest[1]) != (now, cache_ttl) or json.loads(latest[2]) != cache_record):
            raise sqlite3.DatabaseError("benchmark history or cache could not be verified")
        # We explicitly started the transaction. Python 3.12+ connection.commit
        # and .rollback are no-ops under autocommit=True, even after SQL BEGIN.
        rw_conn.execute("COMMIT")
        started = False
    except (sqlite3.Error, OSError, ValueError, TypeError):
        return dict(result, save_error="benchmark_persistence_failed")
    finally:
        # Cancellation and unexpected exceptions must not strand partial
        # writes for an unrelated caller's later commit. This transaction
        # was locally started; never roll back a pre-existing transaction.
        if started:
            try:
                if rw_conn.in_transaction:
                    rw_conn.execute("ROLLBACK")
            except sqlite3.Error:
                # If rollback itself failed, discard the transaction's
                # connection rather than let a later cleanup commit it.
                rw_conn.close()
    return dict(result, saved=True, benchmark_run_id=run_id)


def get_network_profile(ro_conn: Optional[sqlite3.Connection] = None, cfg: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Return active M4 network optimization profile."""
    c = cfg or {}
    saved = get_cached(ro_conn, _KV_NET_PROFILE_KEY) if ro_conn is not None else None
    name = (saved.get("profile") if isinstance(saved, dict) else None) or str(c.get("ORBIT_NETWORK_PROFILE", "balanced"))
    name = name.lower().replace("-", "_")
    if name not in NETWORK_PROFILES:
        name = "balanced"
    return dict(NETWORK_PROFILES[name])


def set_network_profile(rw_conn: Optional[sqlite3.Connection], profile_name: str) -> Dict[str, Any]:
    """Persist reversible M4 network optimization profile into V4 kv_cache."""
    norm = profile_name.strip().lower().replace("-", "_")
    if norm not in NETWORK_PROFILES:
        return {"ok": False, "error": f"Unknown network profile '{profile_name}'. Supported: {', '.join(NETWORK_PROFILES.keys())}"}
    payload = {"profile": norm, "updated_epoch": int(time.time()), **NETWORK_PROFILES[norm]}
    if rw_conn is not None:
        set_cached(rw_conn, _KV_NET_PROFILE_KEY, 31536000, payload)
        rw_conn.commit()
    return {"ok": True, **payload}


def diagnose_network_and_dns(
    ro_conn: Optional[sqlite3.Connection] = None,
    cfg: Optional[Dict[str, Any]] = None,
    probe_candidates: bool = False,
) -> Dict[str, Any]:
    """Diagnose interface, gateway, DNS, and VPN health in parallel with bounded timeouts."""
    from concurrent.futures import ThreadPoolExecutor

    c = cfg or {}
    probe_host = str(c.get("ORBIT_DNS_PROBE_NAME", "example.com"))
    dns_t = float(c.get("ORBIT_DNS_TIMEOUT_SEC", 2))
    gw_t = float(c.get("ORBIT_GATEWAY_TIMEOUT_SEC", 2))
    dns_en = int(c.get("ORBIT_NETWORK_DNS_ENABLED", 1)) == 1
    gw_en = int(c.get("ORBIT_NETWORK_GATEWAY_ENABLED", 1)) == 1
    vpn_en = int(c.get("ORBIT_NETWORK_VPN_DETECTION", 1)) == 1

    with ThreadPoolExecutor(max_workers=4) as pool:
        f_route = pool.submit(_parse_default_route)
        f_ifcfg = pool.submit(_parse_ifconfig)
        f_dns = pool.submit(measure_dns_latency, probe_host, dns_t) if dns_en else None
        f_nc = pool.submit(run_cmd, ["scutil", "--nc", "list"], 2.0) if vpn_en else None

        default_route = f_route.result()
        primary_iface = default_route.get("interface") if default_route.get("available") is not False else None
        gateway_ip = default_route.get("gateway")

        f_gw = pool.submit(measure_gateway_rtt, gateway_ip, gw_t) if gw_en else None
        f_wifi = pool.submit(_parse_ipconfig_summary, "en0")
        f_prim_sum = f_wifi if primary_iface == "en0" else (pool.submit(_parse_ipconfig_summary, primary_iface) if primary_iface else None)

        ifcfg = f_ifcfg.result()
        dns_probe = f_dns.result() if f_dns is not None else {"ok": False, "status": "disabled", "latency_ms": None}
        gw_probe = f_gw.result() if f_gw is not None else {"probed": False, "rtt_ms": None, "status": "disabled"}
        wifi_summary = f_wifi.result()
        primary_summary = f_prim_sum.result() if f_prim_sum is not None else {}
        nc_out = ""
        if f_nc is not None:
            rc_nc, out_nc, _ = f_nc.result()
            nc_out = out_nc if rc_nc == 0 else ""

    link_mbps = extract_link_speed_mbps(ifcfg, primary_iface, primary_summary)
    vpn_info = detect_vpn_state(ifcfg, None, scutil_nc_output=nc_out) if vpn_en else {"vpn_active": None, "confidence": "disabled"}
    active_ifaces = [name for name, ic in ifcfg.items() if ic.get("status") == "active" or ic.get("inet4")]

    candidates: List[Dict[str, Any]] = []
    if probe_candidates and shutil.which("dig"):
        def _probe_cand(label_ip: Tuple[str, str]) -> Dict[str, Any]:
            label, ip = label_ip
            t0 = time.monotonic()
            rc, out, _ = run_cmd(["dig", "+short", "+time=2", "+tries=1", f"@{ip}", probe_host], timeout=3.0)
            ms = round((time.monotonic() - t0) * 1000.0, 2) if (rc == 0 and out.strip()) else None
            return {"provider": label, "resolver_ip": ip, "latency_ms": ms, "reachable": ms is not None}

        with ThreadPoolExecutor(max_workers=3) as pool:
            candidates = list(pool.map(_probe_cand, (("Cloudflare", "1.1.1.1"), ("Google", "8.8.8.8"), ("Quad9", "9.9.9.9"))))

    recommendations: List[Dict[str, Any]] = []
    if dns_probe.get("latency_ms") and dns_probe["latency_ms"] > 100.0:
        recommendations.append({
            "type": "dns_slow",
            "status": "recommendation_only_approval_required",
            "detail": f"System DNS took {dns_probe['latency_ms']} ms (>100 ms); compare resolvers before any approved change.",
        })
    if gw_probe.get("rtt_ms") and gw_probe["rtt_ms"] > 25.0:
        recommendations.append({
            "type": "gateway_latency",
            "status": "recommendation_only",
            "detail": f"Gateway RTT is {gw_probe['rtt_ms']} ms (>25 ms); check Wi-Fi band/distance or router.",
        })
    if link_mbps is not None and link_mbps < 100.0:
        recommendations.append({
            "type": "low_link_speed",
            "status": "recommendation_only",
            "detail": f"Negotiated link speed is {link_mbps} Mbps (<100 Mbps); consider 5/6 GHz Wi-Fi or Ethernet.",
        })

    return {
        "epoch": int(time.time()),
        "primary_interface": primary_iface,
        "default_gateway": gateway_ip,
        "connectivity": bool(active_ifaces),
        "dns_probe": dns_probe,
        "gateway_probe": gw_probe,
        "link_speed_mbps": link_mbps,
        "wifi_diagnosis": analyze_wifi_conditions(wifi_summary, link_mbps, gw_probe),
        "vpn": vpn_info,
        "profile": get_network_profile(ro_conn=ro_conn, cfg=c),
        "candidate_resolvers": candidates,
        "recommendations": recommendations,
        "last_network_quality": get_cached(ro_conn, _KV_NET_LAST_BENCH_KEY) if ro_conn is not None else None,
    }


def record_network_sample_v4(
    rw_conn: Optional[sqlite3.Connection],
    cfg: Optional[Dict[str, Any]] = None,
    live_net: Optional[Dict[str, Any]] = None,
    now_epoch: Optional[int] = None,
) -> Dict[str, Any]:
    """Passively collect and persist V4 network_samples row with duplicate guard and retention."""
    c = cfg or {}
    if int(c.get("ORBIT_NETWORK_ENABLED", 1)) == 0:
        return {"ok": True, "skipped": "network_disabled"}
    now = int(time.time()) if now_epoch is None else int(now_epoch)
    prof = get_network_profile(ro_conn=rw_conn, cfg=c)

    intel = live_net if isinstance(live_net, dict) else collect_network_intelligence(ro_conn=rw_conn, deep=False)
    iface = intel.get("primary_interface")
    route = intel.get("default_route") or {}
    if (not isinstance(iface, str) or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{0,31}", iface)
            or route.get("available") is False or route.get("interface") not in (None, iface)):
        iface = None
    if iface and iface.startswith("lo"):
        return {"ok": False, "skipped": "loopback_excluded"}

    pstats = next((x for x in (intel.get("interfaces") or []) if x.get("iface") == iface), None) or {}
    rx_b, tx_b = observed_counter(pstats.get("rx_bytes")), observed_counter(pstats.get("tx_bytes"))
    rx_e, tx_e = observed_counter(pstats.get("rx_errors")), observed_counter(pstats.get("tx_errors"))
    fl = intel.get("flows") or {}
    flows_cnt = observed_counter(fl.get("total_established")) if fl.get("tcp_available") is not False else None
    counters_ok = iface is not None and rx_b is not None and tx_b is not None

    dns_ms: Optional[float] = None
    dns_status: Optional[str] = None
    gw_ms: Optional[float] = None
    if prof.get("dns_probe", True) and int(c.get("ORBIT_NETWORK_DNS_ENABLED", 1)):
        probe = measure_dns_latency(str(c.get("ORBIT_DNS_PROBE_NAME", "example.com")),
                                    float(c.get("ORBIT_DNS_TIMEOUT_SEC", 2)))
        dns_ms, dns_status = probe.get("latency_ms"), probe.get("status")
    if prof.get("gateway_probe", True) and int(c.get("ORBIT_NETWORK_GATEWAY_ENABLED", 1)):
        gw_ms = measure_gateway_rtt((intel.get("default_route") or {}).get("gateway"), float(c.get("ORBIT_GATEWAY_TIMEOUT_SEC", 2))).get("rtt_ms")

    ifcfg = _parse_ifconfig()
    link_mbps = extract_link_speed_mbps(ifcfg, iface, intel.get("primary_summary"))
    vpn_val = detect_vpn_state(ifcfg, intel.get("nwi")).get("vpn_active") if int(c.get("ORBIT_NETWORK_VPN_DETECTION", 1)) else None

    observation = {"epoch": now, "iface": iface, "dns_latency_ms": dns_ms, "dns_probe_status": dns_status,
                   "gateway_rtt_ms": gw_ms, "link_speed_mbps": link_mbps if iface else None,
                   "vpn_active": vpn_val, "active_flows": flows_cnt,
                   "counter_status": ("observed" if counters_ok else
                                      "current_counters_unavailable" if iface else "default_route_unavailable")}
    if rw_conn is None:
        return dict(observation, ok=True, counter_history_saved=False)

    try:
        if not counters_ok:
            # The existing table requires both byte counts. Keep one bounded
            # observation (including independent DNS/RTT) rather than insert
            # fake zeroes or change/erase historic rows. No IP/peer details.
            partial = dict(observation, sample_kind="partial_probe", counter_history_saved=False)
            set_cached(rw_conn, PARTIAL_PROBE_KEY, 86400, partial, now=now)
            if get_cached(rw_conn, PARTIAL_PROBE_KEY, now=now) != partial:
                raise sqlite3.IntegrityError("partial network observation was not recorded")
            rw_conn.commit()
            return dict(partial, ok=True)
        dup = rw_conn.execute(
            "SELECT id FROM network_samples WHERE epoch = ? AND iface = ? LIMIT 1",
            (now, iface),
        ).fetchone()
        if dup is not None:
            return {"ok": True, "skipped": "duplicate_epoch_iface", "iface": iface}

        inserted = rw_conn.execute(
            """
            INSERT INTO network_samples(
                epoch, iface, rx_bytes, tx_bytes, rx_errs, tx_errs, active_flows,
                dns_latency_ms, gateway_rtt_ms, link_speed_mbps, vpn_active, quality_source
            ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (now, iface, rx_b, tx_b, rx_e, tx_e, flows_cnt, dns_ms, gw_ms, link_mbps, vpn_val, COUNTER_SOURCE),
        )
        check = rw_conn.execute("""SELECT epoch, iface, rx_bytes, tx_bytes, rx_errs, tx_errs, active_flows,
                dns_latency_ms, gateway_rtt_ms, link_speed_mbps, vpn_active, quality_source
                FROM network_samples WHERE id=?""", (inserted.lastrowid,)).fetchone()
        if inserted.rowcount != 1 or not check or tuple(check) != (
                now, iface, rx_b, tx_b, rx_e, tx_e, flows_cnt, dns_ms, gw_ms, link_mbps, vpn_val, COUNTER_SOURCE):
            raise sqlite3.IntegrityError("passive network sample was not recorded as measured")
        ret_days = max(1, int(c.get("ORBIT_NETWORK_SAMPLE_RETENTION_DAYS", 30)))
        cutoff = now - ret_days * 86400
        del_cur = rw_conn.execute("DELETE FROM network_samples WHERE epoch < ?", (cutoff,))
        rw_conn.commit()
        return dict(observation, ok=True, counter_history_saved=not rw_conn.in_transaction,
                    sample_kind="observed_counters",
                    retention_deleted=max(0, int(del_cur.rowcount or 0)))
    except sqlite3.Error as exc:
        try:
            rw_conn.rollback()
        except sqlite3.Error:
            pass
        return {"ok": False, "error": str(exc)}


# ---------------------------------------------------------------------------
# ORBIT 2.1 Phase 3: Non-Root Reversible DNS Self-Healing
# ---------------------------------------------------------------------------

_KV_DNS_STREAK_KEY = "orbit_v21_dns_degraded_streak"
_KV_DNS_LAST_FLUSH_KEY = "orbit_v21_dns_last_flush_epoch"
_DNS_DEGRADED_THRESHOLD_MS = 150.0
_DNS_HEALTHY_GW_MAX_MS = 25.0
_DNS_HEAL_COOLDOWN_SEC = 3600


def evaluate_and_heal_dns(
    rw_conn: Optional[sqlite3.Connection] = None,
    cfg: Optional[Dict[str, Any]] = None,
    dns_ms: Optional[float] = None,
    dns_ok: Optional[bool] = None,
    gateway_rtt_ms: Optional[float] = None,
    vpn_active: Optional[int] = None,
    now_epoch: Optional[int] = None,
    dry_run: bool = False,
    flush_runner: Optional[Any] = None,
    dns_probe_fn: Optional[Any] = None,
) -> Dict[str, Any]:
    """Safely flush macOS user DNS cache (/usr/bin/dscacheutil -flushcache) when DNS is degraded on a healthy local link.

    Trigger conditions (ALL must hold):
      1. ORBIT_DNS_SELF_HEAL=1, emergency-disable OFF, circuit breaker CLOSED.
      2. VPN confirmed INACTIVE (vpn_active == 0).
      3. Gateway RTT measured and < 25 ms.
      4. DNS latency > 150 ms OR resolver failed for 2 consecutive scheduled ticks.
      5. >= 3600s cooldown since last flush.
    """
    from sys_optimizer.core import is_emergency_disabled
    from sys_optimizer.governor import is_circuit_open, record_circuit_failure, reset_circuit
    from sys_optimizer.resources import record_m5_effectiveness

    c = cfg or {}
    now = int(time.time()) if now_epoch is None else int(now_epoch)
    enabled = int(c.get("ORBIT_DNS_SELF_HEAL", 1)) == 1
    if not enabled:
        return {"ok": True, "triggered": False, "eligible": False, "reason": "disabled_in_config"}
    if is_emergency_disabled(c):
        return {"ok": True, "triggered": False, "eligible": False, "reason": "emergency_disable_active"}
    if rw_conn is not None and is_circuit_open(rw_conn, "dns_self_heal", now_epoch=now):
        return {"ok": True, "triggered": False, "eligible": False, "reason": "circuit_breaker_open"}

    # Check VPN strictly inactive (0)
    if vpn_active != 0:
        reason = "vpn_active_skip" if vpn_active == 1 else "vpn_unknown_skip"
        return {
            "ok": True,
            "triggered": False,
            "eligible": False,
            "reason": reason,
            "vpn_active": vpn_active,
            "gateway_rtt_ms": gateway_rtt_ms,
            "dns_before_ms": dns_ms,
        }

    # Check local link healthy (gateway RTT measured and < 25 ms)
    if not isinstance(gateway_rtt_ms, (int, float)) or float(gateway_rtt_ms) <= 0.0 or float(gateway_rtt_ms) >= _DNS_HEALTHY_GW_MAX_MS:
        return {
            "ok": True,
            "triggered": False,
            "eligible": False,
            "reason": "gateway_unhealthy_or_unavailable",
            "vpn_active": vpn_active,
            "gateway_rtt_ms": gateway_rtt_ms,
            "dns_before_ms": dns_ms,
        }

    # Determine if DNS is degraded (> 150 ms or resolver failed)
    dns_failed = (dns_ok is False) or (dns_ms is None)
    dns_slow = isinstance(dns_ms, (int, float)) and float(dns_ms) > _DNS_DEGRADED_THRESHOLD_MS
    degraded = bool(dns_failed or dns_slow)

    prev_streak = 0
    last_flush = 0
    if rw_conn is not None:
        raw_st = get_cached(rw_conn, _KV_DNS_STREAK_KEY, now=now)
        if isinstance(raw_st, dict):
            prev_streak = int(raw_st.get("streak") or 0)
        raw_lf = get_cached(rw_conn, _KV_DNS_LAST_FLUSH_KEY, now=now)
        if isinstance(raw_lf, (int, float)):
            last_flush = int(raw_lf)

    new_streak = (prev_streak + 1) if degraded else 0
    if rw_conn is not None and not dry_run:
        try:
            set_cached(rw_conn, _KV_DNS_STREAK_KEY, 3600, {"streak": new_streak, "updated_epoch": now}, now=now)
            rw_conn.commit()
        except Exception:
            pass

    if not degraded:
        return {
            "ok": True,
            "triggered": False,
            "eligible": False,
            "reason": "dns_healthy",
            "streak": 0,
            "vpn_active": vpn_active,
            "gateway_rtt_ms": gateway_rtt_ms,
            "dns_before_ms": dns_ms,
        }

    if new_streak < 2:
        return {
            "ok": True,
            "triggered": False,
            "eligible": False,
            "reason": "awaiting_second_consecutive_tick",
            "streak": new_streak,
            "vpn_active": vpn_active,
            "gateway_rtt_ms": gateway_rtt_ms,
            "dns_before_ms": dns_ms,
        }

    if last_flush > 0 and (now - last_flush) < _DNS_HEAL_COOLDOWN_SEC:
        return {
            "ok": True,
            "triggered": False,
            "eligible": False,
            "reason": "cooldown_active",
            "cooldown_remaining_sec": _DNS_HEAL_COOLDOWN_SEC - (now - last_flush),
            "streak": new_streak,
            "vpn_active": vpn_active,
            "gateway_rtt_ms": gateway_rtt_ms,
            "dns_before_ms": dns_ms,
        }

    if dry_run:
        return {
            "ok": True,
            "triggered": False,
            "eligible": True,
            "dry_run": True,
            "reason": "eligible_for_dns_flush",
            "streak": new_streak,
            "vpn_active": vpn_active,
            "gateway_rtt_ms": gateway_rtt_ms,
            "dns_before_ms": dns_ms,
        }

    # Safety can change after the measurement or initial scheduling decision.
    # Check immediately before the real action; leave observation intact.
    try:
        from sys_optimizer.core import destructive_blocked_reason
        current_block = destructive_blocked_reason(c)
    except Exception:
        current_block = "safety_unverified:gate_unavailable"
    if current_block:
        return {"ok": True, "triggered": False, "eligible": None,
                "evaluation_skipped": True, "reason": current_block,
                "dns_before_ms": dns_ms, "gateway_rtt_ms": gateway_rtt_ms}
    runner = flush_runner if flush_runner is not None else run_cmd
    t0 = time.monotonic()
    rc, _, err = runner(["/usr/bin/dscacheutil", "-flushcache"], timeout=5.0)
    dur_ms = round((time.monotonic() - t0) * 1000.0, 2)
    if rc != 0:
        cb = record_circuit_failure(rw_conn, "dns_self_heal", max_failures=3, cooldown_sec=3600, now_epoch=now)
        return {
            "ok": False,
            "triggered": True,
            "eligible": True,
            "reason": f"dscacheutil_failed_rc_{rc}",
            "error": (err or "").strip()[:200],
            "circuit_breaker": cb,
            "duration_ms": dur_ms,
        }

    # Re-measure DNS latency immediately after flush
    probe_host = str(c.get("ORBIT_DNS_PROBE_NAME", "example.com"))
    dns_t = float(c.get("ORBIT_DNS_TIMEOUT_SEC", 2))
    probe_fn = dns_probe_fn if dns_probe_fn is not None else measure_dns_latency
    after_probe = probe_fn(probe_host, timeout_sec=dns_t)
    dns_after_ms = after_probe.get("latency_ms") if isinstance(after_probe, dict) else None
    improvement_ms: Optional[float] = None
    if isinstance(dns_ms, (int, float)) and isinstance(dns_after_ms, (int, float)):
        improvement_ms = round(float(dns_ms) - float(dns_after_ms), 2)

    if rw_conn is not None:
        try:
            reset_circuit(rw_conn, "dns_self_heal")
            set_cached(rw_conn, _KV_DNS_LAST_FLUSH_KEY, 86400, now, now=now)
            set_cached(rw_conn, _KV_DNS_STREAK_KEY, 3600, {"streak": 0, "updated_epoch": now}, now=now)
            record_m5_effectiveness(
                rw_conn,
                "dns_self_heal",
                "dscacheutil_flushcache",
                {"value": dns_ms, "dns_before_ms": dns_ms, "gateway_rtt_ms": gateway_rtt_ms, "vpn_active": vpn_active},
                {"value": dns_after_ms, "dns_after_ms": dns_after_ms, "improvement_ms": improvement_ms, "duration_ms": dur_ms},
                bytes_reclaimed=0,
                now_epoch=now,
            )
            rw_conn.commit()
        except Exception:
            pass

    return {
        "ok": True,
        "triggered": True,
        "eligible": True,
        "reason": "dns_cache_flushed",
        "dns_before_ms": dns_ms,
        "dns_after_ms": dns_after_ms,
        "improvement_ms": improvement_ms,
        "gateway_rtt_ms": gateway_rtt_ms,
        "duration_ms": dur_ms,
    }


# ---------------------------------------------------------------------------
# ORBIT 2.1 Phase 3: Automated 24h Daily Latency Baseline Update
# ---------------------------------------------------------------------------

_KV_DAILY_LATENCY_KEY = "orbit_daily_latency_last_run"


def run_daily_latency_update(
    rw_conn: Optional[sqlite3.Connection] = None,
    cfg: Optional[Dict[str, Any]] = None,
    governor_state: str = "NORMAL",
    signals: Optional[Dict[str, Any]] = None,
    now_epoch: Optional[int] = None,
    nq_bin: str = "/usr/bin/networkQuality",
    nq_runner: Optional[Any] = None,
    dns_probe_fn: Optional[Any] = None,
    gw_probe_fn: Optional[Any] = None,
    vpn_probe_fn: Optional[Any] = None,
    route_fn: Optional[Any] = None,
    force: bool = False,
) -> Dict[str, Any]:
    """Run automated 24h networkQuality latency baseline inside the existing 300s LaunchAgent cycle."""
    from sys_optimizer.core import is_emergency_disabled
    from sys_optimizer.governor import check_orbit_resource_budget, is_circuit_open, record_circuit_failure, reset_circuit

    c = cfg or {}
    now = int(time.time()) if now_epoch is None else int(now_epoch)
    interval = max(3600, int(c.get("ORBIT_DAILY_LATENCY_INTERVAL_SEC", 86400)))

    # Ultra-fast <1ms cooldown check first (zero network traffic)
    if rw_conn is not None and not force:
        prev = get_cached(rw_conn, _KV_DAILY_LATENCY_KEY, now=now)
        if isinstance(prev, dict):
            last_ep = int(prev.get("epoch") or 0)
            if last_ep > 0 and (now - last_ep) < interval:
                return {
                    "ok": True,
                    "skipped": True,
                    "reason": "cooldown",
                    "next_due_sec": interval - (now - last_ep),
                    "last_run": prev,
                }

    # Safety gates
    if int(c.get("ORBIT_DAILY_LATENCY_ENABLED", 1)) == 0:
        return {"ok": True, "skipped": True, "reason": "disabled_in_config"}
    if is_emergency_disabled(c):
        return {"ok": True, "skipped": True, "reason": "emergency_disable_active"}
    if rw_conn is not None and is_circuit_open(rw_conn, "daily_latency_update", now_epoch=now):
        return {"ok": True, "skipped": True, "reason": "circuit_breaker_open"}
    if not check_orbit_resource_budget(c)["ok"]:
        return {"ok": True, "skipped": True, "reason": "orbit_self_budget_exceeded"}
    if governor_state in ("THERMAL_PROTECT", "MEMORY_PROTECT"):
        return {"ok": True, "skipped": True, "reason": f"deferred_{governor_state.lower()}"}

    sig = signals if isinstance(signals, dict) else {}
    on_batt = sig.get("on_battery")
    on_ac = (on_batt is False) or (sig.get("power_source") == "ac")
    batt_pct = sig.get("battery_pct")
    if not on_ac and isinstance(batt_pct, (int, float)) and float(batt_pct) <= 25.0:
        return {"ok": True, "skipped": True, "reason": "deferred_low_battery"}

    net_prof = get_network_profile(ro_conn=rw_conn, cfg=c)
    if net_prof.get("name") == "low_data":
        return {"ok": True, "skipped": True, "reason": "deferred_low_data_profile"}

    if nq_runner is None and (not os.path.isfile(nq_bin) or not os.access(nq_bin, os.X_OK)):
        return {"ok": False, "skipped": True, "reason": "networkQuality_unavailable"}

    # Check gateway, DNS, and VPN
    route = route_fn() if route_fn is not None else _parse_default_route()
    gw_ip = (route or {}).get("gateway")
    iface = (route or {}).get("interface") or "en0"
    gw_t = float(c.get("ORBIT_GATEWAY_TIMEOUT_SEC", 2))
    dns_t = float(c.get("ORBIT_DNS_TIMEOUT_SEC", 2))
    probe_host = str(c.get("ORBIT_DNS_PROBE_NAME", "example.com"))

    gw_res = gw_probe_fn(gw_ip, gw_t) if gw_probe_fn is not None else measure_gateway_rtt(gw_ip, timeout_sec=gw_t)
    if not gw_res or not gw_res.get("reachable"):
        return {"ok": True, "skipped": True, "reason": "gateway_unreachable", "gateway_probe": gw_res}

    if vpn_probe_fn is not None:
        vpn_res = vpn_probe_fn()
    else:
        vpn_res = detect_vpn_state(_parse_ifconfig(), None)
    vpn_active = (vpn_res or {}).get("vpn_active")
    if int(c.get("ORBIT_DAILY_LATENCY_SKIP_ON_VPN", 1)) == 1 and vpn_active == 1:
        # Defer cleanly without tripping circuit breaker
        return {"ok": True, "skipped": True, "reason": "skipped_vpn", "vpn_active": 1}

    dns_res = dns_probe_fn(probe_host, dns_t) if dns_probe_fn is not None else measure_dns_latency(probe_host, timeout_sec=dns_t)
    dns_ms = (dns_res or {}).get("latency_ms")
    gw_ms = (gw_res or {}).get("rtt_ms")

    # Execute /usr/bin/networkQuality -c with 45s hard timeout
    cmd = [nq_bin, "-c"]
    runner = nq_runner if nq_runner is not None else run_cmd
    t0 = time.monotonic()
    rc, out, err = runner(cmd, timeout=45.0)
    dur_ms = round((time.monotonic() - t0) * 1000.0, 2)
    if rc != 0:
        cb = record_circuit_failure(rw_conn, "daily_latency_update", max_failures=3, cooldown_sec=3600, now_epoch=now)
        return {
            "ok": False,
            "skipped": False,
            "reason": f"networkQuality_failed_rc_{rc}",
            "error": (err or "").strip()[:200],
            "duration_ms": dur_ms,
            "circuit_breaker": cb,
        }

    parsed = parse_network_quality_output(out)
    if parsed is None:
        cb = record_circuit_failure(rw_conn, "daily_latency_update", max_failures=3, cooldown_sec=3600, now_epoch=now)
        return {
            "ok": False,
            "skipped": False,
            "reason": "malformed_networkQuality_output",
            "duration_ms": dur_ms,
            "circuit_breaker": cb,
        }

    summary = {
        "ok": True,
        "skipped": False,
        "status": "ok",
        "epoch": now,
        "ts_iso": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
        "iface": parsed.get("interface_name") or iface,
        "dns_latency_ms": dns_ms,
        "gateway_rtt_ms": gw_ms,
        "vpn_active": vpn_active,
        "base_rtt_ms": parsed.get("base_rtt_ms"),
        "responsiveness_rpm": parsed.get("responsiveness_rpm"),
        "download_mbps": parsed.get("download_mbps"),
        "upload_mbps": parsed.get("upload_mbps"),
        "duration_ms": dur_ms,
        "interval_sec": interval,
    }

    if rw_conn is not None:
        try:
            import platform as _plat
            reset_circuit(rw_conn, "daily_latency_update")
            metrics_blob = {
                "download_mbps": parsed.get("download_mbps"),
                "upload_mbps": parsed.get("upload_mbps"),
                "responsiveness_rpm": parsed.get("responsiveness_rpm"),
                "base_rtt_ms": parsed.get("base_rtt_ms"),
                "dns_latency_ms": dns_ms,
                "gateway_rtt_ms": gw_ms,
                "vpn_active": vpn_active,
                "interface_name": summary["iface"],
            }
            rw_conn.execute(
                """
                INSERT INTO benchmark_runs(
                    epoch, suite, profile, python_version, status, duration_ms,
                    network_down_mbps, network_up_mbps, network_rpm, metrics_json
                ) VALUES(?, 'daily_latency_baseline', ?, ?, 'ok', ?, ?, ?, ?, ?)
                """,
                (
                    now,
                    net_prof.get("name", "balanced"),
                    _plat.python_version(),
                    dur_ms,
                    parsed.get("download_mbps"),
                    parsed.get("upload_mbps"),
                    parsed.get("responsiveness_rpm"),
                    json.dumps(metrics_blob, separators=(",", ":")),
                ),
            )
            set_cached(rw_conn, _KV_DAILY_LATENCY_KEY, 604800, summary, now=now)
            set_cached(rw_conn, _KV_NET_LAST_BENCH_KEY, 604800, summary, now=now)
            rw_conn.commit()
        except Exception:
            pass

    return summary
