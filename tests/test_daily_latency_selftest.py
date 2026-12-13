"""ORBIT 2.1 Daily Latency Baseline & Daily 8-Point Self-Test — Isolated Unit Tests."""

import json
import os
import sqlite3
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src")))

from sys_optimizer import SCHEMA_VERSION
from sys_optimizer.core import DEFAULT_CONF, get_cached, open_writer_db, run_daily_selftest
from sys_optimizer.network import evaluate_and_heal_dns, run_daily_latency_update


class TestDailyLatencyAndSelftest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory(prefix="orbit_daily_test_")
        self.db_path = os.path.join(self.tmpdir.name, "history.db")
        self.conn = open_writer_db(self.db_path)

    def tearDown(self) -> None:
        try:
            self.conn.close()
        except Exception:
            pass
        self.tmpdir.cleanup()

    def _mock_nq_ok(self, cmd, timeout=45.0):
        payload = {
            "dl_throughput": 85_000_000,
            "ul_throughput": 42_000_000,
            "responsiveness": 92,
            "base_rtt": 18.4,
            "interface_name": "en0",
            "os_version": "macOS",
        }
        return 0, json.dumps(payload), ""

    def test_01_daily_latency_executes_persists_and_enforces_24h_cooldown(self) -> None:
        """Daily latency baseline persists into benchmark_runs + kv_cache and enforces 86400s cooldown."""
        cfg = dict(DEFAULT_CONF)
        now = 1_797_400_000
        calls = []

        def nq_run(cmd, timeout=45.0):
            calls.append(cmd)
            return self._mock_nq_ok(cmd, timeout=timeout)

        r1 = run_daily_latency_update(
            rw_conn=self.conn,
            cfg=cfg,
            governor_state="NORMAL",
            signals={"on_battery": False, "power_source": "ac", "battery_pct": 90.0},
            now_epoch=now,
            nq_runner=nq_run,
            dns_probe_fn=lambda h, t: {"ok": True, "latency_ms": 3.2},
            gw_probe_fn=lambda g, t: {"reachable": True, "rtt_ms": 4.1},
            vpn_probe_fn=lambda: {"vpn_active": 0},
            route_fn=lambda: {"interface": "en0", "gateway": "192.168.1.1"},
        )
        self.assertTrue(r1["ok"])
        self.assertFalse(r1["skipped"])
        self.assertEqual(r1["download_mbps"], 85.0)
        self.assertEqual(r1["upload_mbps"], 42.0)
        self.assertEqual(r1["responsiveness_rpm"], 92)
        self.assertEqual(r1["base_rtt_ms"], 18.4)
        self.assertEqual(len(calls), 1)

        # Verify persisted in benchmark_runs and kv_cache
        row = self.conn.execute(
            "SELECT suite, network_down_mbps, network_up_mbps, network_rpm FROM benchmark_runs WHERE suite='daily_latency_baseline'"
        ).fetchone()
        self.assertIsNotNone(row)
        self.assertEqual(row["network_down_mbps"], 85.0)
        self.assertEqual(row["network_rpm"], 92)
        kv = get_cached(self.conn, "orbit_daily_latency_last_run", now=now + 60)
        self.assertIsInstance(kv, dict)
        self.assertEqual(kv["base_rtt_ms"], 18.4)

        # Within 86400s -> skipped (cooldown) with zero additional nq calls
        r2 = run_daily_latency_update(
            rw_conn=self.conn,
            cfg=cfg,
            governor_state="NORMAL",
            signals={"on_battery": False, "power_source": "ac", "battery_pct": 90.0},
            now_epoch=now + 3600,
            nq_runner=nq_run,
            dns_probe_fn=lambda h, t: {"ok": True, "latency_ms": 3.2},
            gw_probe_fn=lambda g, t: {"reachable": True, "rtt_ms": 4.1},
            vpn_probe_fn=lambda: {"vpn_active": 0},
            route_fn=lambda: {"interface": "en0", "gateway": "192.168.1.1"},
        )
        self.assertTrue(r2["skipped"])
        self.assertEqual(r2["reason"], "cooldown")
        self.assertEqual(len(calls), 1)

    def test_02_daily_latency_deferral_guards(self) -> None:
        """VPN active, low battery, THERMAL_PROTECT, and emergency-disable defer cleanly."""
        cfg = dict(DEFAULT_CONF)
        now = 1_797_410_000

        # VPN active -> skipped_vpn
        r_vpn = run_daily_latency_update(
            rw_conn=self.conn, cfg=cfg, governor_state="NORMAL",
            signals={"on_battery": False, "power_source": "ac", "battery_pct": 100.0},
            now_epoch=now, nq_runner=self._mock_nq_ok,
            gw_probe_fn=lambda g, t: {"reachable": True, "rtt_ms": 4.0},
            vpn_probe_fn=lambda: {"vpn_active": 1},
            route_fn=lambda: {"interface": "en0", "gateway": "192.168.1.1"},
        )
        self.assertTrue(r_vpn["skipped"])
        self.assertEqual(r_vpn["reason"], "skipped_vpn")

        # Low battery (20%) -> deferred_low_battery
        r_batt = run_daily_latency_update(
            rw_conn=self.conn, cfg=cfg, governor_state="LOW_POWER",
            signals={"on_battery": True, "power_source": "battery", "battery_pct": 20.0},
            now_epoch=now, nq_runner=self._mock_nq_ok,
        )
        self.assertTrue(r_batt["skipped"])
        self.assertEqual(r_batt["reason"], "deferred_low_battery")

        # THERMAL_PROTECT -> deferred_thermal_protect
        r_th = run_daily_latency_update(
            rw_conn=self.conn, cfg=cfg, governor_state="THERMAL_PROTECT",
            signals={"on_battery": False, "power_source": "ac", "battery_pct": 100.0},
            now_epoch=now, nq_runner=self._mock_nq_ok,
        )
        self.assertTrue(r_th["skipped"])
        self.assertEqual(r_th["reason"], "deferred_thermal_protect")

        # Emergency disable -> emergency_disable_active
        cfg_em = dict(cfg, ORBIT_EMERGENCY_DISABLE=1)
        r_em = run_daily_latency_update(
            rw_conn=self.conn, cfg=cfg_em, governor_state="NORMAL",
            now_epoch=now, nq_runner=self._mock_nq_ok,
        )
        self.assertTrue(r_em["skipped"])
        self.assertEqual(r_em["reason"], "emergency_disable_active")

    def test_03_dns_self_heal_trigger_and_vpn_skip(self) -> None:
        """DNS self-heal skips on VPN active and flushes after 2 degraded ticks on healthy GW."""
        cfg = dict(DEFAULT_CONF)
        now = 1_797_420_000
        r_vpn = evaluate_and_heal_dns(
            rw_conn=self.conn, cfg=cfg, dns_ms=210.0, dns_ok=True,
            gateway_rtt_ms=5.0, vpn_active=1, now_epoch=now,
        )
        self.assertFalse(r_vpn["triggered"])
        self.assertEqual(r_vpn["reason"], "vpn_active_skip")

        evaluate_and_heal_dns(
            rw_conn=self.conn, cfg=cfg, dns_ms=190.0, dns_ok=True,
            gateway_rtt_ms=4.5, vpn_active=0, now_epoch=now,
            flush_runner=lambda c, timeout=5.0: (0, "", ""),
            dns_probe_fn=lambda h, timeout_sec=2.0: {"ok": True, "latency_ms": 12.0},
        )
        r2 = evaluate_and_heal_dns(
            rw_conn=self.conn, cfg=cfg, dns_ms=195.0, dns_ok=True,
            gateway_rtt_ms=4.5, vpn_active=0, now_epoch=now + 300,
            flush_runner=lambda c, timeout=5.0: (0, "", ""),
            dns_probe_fn=lambda h, timeout_sec=2.0: {"ok": True, "latency_ms": 12.0},
        )
        self.assertTrue(r2["triggered"])
        self.assertEqual(r2["dns_after_ms"], 12.0)

    def test_04_daily_selftest_pass_and_injected_fail_alert_cooldown(self) -> None:
        """Daily 8-point self-test reports PASS silently and alerts once per 12h on injected FAIL."""
        now = int(time.time())
        # Seed fresh telemetry, network, and daily latency rows
        self.conn.execute(
            "INSERT INTO telemetry_samples(epoch, ts_iso, free_pct, vm_pressure) VALUES(?, '2026-12-13T00:00:00Z', 50, 1)",
            (now - 60,),
        )
        self.conn.execute(
            "INSERT INTO network_samples(epoch, iface, rx_bytes, tx_bytes, rx_errs, tx_errs, active_flows) VALUES(?, 'en0', 100, 100, 0, 0, 5)",
            (now - 60,),
        )
        self.conn.execute(
            "INSERT INTO benchmark_runs(epoch, suite, profile, status, network_down_mbps, network_up_mbps, network_rpm) VALUES(?, 'daily_latency_baseline', 'balanced', 'ok', 80.0, 40.0, 90)",
            (now - 60,),
        )
        self.conn.commit()

        # Valid 0600 temp config + fake plist
        tmp_conf = os.path.join(self.tmpdir.name, "sys-optimizer.conf")
        with open(tmp_conf, "w", encoding="utf-8") as f:
            f.write("ORBIT_GOVERNOR_ENABLED=1\n")
        os.chmod(tmp_conf, 0o600)
        tmp_plist = os.path.join(self.tmpdir.name, "test.plist")
        with open(tmp_plist, "w", encoding="utf-8") as f:
            f.write("<plist/>")

        alerts = []

        def mock_notify(t, b):
            alerts.append((t, b))
            return True

        def mock_cmd_ok(cmd, timeout=3.0):
            if "plutil" in cmd[0]:
                return 0, "OK", ""
            if "print-disabled" in cmd:
                return 0, '"com.user.sys-optimizer" => enabled', ""
            return 0, "state = not running\nruns = 5\nlast exit code = 0\n", ""

        res_pass = run_daily_selftest(
            conn=self.conn, cfg=dict(DEFAULT_CONF), now_epoch=now,
            read_only=False, force=True, conf_path=tmp_conf, plist_path=tmp_plist,
            notifier_fn=mock_notify, cmd_runner=mock_cmd_ok,
        )
        self.assertEqual(res_pass["overall_status"], "PASS")
        self.assertEqual(res_pass["passed_count"], 8)
        self.assertEqual(res_pass["total_count"], 8)
        self.assertEqual(len(alerts), 0)  # Silent on PASS

        # Inject FAIL (bad config permissions 0644)
        os.chmod(tmp_conf, 0o644)
        res_fail1 = run_daily_selftest(
            conn=self.conn, cfg=dict(DEFAULT_CONF), now_epoch=now + 60,
            read_only=False, force=True, conf_path=tmp_conf, plist_path=tmp_plist,
            notifier_fn=mock_notify, cmd_runner=mock_cmd_ok,
        )
        self.assertEqual(res_fail1["overall_status"], "FAIL")
        self.assertTrue(res_fail1["alert_sent"])
        self.assertEqual(len(alerts), 1)

        # Second FAIL inside 12h cooldown -> no duplicate alert
        res_fail2 = run_daily_selftest(
            conn=self.conn, cfg=dict(DEFAULT_CONF), now_epoch=now + 600,
            read_only=False, force=True, conf_path=tmp_conf, plist_path=tmp_plist,
            notifier_fn=mock_notify, cmd_runner=mock_cmd_ok,
        )
        self.assertEqual(res_fail2["overall_status"], "FAIL")
        self.assertFalse(res_fail2["alert_sent"])
        self.assertEqual(len(alerts), 1)

    def test_05_schema_v4_unchanged(self) -> None:
        self.assertEqual(SCHEMA_VERSION, 4)
        self.assertEqual(self.conn.execute("PRAGMA integrity_check").fetchone()[0], "ok")
        self.assertEqual(self.conn.execute("PRAGMA foreign_key_check").fetchall(), [])


if __name__ == "__main__":
    unittest.main()
