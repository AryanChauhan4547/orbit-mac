"""Real scheduled CLI/snapshot/SQLite dispatch. All OS and network probes are inert."""
from contextlib import ExitStack
from pathlib import Path
import os
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
import test_integration_wiring as wiring
from sys_optimizer import cli, core, incidents, network, security, twin


class ScheduledDnsSafetyTests(unittest.TestCase):
    def run_synthetic(self, cfg=None, journal_error=None, safe=False, emergency=False,
                      telemetry_valid=True, late_block=None, args=(), dashboard_pause=False):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        home = Path(tmp.name)
        conn = core.open_writer_db(str(home / "fixture.db"))
        self.addCleanup(conn.close)
        t = wiring.EPOCH
        core.set_cached(conn, network._KV_DNS_STREAK_KEY, 3600,
                        {"streak": 1, "updated_epoch": t - 300}, now=t - 300)
        conn.commit()
        snap = wiring._snapshot()
        tel = snap["telemetry"]
        tel["memory"]["swap_total_bytes"] = 0
        tel["disk"].update(avail_bytes=300 * 1024**3, used_bytes=50 * 1024**3)
        tel["sysload"]["thermal_state"] = "nominal"
        tel["power"]["on_battery"] = False
        tel["cpu"] = {"load_1m": 1.0, "load_5m": 1.0, "load_15m": 1.0}
        snap.update(cpu_usage={}, battery_detail={}, security={"posture": {}},
                    health_score={"total": 90, "grade": "A"},
                    network={"primary_interface": "en0", "interfaces": [{"iface": "en0", "rx_bytes": 100, "tx_bytes": 40}],
                             "flows": {"tcp_available": True, "total_established": 0},
                             "default_route": {"gateway": "192.0.2.1"}})
        live_persist = cli._persist_snapshot
        emergency_file, safe_file = str(home / "emergency"), str(home / "safe.json")
        if dashboard_pause:
            from orbit_ui import server
            server.set_emergency_pause(True, emergency_file)
        real_emergency, real_action_gate = core.is_emergency_disabled, core.destructive_blocked_reason
        with ExitStack() as outer:
            outer.enter_context(mock.patch.object(core, "is_emergency_disabled",
                side_effect=lambda c=None, sentinel_path=None: real_emergency(
                    c, sentinel_path=sentinel_path or emergency_file)))
            outer.enter_context(mock.patch.object(core, "destructive_blocked_reason",
                side_effect=lambda c: late_block or real_action_gate(
                    c, sentinel_path=emergency_file, safe_mode_path=safe_file)))
            for target, key, value in [
                (security, "accept_security_baseline", {}),
                (incidents, "sync_incidents_and_alerts", {}),
                (twin, "update_twin_baselines", {}),
                (cli, "prune_retention", {}),
                (network, "_parse_ifconfig", {}),
                (network, "detect_vpn_state", {"vpn_active": 0}),
                (network, "measure_gateway_rtt", {"rtt_ms": 3.0}),
            ]:
                outer.enter_context(mock.patch.object(target, key, return_value=value))
            dns = outer.enter_context(mock.patch.object(
                network, "measure_dns_latency",
                side_effect=[{"ok": True, "status": "ok", "latency_ms": value}
                             for value in (210.0, 7.0)]))
            runner = outer.enter_context(mock.patch.object(network, "run_cmd", return_value=(0, "", "")))
            harness = wiring.LoopHarness()
            try:
                line = harness.run_cycle(argv=args, safe=safe, emergency=emergency,
                                         journal_error=journal_error, writer=conn,
                                         persist_fn=live_persist, snapshot_fn=lambda: snap,
                                         cfg=cfg, telemetry_valid=telemetry_valid)
                self.assertEqual(conn.execute("SELECT COUNT(*) FROM telemetry_samples").fetchone()[0], 1)
                self.assertEqual(conn.execute("SELECT COUNT(*) FROM network_samples").fetchone()[0], 1)
                flushes = [c for c in runner.call_args_list if c.args[0] == ["/usr/bin/dscacheutil", "-flushcache"]]
                self.assertEqual(len(runner.call_args_list), len(flushes))  # no other system command
                return len(flushes), snap, line, dns.call_args_list
            finally:
                harness.doCleanups()

    def test_active_cycle_still_repairs_and_records_before_after(self):
        count, snap, _, _ = self.run_synthetic()
        self.assertEqual(count, 1)
        self.assertEqual(snap["dns_self_heal"]["dns_before_ms"], 210.0)
        self.assertEqual(snap["dns_self_heal"]["dns_after_ms"], 7.0)

    def test_pause_and_unverified_telemetry_observe_without_flushing(self):
        for setup in ({"safe": True}, {"emergency": True},
                      {"cfg": {"ORBIT_EMERGENCY_DISABLE": 1}},
                      {"journal_error": OSError("fixture unreadable")},
                      {"telemetry_valid": False}):
            with self.subTest(setup=setup):
                count, snap, line, _ = self.run_synthetic(**setup)
                self.assertEqual(count, 0)
                self.assertFalse(snap["dns_self_heal"]["triggered"])
                self.assertTrue(snap["dns_self_heal"]["evaluation_skipped"])
                self.assertIn("dns_repair_skipped:", line)

    def test_actual_environment_emergency_or_dashboard_marker_blocks_repair(self):
        with mock.patch.dict(os.environ, {"PERF_PLUS_EMERGENCY_STOP": "1"}):
            count, snap, _, _ = self.run_synthetic()
            self.assertEqual(count, 0)
            self.assertFalse(snap["dns_self_heal"]["triggered"])
        count, snap, _, _ = self.run_synthetic(dashboard_pause=True)
        self.assertEqual(count, 0)
        self.assertTrue(snap["dns_self_heal"]["evaluation_skipped"])

    def test_real_configuration_reaches_both_probe_and_action(self):
        count, snap, _, probes = self.run_synthetic(
            cfg={"ORBIT_DNS_SELF_HEAL": 0, "ORBIT_DNS_PROBE_NAME": "unit.fixture.invalid"})
        self.assertEqual(count, 0)
        self.assertEqual(snap["dns_self_heal"]["reason"], "disabled_in_config")
        self.assertEqual(probes[0].args[0], "unit.fixture.invalid")

    def test_disabled_probe_is_not_a_failed_dns_lookup(self):
        count, snap, _, probes = self.run_synthetic(cfg={"ORBIT_NETWORK_DNS_ENABLED": 0})
        self.assertEqual(count, 0)
        self.assertEqual(probes, [])
        self.assertEqual(snap["dns_self_heal"]["reason"], "dns_observation_unavailable")

    def test_stop_arriving_after_measurement_is_checked_before_command(self):
        count, snap, _, _ = self.run_synthetic(late_block="safe_mode")
        self.assertEqual(count, 0)
        self.assertFalse(snap["dns_self_heal"]["triggered"])
        self.assertEqual(snap["dns_self_heal"]["reason"], "safe_mode")

    def test_manual_clean_does_not_run_an_unrelated_dns_repair(self):
        count, snap, _, _ = self.run_synthetic(args=("--clean",))
        self.assertEqual(count, 0)
        self.assertEqual(snap["dns_self_heal"]["reason"], "manual_observation_only")


if __name__ == "__main__":
    unittest.main()
