import os
import shutil
import stat
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src")))
from sys_optimizer import core, governor


class TestM6SafetyFreeze(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.mkdtemp(prefix="orbit_sf_")
        self.dbp = os.path.join(self.td, "h.db")
        self.conn = core.open_writer_db(self.dbp)
        self.cfg = dict(core.DEFAULT_CONF)
        self.now = 2_000_000_000

    def tearDown(self):
        core.close_writer_db(self.conn)
        shutil.rmtree(self.td, ignore_errors=True)

    def test_01_emergency_switch_config_and_sentinel_file(self):
        # Via config flag
        cfg_dis = dict(self.cfg, ORBIT_EMERGENCY_DISABLE=1)
        self.assertTrue(core.is_emergency_disabled(cfg_dis))
        self.assertEqual(governor.evaluate_admission("orbit_housekeeping", "low", "NORMAL", cfg_dis)["reason"], "emergency_disable_active")
        self.assertEqual(governor.evaluate_admission("idle_app_warning", "normal", "NORMAL", cfg_dis)["reason"], "emergency_disable_active")
        self.assertEqual(governor.evaluate_admission("docker_guard", "high", "NORMAL", cfg_dis)["reason"], "emergency_disable_active")
        # Critical recovery/diagnostics remain admitted
        self.assertEqual(governor.evaluate_admission("pressure_alert", "critical", "NORMAL", cfg_dis)["decision"], "admit")

        # Via sentinel file
        sentinel = os.path.join(self.td, "emergency-disable")
        self.assertFalse(core.is_emergency_disabled(self.cfg, sentinel_path=sentinel))
        with open(sentinel, "w") as f:
            f.write("paused\n")
        self.assertTrue(core.is_emergency_disabled(self.cfg, sentinel_path=sentinel))
        os.unlink(sentinel)
        self.assertFalse(core.is_emergency_disabled(self.cfg, sentinel_path=sentinel))

    def test_02_orbit_self_resource_budget(self):
        b_ok = governor.check_orbit_resource_budget(self.cfg, max_rss_mb=512.0)
        self.assertTrue(b_ok["ok"])
        self.assertGreater(b_ok["self_rss_mb"], 0.0)

        b_tight = governor.check_orbit_resource_budget(self.cfg, max_rss_mb=0.01)
        self.assertFalse(b_tight["ok"])

        with mock.patch.object(governor, "check_orbit_resource_budget", return_value={"ok": False, "self_rss_mb": 200.0, "budget_mb": 128.0}):
            res_low = governor.evaluate_admission("orbit_housekeeping", "low", "NORMAL", self.cfg)
            self.assertEqual(res_low["decision"], "defer")
            self.assertEqual(res_low["reason"], "orbit_self_budget_exceeded")
            res_crit = governor.evaluate_admission("pressure_alert", "critical", "NORMAL", self.cfg)
            self.assertEqual(res_crit["decision"], "admit")

    def test_03_circuit_breaker_trip_cooldown_and_reset(self):
        self.assertFalse(governor.is_circuit_open(self.conn, "dns_switch", now_epoch=self.now))
        r1 = governor.record_circuit_failure(self.conn, "dns_switch", max_failures=3, cooldown_sec=3600, now_epoch=self.now)
        self.assertFalse(r1["open"])
        r2 = governor.record_circuit_failure(self.conn, "dns_switch", max_failures=3, cooldown_sec=3600, now_epoch=self.now + 10)
        self.assertFalse(r2["open"])
        r3 = governor.record_circuit_failure(self.conn, "dns_switch", max_failures=3, cooldown_sec=3600, now_epoch=self.now + 20)
        self.assertTrue(r3["open"])
        self.assertTrue(governor.is_circuit_open(self.conn, "dns_switch", now_epoch=self.now + 100))
        # After cooldown expires
        self.assertFalse(governor.is_circuit_open(self.conn, "dns_switch", now_epoch=self.now + 4000))
        # Explicit reset closes immediately
        self.assertTrue(governor.reset_circuit(self.conn, "dns_switch"))
        self.assertFalse(governor.is_circuit_open(self.conn, "dns_switch", now_epoch=self.now + 100))

    def test_04_production_configuration_audit(self):
        example_conf = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "config", "sys-optimizer.conf.example"))
        conf_path = os.path.join(self.td, "sys-optimizer.conf")
        shutil.copyfile(example_conf, conf_path)
        os.chmod(conf_path, 0o600)
        self.assertTrue(os.path.isfile(conf_path))
        mode = stat.S_IMODE(os.stat(conf_path).st_mode)
        self.assertEqual(mode, 0o600)
        loaded = core.load_config(conf_path)
        self.assertEqual(loaded["ORBIT_GOVERNOR_ENABLED"], 1)
        self.assertEqual(loaded["ORBIT_ADMISSION_CONTROL"], 1)
        self.assertEqual(loaded["AUTO_CLEAN"], 1)
        self.assertEqual(loaded["ORBIT_CLEANUP_PROFILE"], "SAFE_AUTO")
        self.assertEqual(loaded["ORBIT_NETWORK_ENABLED"], 1)
        self.assertEqual(loaded["ORBIT_APP_POLICIES"], 1)
        self.assertEqual(loaded["ORBIT_APP_ADVISORY_ONLY"], 1)
        self.assertEqual(loaded["ORBIT_EMERGENCY_DISABLE"], 0)
        self.assertEqual(loaded["ORBIT_SELF_RSS_BUDGET_MB"], 128)


if __name__ == "__main__":
    unittest.main()
