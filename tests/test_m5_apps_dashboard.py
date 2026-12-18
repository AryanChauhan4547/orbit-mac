import json, os, py_compile, shutil, subprocess, sys, tempfile, unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src")))
from sys_optimizer import core, dashboard, resources


class TestM5AppsDashboard(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.mkdtemp(prefix="orbit_m5_")
        self.dbp = os.path.join(self.td, "h.db")
        self.conn = core.open_writer_db(self.dbp)
        self.cfg = dict(core.DEFAULT_CONF)

    def tearDown(self):
        core.close_writer_db(self.conn)
        shutil.rmtree(self.td, ignore_errors=True)

    def test_01_process_ownership_and_unknown_non_actionable(self):
        # Simulate a macOS GUI user (501), not os.getuid(): on a root
        # test runner uid==0, and root-owned processes are correctly
        # macos_system, which made Safari classify as system here.
        uid = 501
        self.assertEqual(resources.classify_process_ownership(1234, uid=uid, cmdline="sys-auto-optimize", my_uid=uid), "orbit_owned")
        self.assertEqual(resources.classify_process_ownership(1, uid=0, cmdline="/sbin/launchd", my_uid=uid), "macos_system")
        self.assertEqual(resources.classify_process_ownership(4321, uid=uid, cmdline="/Applications/Safari.app", category="browser", my_uid=uid), "user_app")
        self.assertEqual(resources.classify_process_ownership(0, uid=uid, my_uid=uid), "unknown")
        # Root lookalikes are never orbit_owned/user_app, even for root.
        self.assertEqual(resources.classify_process_ownership(4321, uid=0, cmdline="sys-auto-optimize", my_uid=0), "macos_system")

    def test_02_sustained_observation_window_cooldown_and_exclusions(self):
        procs = {
            "epoch": 1000,
            "top_apps": [
                {"name": "HeavyApp", "category": "dev", "cpu_pct": 85.0, "phys_footprint_mb": 2048.0},
                {"name": "Finder", "category": "system", "cpu_pct": 95.0, "phys_footprint_mb": 2048.0},
                {"name": "ExcludedCustom", "category": "dev", "cpu_pct": 95.0, "phys_footprint_mb": 2048.0},
            ],
        }
        # my_uid=501 simulates the macOS GUI user; rows carry no uid, so
        # on a root runner they defaulted to uid 0 -> macos_system ->
        # skipped, and no advisory was ever emitted.
        # Obs 1 & 2: single/double spike -> no advisory yet
        r1 = resources.evaluate_app_policies(procs, self.cfg, rw_conn=self.conn, exclusions=("ExcludedCustom",), now_epoch=1000, my_uid=501)
        self.assertEqual(r1["advisories"], [])
        self.assertNotIn("Finder", r1["classifications"])
        self.assertNotIn("ExcludedCustom", r1["classifications"])
        procs["epoch"] = 1060
        r2 = resources.evaluate_app_policies(procs, self.cfg, rw_conn=self.conn, exclusions=("ExcludedCustom",), now_epoch=1060, my_uid=501)
        self.assertEqual(r2["advisories"], [])
        # Obs 3: sustained -> advisory emitted (advisory_only=True)
        procs["epoch"] = 1120
        r3 = resources.evaluate_app_policies(procs, self.cfg, rw_conn=self.conn, exclusions=("ExcludedCustom",), now_epoch=1120, my_uid=501)
        self.assertEqual(len(r3["advisories"]), 1)
        self.assertTrue(r3["advisories"][0]["advisory_only"])
        self.assertEqual(r3["advisories"][0]["classification"], "resource_intensive")
        # Obs 4 within cooldown -> duplicate suppressed
        procs["epoch"] = 1180
        r4 = resources.evaluate_app_policies(procs, self.cfg, rw_conn=self.conn, exclusions=("ExcludedCustom",), now_epoch=1180, my_uid=501)
        self.assertEqual(r4["advisories"], [])

    def test_03_missing_stale_telemetry_and_advisory_only_enforced(self):
        r_miss = resources.evaluate_app_policies(None, self.cfg, now_epoch=1000)
        self.assertFalse(r_miss["ok"])
        r_stale = resources.evaluate_app_policies({"epoch": 100, "top_apps": []}, self.cfg, now_epoch=2000)
        self.assertFalse(r_stale["ok"])
        with tempfile.NamedTemporaryFile("w", delete=False) as tf:
            tf.write("ORBIT_APP_ADVISORY_ONLY=0\nORBIT_APP_MIN_OBSERVATIONS=999\n")
            p = tf.name
        try:
            loaded = core.load_config(p)
            self.assertEqual(loaded["ORBIT_APP_ADVISORY_ONLY"], 1)
            self.assertEqual(loaded["ORBIT_APP_MIN_OBSERVATIONS"], 3)
        finally:
            os.unlink(p)

    def test_04_effectiveness_log_persistence(self):
        e1 = resources.record_m5_effectiveness(self.conn, "m5_test", "cleanup", {"value": 100}, {"value": 60}, bytes_reclaimed=4096, now_epoch=1000)
        self.assertEqual(e1["verdict"], "improved")
        e2 = resources.record_m5_effectiveness(self.conn, "m5_test", "noop", {"value": None}, {"value": 60}, now_epoch=1005)
        self.assertEqual(e2["verdict"], "insufficient_evidence")
        cnt = self.conn.execute("SELECT COUNT(*) FROM effectiveness_log WHERE rule_id='m5_test'").fetchone()[0]
        self.assertEqual(cnt, 2)

    def test_05_dashboard_compile_and_render(self):
        py_compile.compile(dashboard.__file__, doraise=True)
        txt = dashboard.generate_dashboard_html({"health_score": {"total": 85, "grade": "A", "categories": {}}, "telemetry": {"memory": {}, "disk": {}, "cpu": {}, "power": {}, "sysload": {}}, "governor_m3": {"state": "NORMAL", "transitions": []}, "app_policies": {"advisories": []}}, history_data={"telemetry": [], "cleanup_events": []})
        self.assertIn("M3 Governor", txt)
        self.assertIn("M5 App Advisories", txt)
