import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src")))
from sys_optimizer import core, governor, network, resources, storage


class TestM6ReleaseVerification(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.mkdtemp(prefix="orbit_m6_")
        self.cfg = dict(core.DEFAULT_CONF)
        self.now = 2_000_000_000

    def tearDown(self):
        shutil.rmtree(self.td, ignore_errors=True)

    def test_01_safari_webkit_footprint_mocked_and_live(self):
        # Simulate the macOS GUI user (501), not os.getuid(): on a root
        # runner the "legit" rows and the root-owned duplicate below
        # both had uid 0, so the duplicate was counted as a second
        # Safari main process. Root Safari is never the user's.
        uid = 501
        mock_ps = [
            f"1001 1 {uid} 12.5 204800 /System/Volumes/Preboot/Cryptexes/App/System/Applications/Safari.app/Contents/MacOS/Safari",
            f"1002 1001 {uid} 8.0 307200 /System/Volumes/Preboot/Cryptexes/App/System/Library/Frameworks/WebKit.framework/Versions/A/XPCServices/com.apple.WebKit.WebContent.xpc/Contents/MacOS/com.apple.WebKit.WebContent",
            f"1003 1 {uid} 1.5 51200 /System/Volumes/Preboot/Cryptexes/App/System/Library/Frameworks/WebKit.framework/Versions/A/XPCServices/com.apple.WebKit.Networking.xpc/Contents/MacOS/com.apple.WebKit.Networking",
            "1004 1 0 5.0 102400 /System/Volumes/Preboot/Cryptexes/App/System/Applications/Safari.app/Contents/MacOS/Safari",
        ]
        res = resources.collect_safari_webkit_footprint(ps_lines=mock_ps, my_uid=uid)
        self.assertEqual(res["bundle_id"], "com.apple.Safari")
        self.assertTrue(res["advisory_only"])
        self.assertTrue(res["safari_active"])
        self.assertEqual(res["main_process_count"], 1)
        self.assertEqual(res["webkit_helper_count"], 2)
        self.assertAlmostEqual(res["total_cpu_pct"], 22.0, places=1)
        self.assertAlmostEqual(res["total_rss_mb"], 550.0, places=1)
        self.assertTrue(any("Library/Safari" in p for p in res["protected_data_paths"]))
        self.assertNotIn("chrome", str(res).lower())

        # Read-only live process inspection (never mutates/signals)
        live_res = resources.collect_safari_webkit_footprint()
        self.assertEqual(live_res["bundle_id"], "com.apple.Safari")
        self.assertTrue(live_res["advisory_only"])
        self.assertIsInstance(live_res["main_process_count"], int)
        self.assertIsInstance(live_res["webkit_helper_count"], int)

    def test_02_safari_data_paths_and_symlinks_rejected_by_cleanup(self):
        for rel in (
            os.path.join("Library", "Safari", "History.db"),
            os.path.join("Library", "Containers", "com.apple.Safari", "Data", "prefs.plist"),
            os.path.join("Library", "WebKit", "WebsiteData", "cache.dat"),
            os.path.join("Library", "Cookies", "Cookies.binarycookies"),
        ):
            p = os.path.join(self.td, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "wb") as f:
                f.write(b"safari_protected")
            old_t = self.now - 7200
            os.utime(p, (old_t, old_t))
            ok, reason, _ = storage._is_safe_orbit_candidate(p, (self.td,), now_epoch=self.now)
            self.assertFalse(ok, f"Must reject Safari path: {rel}")
            self.assertEqual(reason, "protected_component")

        # Symlink & traversal rejection
        allow = os.path.join(self.td, "orbit_tmp")
        os.makedirs(allow, exist_ok=True)
        outside = os.path.join(self.td, "outside.dat")
        with open(outside, "wb") as f:
            f.write(b"x")
        slink = os.path.join(allow, "evil.tmp")
        os.symlink(outside, slink)
        ok_s, r_s, _ = storage._is_safe_orbit_candidate(slink, (allow,), now_epoch=self.now)
        self.assertFalse(ok_s)
        self.assertEqual(r_s, "symlink_rejected")
        ok_t, r_t, _ = storage._is_safe_orbit_candidate(os.path.join(allow, "..", "outside.dat"), (allow,), now_epoch=self.now)
        self.assertFalse(ok_t)
        self.assertEqual(r_t, "path_traversal")

    def test_03_wifi_conditions_tcc_redaction_and_backoff(self):
        # Weak signal + low SNR + elevated gateway RTT
        w_bad = network.analyze_wifi_conditions({"RSSI": -80, "Noise": -92}, 54.0, {"rtt_ms": 40.0})
        self.assertTrue(w_bad["available"])
        self.assertEqual(w_bad["snr_db"], 12)
        self.assertIn("weak_wifi_signal", w_bad["issues"])
        self.assertIn("low_wifi_snr_interference", w_bad["issues"])
        self.assertIn("low_negotiated_link_speed", w_bad["issues"])
        self.assertIn("elevated_gateway_rtt", w_bad["issues"])

        # TCC-redacted Wi-Fi summary must not invent RSSI/SNR
        w_tcc = network.analyze_wifi_conditions({"redacted_fields": ["SSID", "BSSID"]}, None, {"rtt_ms": 5.0})
        self.assertFalse(w_tcc["available"])
        self.assertTrue(w_tcc["redacted_by_tcc"])
        self.assertIsNone(w_tcc["rssi_dbm"])
        self.assertIsNone(w_tcc["snr_db"])

        # Exponential backoff bounds
        self.assertEqual(network.compute_backoff_sec(0), 1.0)
        self.assertEqual(network.compute_backoff_sec(2), 4.0)
        self.assertEqual(network.compute_backoff_sec(10, max_sec=30.0), 30.0)

    def test_04_evaluate_app_policies_includes_safari_advisory_only(self):
        procs = {
            "epoch": self.now,
            "top_apps": [
                {"name": "Safari", "category": "browser", "cpu_pct": 12.0, "phys_footprint_mb": 600.0},
            ],
        }
        res = resources.evaluate_app_policies(procs, self.cfg, rw_conn=None, now_epoch=self.now)
        self.assertTrue(res["ok"])
        self.assertTrue(res["advisory_only"])
        self.assertIn("safari", res)
        self.assertEqual(res["safari"]["bundle_id"], "com.apple.Safari")
        self.assertTrue(res["safari"]["advisory_only"])

    def test_05_adversarial_pid_uncertain_task_and_invalid_config(self):
        # Simulate the macOS GUI user (501): on a root runner
        # os.getuid()==0 made the uid-0 lookalike indistinguishable
        # from Orbit's own child. Root is never Orbit-managed.
        uid = 501
        # PID reuse / foreign UID / non-ORBIT process rejected
        self.assertFalse(governor.is_orbit_managed_pid(500, uid=0, ppid=os.getpid(), cmdline="sys-auto-optimize", my_uid=uid))
        self.assertFalse(governor.is_orbit_managed_pid(500, uid=0, ppid=os.getpid(), cmdline="sys-auto-optimize", my_uid=0))
        self.assertFalse(governor.is_orbit_managed_pid(500, uid=uid, ppid=os.getpid(), cmdline="sys-auto-optimize", start_time="NEW", expected_start_time="OLD", my_uid=uid))
        self.assertFalse(governor.is_orbit_managed_pid(500, uid=uid, ppid=1, cmdline="/Applications/Safari.app/Contents/MacOS/Safari", my_uid=uid))

        # Uncertain task after crash is held, never blindly resumed
        ledger = {"job_crash": {"task": "orbit_housekeeping", "status": "running", "pid": 999999, "updated_epoch": 1000}}
        marked = governor.reconcile_uncertain_tasks(ledger, current_pid=os.getpid(), now_epoch=2000)
        self.assertEqual(marked, 1)
        adm = governor.evaluate_admission("orbit_housekeeping", "low", "NORMAL", self.cfg, exec_id="job_crash", task_ledger=ledger)
        self.assertEqual(adm["decision"], "hold_uncertain")

        # Invalid config fails safely to defaults
        with tempfile.NamedTemporaryFile("w", delete=False) as tf:
            tf.write("ORBIT_GOVERNOR_MODE=bogus\nORBIT_APP_ADVISORY_ONLY=0\nORBIT_NETWORK_PROFILE=warp\nORBIT_DNS_PROBE_NAME=bad\n")
            p = tf.name
        try:
            loaded = core.load_config(p)
            self.assertEqual(loaded["ORBIT_GOVERNOR_MODE"], "smooth_daily")
            self.assertEqual(loaded["ORBIT_APP_ADVISORY_ONLY"], 1)
            self.assertEqual(loaded["ORBIT_NETWORK_PROFILE"], "balanced")
            self.assertEqual(loaded["ORBIT_DNS_PROBE_NAME"], "example.com")
        finally:
            os.unlink(p)


if __name__ == "__main__":
    unittest.main()
