"""S+ intelligence tests: synthetic data only, no personal files."""
import json
import os
import sqlite3
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from sys_optimizer import intelligence as intel  # noqa: E402
from sys_optimizer import perf_plus as pp  # noqa: E402


class EmergencyStopTest(unittest.TestCase):
    def test_env_and_cfg(self):
        self.assertTrue(intel.emergency_stop_active(env={"PERF_PLUS_EMERGENCY_STOP": "1"}))
        self.assertTrue(intel.emergency_stop_active(cfg={"PERF_PLUS_EMERGENCY_STOP": "1"}, env={}))
        self.assertFalse(intel.emergency_stop_active(env={}))

    def test_cycle_pauses(self):
        with tempfile.TemporaryDirectory() as d:
            r = intel.intelligence_cycle(cfg={"PERF_PLUS_EMERGENCY_STOP": "1"},
                                         state_path=os.path.join(d, "s.json"),
                                         lifecycle_path=os.path.join(d, "l.jsonl"))
            self.assertTrue(r["paused"])


class TrendTest(unittest.TestCase):
    def test_leak_detected(self):
        samples = [(i * 3600, 500 + i * 200) for i in range(5)]
        self.assertEqual(intel.ram_growth_trend(samples)["status"], "possible_leak")

    def test_stable_not_leak(self):
        samples = [(i * 3600, 500 + (i % 2) * 10) for i in range(6)]
        self.assertEqual(intel.ram_growth_trend(samples)["status"], "stable")

    def test_battery_anomaly(self):
        samples = [(i * 3600, 100 - i * 20) for i in range(4)]
        self.assertEqual(intel.battery_drain_anomaly(samples)["status"], "anomaly")

    def test_storage_prediction(self):
        samples = [(i * 86400, 100 + i * 2) for i in range(5)]
        r = intel.storage_growth_prediction(samples, free_gb_now=20)
        self.assertEqual(r["status"], "growing")
        self.assertAlmostEqual(r["days_until_full"], 10.0, delta=0.6)

    def test_runaway_cpu_notify_only(self):
        procs = {"top_apps": [{"name": "miner", "cpu_pct": 300, "sustained": 5},
                              {"name": "Safari", "cpu_pct": 40, "sustained": 5}]}
        r = intel.runaway_cpu(procs)
        self.assertEqual(len(r), 1)
        self.assertEqual(r[0]["action"], "notify_only")


class NetworkTest(unittest.TestCase):
    def test_parse_ping(self):
        text = ("10 packets transmitted, 9 packets received, 10.0% packet loss\n"
                "round-trip min/avg/max/stddev = 10.0/25.0/60.0/15.0 ms")
        r = intel.parse_ping_output(text)
        self.assertEqual(r["packet_loss_pct"], 10.0)
        self.assertEqual(r["bottleneck_hint"], "packet_loss")

    def test_parse_unavailable(self):
        self.assertEqual(intel.parse_ping_output("")["status"], "unavailable")


class SelfHealTest(unittest.TestCase):
    def test_db_integrity(self):
        with tempfile.TemporaryDirectory() as d:
            db = os.path.join(d, "h.db")
            conn = sqlite3.connect(db); conn.execute("CREATE TABLE t(x)"); conn.commit(); conn.close()
            self.assertTrue(intel.db_integrity_check(db)["ok"])
            self.assertFalse(intel.db_integrity_check(os.path.join(d, "no.db"))["ok"])

    def test_corrupted_state_fallback(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "s.json")
            with open(p, "w") as fh: fh.write("{broken")
            self.assertEqual(intel.load_state_safe(p, {"a": 1}), {"a": 1})

    def test_circuit_breaker(self):
        state = {}
        for i in range(3):
            state = intel.circuit_record(state, "clean", False, 1000 + i)
        self.assertFalse(intel.circuit_breaker(state, "clean", 1100)["allowed"])
        self.assertTrue(intel.circuit_breaker(state, "clean", 1000 + 7200)["allowed"])
        state = intel.circuit_record(state, "clean", True, 2000)
        self.assertTrue(intel.circuit_breaker(state, "clean", 2001)["allowed"])

    def test_validate_config(self):
        self.assertFalse(intel.validate_config({"X": "a\x00b"})["ok"])
        self.assertTrue(intel.validate_config({"X": "1"})["ok"])


class SecurityTierTest(unittest.TestCase):
    def test_single_weak_never_quarantines(self):
        self.assertEqual(intel.security_confidence([])["action"], "record")
        self.assertEqual(intel.security_confidence(["new_listening_port"])["action"], "notify")

    def test_hard_plus_medium_quarantines(self):
        r = intel.security_confidence(["miner_pattern", "new_launch_agent"])
        self.assertEqual(r["action"], "quarantine")

    def test_single_hard_approval(self):
        self.assertEqual(intel.security_confidence(["reverse_shell"])["action"], "approval")


class DupIndexTest(unittest.TestCase):
    def test_lookup_and_invalidate(self):
        idx = intel.dup_index_update({}, "/a/f", 100, 1000.0, "abc")
        self.assertEqual(intel.dup_index_lookup(idx, "/a/f", 100, 1000.0), "abc")
        self.assertIsNone(intel.dup_index_lookup(idx, "/a/f", 101, 1000.0))
        self.assertIsNone(intel.dup_index_lookup(idx, "/a/f", 100, 2000.0))


class LifecycleTest(unittest.TestCase):
    def test_bounded_append(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "l.jsonl")
            for i in range(50):
                intel.append_lifecycle(intel.lifecycle_record("x", {"act": i}, now=i),
                                       path=p, max_bytes=500)
            self.assertLessEqual(os.path.getsize(p), 1500)
            with open(p) as fh:
                rec = json.loads(fh.readlines()[-1])
            self.assertEqual(rec["action"], "x")


class DashboardTest(unittest.TestCase):
    def test_labels_unavailable(self):
        s = intel.dashboard_section({})
        self.assertEqual(s["security_alerts"]["kind"], "unavailable")
        s2 = intel.dashboard_section({"security_alerts": 2})
        self.assertEqual(s2["security_alerts"]["kind"], "observed")


class ProtectedAppsTest(unittest.TestCase):
    def test_protected_never_quit_candidate(self):
        allow = pp.load_ram_guard_allowlist("/nonexistent.json", create_default=False)
        for name in ("Codex", "ChatGPT", "Cursor", "Antigravity", "Muse"):
            row = {"name": name, "phys_footprint_mb": 4000, "idle_seconds": 9999}
            self.assertTrue(pp._is_protected(row), name)


class IncidentRegressionTest(unittest.TestCase):
    """21-file incident: project trees excluded, similar screenshots kept."""
    def test_project_dir_detected(self):
        with tempfile.TemporaryDirectory() as d:
            proj = os.path.join(d, "proj"); os.makedirs(proj)
            with open(os.path.join(proj, ".git"), "w") as fh: fh.write("gitdir: x")
            self.assertTrue(pp._is_project_dir(proj))

    def test_similar_screenshot_not_visual_dup(self):
        # dHash distance 4 (similar game screenshots) must not pair at <=3 gate
        a = 0b1010101010101010
        b = a ^ 0b1111  # hamming 4
        self.assertEqual(pp.hamming(a, b), 4)
        self.assertGreater(pp.hamming(a, b), 3)


class CycleTest(unittest.TestCase):
    def test_cycle_report_only_and_state(self):
        with tempfile.TemporaryDirectory() as d:
            procs = {"top_apps": [{"name": "Xcode", "phys_footprint_mb": 900}]}
            r = intel.intelligence_cycle(now=1000, processes=procs,
                                         telemetry={"battery_pct": 80,
                                                    "disk_free_gb": 340.5,
                                                    "disk_total_gb": 512},
                                         state_path=os.path.join(d, "s.json"),
                                         lifecycle_path=os.path.join(d, "l.jsonl"))
            self.assertFalse(r["paused"])
            self.assertTrue(os.path.isfile(os.path.join(d, "s.json")))


if __name__ == "__main__":
    unittest.main()
