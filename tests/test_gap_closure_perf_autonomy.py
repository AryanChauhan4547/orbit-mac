"""Gap-closure: performance/efficiency + autonomy conversions.

Synthetic data only. Covers: lazy heavy imports, threading instead of
concurrent.futures on the cycle path, pmset-assertions skip, weekly
summary due-check, heavy-scan deferral gate (charging/sleep-wake),
intelligence notifications actually firing (runaway/leak/drain),
storage-prediction early Tier-A clean, and protected-app invariants
(notify-only findings never quit anything).
"""
import json
import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from sys_optimizer import cli, intelligence as intel, perf_plus as pp  # noqa: E402
from sys_optimizer import power  # noqa: E402

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))


def run_fresh(code):
    env = dict(os.environ, PYTHONPATH=os.path.join(REPO, "src"))
    return subprocess.run([sys.executable, "-c", code], capture_output=True,
                          text=True, env=env, timeout=60)


class LazyImportTest(unittest.TestCase):
    def test_perf_plus_import_loads_no_gzip_or_socket(self):
        r = run_fresh("import sys; import sys_optimizer.perf_plus; "
                      "print('gzip' in sys.modules, 'socket' in sys.modules)")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip(), "False False")

    def test_dev_env_import_loads_no_socket(self):
        r = run_fresh("import sys; import sys_optimizer.dev_env; "
                      "print('socket' in sys.modules)")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip(), "False")

    def test_cli_import_loads_no_concurrent_futures(self):
        r = run_fresh("import sys; import sys_optimizer.cli; "
                      "print('concurrent.futures' in sys.modules)")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip(), "False")

    def test_lazy_functions_still_work(self):
        # struct (DNS packet + BMP), gzip (rotation) load on demand.
        self.assertTrue(pp._dns_query_packet("example.com"))
        self.assertIsNone(pp._parse_bmp_gray(b"not a bmp"))
        with tempfile.TemporaryDirectory() as d:
            log = os.path.join(d, "x.log")
            with open(log, "w") as fh:
                fh.write("y" * 100)
            res = pp.rotate_log(log, max_bytes=10, keep=2)
            self.assertTrue(res["rotated"])
            self.assertTrue(os.path.isfile(log + ".1.gz"))


class PowerAssertionsSkipTest(unittest.TestCase):
    TEL = {"power": {"on_battery": True, "battery_pct": 50,
                     "low_power_mode": 0},
           "sysload": {"thermal_healthy": True},
           "memory": {"vm_pressure_level": 1},
           "disk": {"critical": False}}

    def test_skip_assertions_saves_one_subprocess(self):
        calls = []
        orig = power.run_cmd
        power.run_cmd = lambda cmd, timeout=3.0, text=True: (
            calls.append(cmd[0]) or (1, "", ""))
        try:
            full = power.collect_power_detail(
                self.TEL, processes={"top_cpu": []}, ro_conn=None,
                cfg={"IDLE_SECONDS": 90, "LOW_BATT_IDLE_SECONDS": 30})
            full_calls = list(calls)
            calls.clear()
            light = power.collect_power_detail(
                self.TEL, processes={"top_cpu": []}, ro_conn=None,
                cfg={"IDLE_SECONDS": 90, "LOW_BATT_IDLE_SECONDS": 30},
                include_assertions=False,
                last_seen_epoch=1000)
        finally:
            power.run_cmd = orig
        self.assertIn("pmset", full_calls)
        self.assertNotIn("pmset", calls)
        self.assertEqual(len(calls), len(full_calls) - 1)
        self.assertEqual(light["assertions"]["kind"], "skipped_run_cycle")
        # sleep/wake now receives a real last-seen epoch
        self.assertNotEqual(light["sleep_wake"]["kind"], "unavailable")
        self.assertEqual(full["sleep_wake"]["kind"], "unavailable")


class WeeklyDueTest(unittest.TestCase):
    def test_due_check(self):
        with tempfile.TemporaryDirectory() as d:
            state = os.path.join(d, "state.json")
            self.assertTrue(pp.weekly_summary_due(1_000_000, state))
            with open(state, "w") as fh:
                json.dump({"last_weekly_summary_epoch": 1_000_000}, fh)
            self.assertFalse(pp.weekly_summary_due(1_000_300, state))
            self.assertTrue(pp.weekly_summary_due(
                1_000_000 + pp.WEEKLY_SUMMARY_SEC, state))


def snap_with(charging=None, wake=None, critical=False):
    detail = {}
    if charging is not None:
        detail["charging_recommendation"] = charging
    if wake is not None:
        detail["sleep_wake"] = wake
    return {"telemetry": {"disk": {"critical": critical}},
            "battery_detail": detail}


class HeavyDeferralGateTest(unittest.TestCase):
    def test_charging_below_80_defers(self):
        rec = power.recommend_charging_profile(
            on_battery=False, is_charging=True, external_connected=True,
            battery_pct=50)
        gate = cli._heavy_scan_deferral(snap_with(charging=rec), {})
        self.assertTrue(gate["defer"])
        self.assertEqual(gate["reason"], "AC-Charging")

    def test_low_battery_and_thermal_and_unknown_defer(self):
        for rec in (
                power.recommend_charging_profile(on_battery=True,
                                                 battery_pct=20),
                power.recommend_charging_profile(
                    on_battery=False, external_connected=True,
                    battery_pct=100, thermal_healthy=False),
                power.recommend_charging_profile()):  # unknown: fail-closed
            self.assertTrue(
                cli._heavy_scan_deferral(snap_with(charging=rec), {})["defer"],
                rec)

    def test_ac_charged_and_healthy_battery_allow(self):
        for rec in (
                power.recommend_charging_profile(
                    on_battery=False, external_connected=True,
                    battery_pct=100, fully_charged=True),
                power.recommend_charging_profile(on_battery=True,
                                                 battery_pct=90)):
            self.assertFalse(
                cli._heavy_scan_deferral(snap_with(charging=rec), {})["defer"],
                rec)

    def test_post_wake_defers_then_expires(self):
        wake = power.sleep_wake_status(1000, now=1000 + 8 * 3600)
        self.assertTrue(cli._heavy_scan_deferral(
            snap_with(wake=wake), {})["defer"])
        expired = power.sleep_wake_status(
            1000, now=1000 + 8 * 3600,
            wake_detected_epoch=1000 + 8 * 3600 - 660)
        self.assertFalse(cli._heavy_scan_deferral(
            snap_with(wake=expired), {})["defer"])

    def test_overrides_manual_critical_killswitch_missing(self):
        rec = power.recommend_charging_profile(on_battery=True,
                                               battery_pct=10)
        self.assertFalse(cli._heavy_scan_deferral(
            snap_with(charging=rec), {}, manual=True)["defer"])
        self.assertFalse(cli._heavy_scan_deferral(
            snap_with(charging=rec, critical=True), {})["defer"])
        self.assertFalse(cli._heavy_scan_deferral(
            snap_with(charging=rec),
            {"PERF_PLUS_HEAVY_DEFER": "0"})["defer"])
        self.assertFalse(cli._heavy_scan_deferral({}, {})["defer"])


class IntelligenceNotifyTest(unittest.TestCase):
    def _cycle(self, d, **kw):
        notes = []
        res = intel.intelligence_cycle(
            notify_fn=lambda t, b: notes.append((t, b)) or True,
            state_path=os.path.join(d, "state.json"),
            lifecycle_path=os.path.join(d, "life.jsonl"), **kw)
        return res, notes

    def test_runaway_cpu_actually_notifies_notify_only(self):
        with tempfile.TemporaryDirectory() as d:
            res, notes = self._cycle(
                d, now=100000,
                processes={"top_apps": [
                    {"name": "Codex", "phys_footprint_mb": 2000,
                     "cpu_pct": 220}]},
                telemetry={"battery_pct": 90, "on_battery": False})
            self.assertIn("runaway_cpu:Codex", res["actions"])
            self.assertEqual(res["notified"], 1)
            self.assertIn("Notify-only", notes[0][1])

    def test_battery_drain_anomaly_notifies_and_returns_status(self):
        with tempfile.TemporaryDirectory() as d:
            state = {"battery_samples": [[i * 300, 100 - i * 2]
                                         for i in range(12)]}
            with open(os.path.join(d, "state.json"), "w") as fh:
                json.dump(state, fh)
            res, notes = self._cycle(
                d, now=12 * 300,
                telemetry={"battery_pct": 74, "on_battery": True},
                processes={"top_apps": []})
            self.assertIn("battery_drain_anomaly", res["actions"])
            self.assertEqual(res["battery_drain"]["status"], "anomaly")
            self.assertTrue(any("drain" in t.lower() for t, _ in notes))

    def test_charging_samples_do_not_mask_or_trigger_drain(self):
        with tempfile.TemporaryDirectory() as d:
            state = {"battery_samples": [[i * 300, 100 - i * 2]
                                         for i in range(12)]}
            with open(os.path.join(d, "state.json"), "w") as fh:
                json.dump(state, fh)
            res, notes = self._cycle(
                d, now=12 * 300,
                telemetry={"battery_pct": 80, "on_battery": False},
                processes={"top_apps": []})
            self.assertNotIn("battery_drain_anomaly", res["actions"])
            self.assertEqual(notes, [])

    def test_storage_prediction_returned_for_early_clean(self):
        with tempfile.TemporaryDirectory() as d:
            state = {"storage_samples": [[i * 3600, 400 + i * 2]
                                         for i in range(24)]}
            with open(os.path.join(d, "state.json"), "w") as fh:
                json.dump(state, fh)
            res, _ = self._cycle(
                d, now=24 * 3600,
                telemetry={"disk_free_gb": 52, "disk_total_gb": 500},
                processes={"top_apps": []})
            pred = res["storage_prediction"]
            self.assertEqual(pred["status"], "growing")
            self.assertLessEqual(pred["days_until_full"], 7)


class EarlyAutoCleanTest(unittest.TestCase):
    def test_force_due_bypasses_only_the_clock(self):
        with tempfile.TemporaryDirectory() as d:
            state = os.path.join(d, "state.json")
            now = 1_000_000
            with open(state, "w") as fh:
                json.dump({"last_auto_clean_epoch": now - 3600,
                           "last_weekly_epoch": now - 3600}, fh)
            item = {"path": os.path.join(d, "cache", "node_modules"),
                    "category": "node_modules", "age_days": 60,
                    "size_bytes": 10 * 1024 * 1024}
            scan = lambda now=None, max_total_bytes=None: {  # noqa: E731
                "items": [item]}
            applied = []
            apply_fn = lambda manifest, confirm=False, now=None: (  # noqa: E731
                applied.append(manifest) or
                {"freed_bytes": item["size_bytes"]})
            # Not due, no force: nothing runs.
            res = pp.auto_clean_cycle(now=now, cfg={}, state_path=state,
                                      scan_fn=scan, apply_fn=apply_fn)
            self.assertFalse(res["ran"])
            self.assertEqual(applied, [])
            # Storage-prediction urgency: runs, Tier-A only, clock resets.
            res = pp.auto_clean_cycle(now=now, cfg={}, state_path=state,
                                      scan_fn=scan, apply_fn=apply_fn,
                                      force_due=True)
            self.assertTrue(res["ran"])
            self.assertEqual(res["kind"], "storage_prediction")
            self.assertEqual(len(applied), 1)
            with open(state) as fh:
                saved = json.load(fh)
            self.assertEqual(saved["last_auto_clean_epoch"], now)
            # Config off still wins over force_due.
            res = pp.auto_clean_cycle(
                now=now + 10, cfg={"PERF_PLUS_AUTO_CLEAN": "0"},
                state_path=state, scan_fn=scan, apply_fn=apply_fn,
                force_due=True)
            self.assertFalse(res["ran"])
            self.assertEqual(len(applied), 1)


if __name__ == "__main__":
    unittest.main()
