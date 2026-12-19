"""Dashboard regeneration wiring: the normal cycle must keep
dashboard.html fresh (it previously only changed on explicit --gui
and went stale for days). Covers throttle, atomic write, emergency
vs safe-mode handling, fail-safe behaviour, freshness metadata, and
the cli cycle helper. Synthetic data only, temp dirs only.
"""
import json
import os
import re
import sys
import tempfile
import unittest
from unittest import mock

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(REPO_ROOT, "src"))
from sys_optimizer import cli, dashboard  # noqa: E402

NOW = 1_800_000_000.0


def _snapshot(epoch=NOW):
    return {
        "version": "3.0.0",
        "epoch": epoch,
        "timestamp": "2027-01-15T08:00:00Z",
        "health_score": {"total": 85, "grade": "A", "categories": {}},
        "telemetry": {
            "epoch": epoch, "timestamp": "2027-01-15T08:00:00Z",
            "memory": {"free_pct": 40, "total_gib": 16},
            "disk": {"avail_gib": 300, "capacity_pct": 40},
            "cpu": {"load_1m": 1.0}, "power": {"battery_pct": 80},
            "sysload": {"thermal": "nominal"},
        },
        "processes": {"top_coalitions": []},
    }


def _meta(html_text):
    m = re.search(r'"dashboard_meta":(\{.*?\}),"adaptive"', html_text)
    assert m, "dashboard_meta not embedded"
    return json.loads(m.group(1))


class RefreshDueTest(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.td.name, "dashboard.html")

    def tearDown(self):
        self.td.cleanup()

    def _write_old(self, age_sec, size=5000):
        with open(self.path, "w") as fh:
            fh.write("x" * size)
        os.utime(self.path, (NOW - age_sec, NOW - age_sec))

    def test_missing_is_due(self):
        d = dashboard.dashboard_refresh_due(path=self.path, now_epoch=NOW)
        self.assertTrue(d["due"])
        self.assertEqual(d["reason"], "missing")
        self.assertEqual(d["interval_sec"], 900)

    def test_fresh_file_throttled_stale_file_due(self):
        self._write_old(60)
        d = dashboard.dashboard_refresh_due(path=self.path, now_epoch=NOW)
        self.assertFalse(d["due"])
        self.assertEqual(d["reason"], "throttled")
        self._write_old(901)
        d = dashboard.dashboard_refresh_due(path=self.path, now_epoch=NOW)
        self.assertTrue(d["due"])
        self.assertEqual(d["reason"], "stale")

    def test_truncated_and_future_dated_are_due(self):
        self._write_old(10, size=12)
        d = dashboard.dashboard_refresh_due(path=self.path, now_epoch=NOW)
        self.assertTrue(d["due"])
        self.assertEqual(d["reason"], "truncated_or_placeholder")
        self._write_old(-3600)
        d = dashboard.dashboard_refresh_due(path=self.path, now_epoch=NOW)
        self.assertTrue(d["due"])
        self.assertEqual(d["reason"], "future_dated")

    def test_interval_config_bounded(self):
        for raw, want in ((1, 60), (300, 300), (10 ** 9, 86400),
                          ("junk", 900), (None, 900)):
            cfg = {"ORBIT_DASHBOARD_REFRESH_INTERVAL_SEC": raw}
            d = dashboard.dashboard_refresh_due(
                cfg=cfg, path=self.path, now_epoch=NOW)
            self.assertEqual(d["interval_sec"], want, raw)

    def test_disabled_and_bad_flag_never_due(self):
        d = dashboard.dashboard_refresh_due(
            cfg={"ORBIT_DASHBOARD_REFRESH_ENABLED": 0},
            path=self.path, now_epoch=NOW)
        self.assertFalse(d["due"])
        self.assertEqual(d["reason"], "disabled_by_config")
        d = dashboard.dashboard_refresh_due(
            cfg={"ORBIT_DASHBOARD_REFRESH_ENABLED": "maybe"},
            path=self.path, now_epoch=NOW)
        self.assertFalse(d["due"])
        self.assertTrue(d["reason"].startswith("safety_unverified"))

    def test_emergency_never_due_safe_mode_due(self):
        d = dashboard.dashboard_refresh_due(
            path=self.path, now_epoch=NOW,
            paused={"paused": True, "emergency_stop": True,
                    "reason": "emergency_stop"})
        self.assertFalse(d["due"])
        self.assertEqual(d["reason"], "emergency_stop")
        d = dashboard.dashboard_refresh_due(
            path=self.path, now_epoch=NOW,
            paused={"paused": True, "safe_mode": True,
                    "reason": "safe_mode"})
        self.assertTrue(d["due"])
        self.assertEqual(d["paused_reason"], "safe_mode")


class RefreshWriteTest(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.td.name, "sub", "dashboard.html")

    def tearDown(self):
        self.td.cleanup()

    def test_writes_atomically_with_freshness_meta(self):
        res = dashboard.refresh_dashboard_if_due(
            _snapshot(), {"telemetry": [], "cleanup_events": []},
            now_epoch=NOW, path=self.path)
        self.assertTrue(res["written"], res)
        self.assertGreater(res["bytes"], 50000)
        with open(self.path, encoding="utf-8") as fh:
            html_text = fh.read()
        meta = _meta(html_text)
        self.assertEqual(meta["generated_epoch"], NOW)
        self.assertEqual(meta["snapshot_epoch"], NOW)
        self.assertEqual(meta["source"], "auto_cycle")
        self.assertEqual(meta["refresh_interval_sec"], 900)
        self.assertEqual(meta["stale_after_sec"], 1800)
        self.assertIsNone(meta["paused_reason"])
        # The page itself computes and labels staleness.
        self.assertIn("Stale snapshot", html_text)
        self.assertIn("freshness unknown", html_text)
        self.assertNotIn("__EMBEDDED_JSON__", html_text)
        # No temp-file litter from the atomic write.
        self.assertEqual(os.listdir(os.path.dirname(self.path)),
                         ["dashboard.html"])

    def test_throttle_skips_and_history_not_fetched(self):
        dashboard.refresh_dashboard_if_due(
            _snapshot(), {}, now_epoch=NOW, path=self.path)
        os.utime(self.path, (NOW, NOW))
        fetched = []
        res = dashboard.refresh_dashboard_if_due(
            _snapshot(), now_epoch=NOW + 60, path=self.path,
            history_fn=lambda: fetched.append(1) or {})
        self.assertFalse(res["written"])
        self.assertEqual(res["reason"], "throttled")
        self.assertEqual(fetched, [])

    def test_safe_mode_writes_labelled_paused_emergency_skips(self):
        res = dashboard.refresh_dashboard_if_due(
            _snapshot(), {}, now_epoch=NOW, path=self.path,
            paused={"paused": True, "safe_mode": True,
                    "reason": "safe_mode"})
        self.assertTrue(res["written"], res)
        with open(self.path, encoding="utf-8") as fh:
            self.assertEqual(_meta(fh.read())["paused_reason"],
                             "safe_mode")
        os.utime(self.path, (NOW - 99999, NOW - 99999))
        with open(self.path, encoding="utf-8") as fh:
            before = fh.read()
        res = dashboard.refresh_dashboard_if_due(
            _snapshot(), {}, now_epoch=NOW, path=self.path,
            paused={"paused": True, "emergency_stop": True,
                    "reason": "emergency_stop"})
        self.assertFalse(res["written"])
        self.assertEqual(res["reason"], "emergency_stop")
        with open(self.path, encoding="utf-8") as fh:
            self.assertEqual(fh.read(), before)

    def test_empty_snapshot_never_overwrites(self):
        dashboard.refresh_dashboard_if_due(
            _snapshot(), {}, now_epoch=NOW, path=self.path)
        with open(self.path, encoding="utf-8") as fh:
            before = fh.read()
        for bad in (None, {}, {"health_score": {}}):
            res = dashboard.refresh_dashboard_if_due(
                bad, {}, now_epoch=NOW + 99999, path=self.path)
            self.assertFalse(res["written"])
            self.assertEqual(res["reason"], "snapshot_unavailable")
        with open(self.path, encoding="utf-8") as fh:
            self.assertEqual(fh.read(), before)

    def test_write_failure_is_fail_safe(self):
        blocker = os.path.join(self.td.name, "blocker")
        with open(blocker, "w") as fh:
            fh.write("file, not a directory")
        res = dashboard.refresh_dashboard_if_due(
            _snapshot(), {}, now_epoch=NOW,
            path=os.path.join(blocker, "dashboard.html"))
        self.assertFalse(res["ok"])
        self.assertFalse(res["written"])
        self.assertTrue(res["reason"].startswith("stat_failed"))

    def test_oversized_render_refused(self):
        snap = _snapshot()
        snap["blob"] = "y" * (dashboard.DASHBOARD_MAX_BYTES + 10)
        res = dashboard.refresh_dashboard_if_due(
            snap, {}, now_epoch=NOW, path=self.path)
        self.assertFalse(res["written"])
        self.assertEqual(res["reason"], "oversized_render")
        self.assertFalse(os.path.exists(self.path))

    def test_history_failure_still_writes(self):
        def boom():
            raise RuntimeError("db gone")
        res = dashboard.refresh_dashboard_if_due(
            _snapshot(), now_epoch=NOW, path=self.path, history_fn=boom)
        self.assertTrue(res["written"], res)


class CliCycleHelperTest(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.td.name, "dashboard.html")

    def tearDown(self):
        self.td.cleanup()

    def test_due_cycle_collects_full_snapshot(self):
        full = _snapshot()
        full["network"] = {"primary_interface": "en0"}
        with mock.patch.object(cli, "build_snapshot",
                               return_value=full) as build, \
                mock.patch.object(
                    cli, "_fetch_history_payload",
                    return_value={"telemetry": [],
                                  "cleanup_events": []}):
            res = cli._refresh_dashboard_cycle(
                object(), {}, _snapshot(), now_epoch=NOW,
                path=self.path)
        self.assertTrue(res["written"], res)
        build.assert_called_once()
        self.assertEqual(build.call_args[0][1]["mode"], "gui")
        with open(self.path, encoding="utf-8") as fh:
            html_text = fh.read()
        self.assertIn("en0", html_text)
        self.assertIsNone(_meta(html_text)["partial_reason"])

    def test_throttled_cycle_collects_nothing(self):
        with open(self.path, "w") as fh:
            fh.write("x" * 5000)
        os.utime(self.path, (NOW, NOW))
        with mock.patch.object(cli, "build_snapshot") as build:
            res = cli._refresh_dashboard_cycle(
                object(), {}, _snapshot(), now_epoch=NOW + 60,
                path=self.path)
        self.assertFalse(res["written"])
        self.assertEqual(res["reason"], "throttled")
        build.assert_not_called()

    def test_full_snapshot_failure_falls_back_partial(self):
        with mock.patch.object(cli, "build_snapshot",
                               side_effect=RuntimeError("probe died")), \
                mock.patch.object(
                    cli, "_fetch_history_payload",
                    return_value={"telemetry": [],
                                  "cleanup_events": []}):
            res = cli._refresh_dashboard_cycle(
                object(), {}, _snapshot(), now_epoch=NOW,
                path=self.path)
        self.assertTrue(res["written"], res)
        with open(self.path, encoding="utf-8") as fh:
            self.assertEqual(_meta(fh.read())["partial_reason"],
                             "full_snapshot_failed")

    def test_heavy_deferred_uses_cycle_snapshot_partial(self):
        with mock.patch.object(cli, "build_snapshot") as build, \
                mock.patch.object(
                    cli, "_fetch_history_payload",
                    return_value={"telemetry": [],
                                  "cleanup_events": []}):
            res = cli._refresh_dashboard_cycle(
                object(), {}, _snapshot(), now_epoch=NOW,
                heavy_deferred=True, path=self.path)
        self.assertTrue(res["written"], res)
        build.assert_not_called()
        with open(self.path, encoding="utf-8") as fh:
            self.assertEqual(_meta(fh.read())["partial_reason"],
                             "heavy_scans_deferred")

    def test_emergency_skips_without_collecting(self):
        with mock.patch.object(cli, "build_snapshot") as build:
            res = cli._refresh_dashboard_cycle(
                object(), {}, _snapshot(),
                paused={"paused": True, "emergency_stop": True,
                        "reason": "emergency_stop"},
                now_epoch=NOW, path=self.path)
        self.assertFalse(res["written"])
        self.assertEqual(res["reason"], "emergency_stop")
        build.assert_not_called()
        self.assertFalse(os.path.exists(self.path))

    def test_cycle_wiring_present(self):
        with open(os.path.join(
                REPO_ROOT, "src", "sys_optimizer", "cli.py"),
                encoding="utf-8") as fh:
            src = fh.read()
        self.assertIn("_refresh_dashboard_cycle(", src)
        self.assertIn('"dashboard_refreshed"', src)


if __name__ == "__main__":
    unittest.main()
