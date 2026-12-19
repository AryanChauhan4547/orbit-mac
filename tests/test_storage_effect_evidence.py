"""Storage effect direction uses the measured quantity, not a global lower-is-better rule."""
import json
from pathlib import Path
import sys
import tempfile
import time
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from sys_optimizer import core, dashboard, perf_plus as pp, resources


class StorageEvidenceTests(unittest.TestCase):
    def test_more_free_capacity_is_better_and_less_is_a_regression(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = core.open_writer_db(str(Path(tmp) / "metrics.db"))
            self.addCleanup(db.close)
            for before, after, label in ((100, 150, "improved"), (150, 100, "regression"),
                                         (100, 100, "no_change"), (None, 100, "insufficient_evidence")):
                with self.subTest(before=before, after=after):
                    out = resources.record_m5_effectiveness(
                        db, "housekeeping_light", "unlink_allowlisted",
                        {"metric": "disk_free_bytes", "value": before},
                        {"metric": "disk_free_bytes", "value": after})
                    self.assertEqual(out["verdict"], label)
                    saved = db.execute("SELECT pre_metric_json,post_metric_json,delta_summary "
                                       "FROM effectiveness_log ORDER BY id DESC LIMIT 1").fetchone()
                    self.assertEqual(json.loads(saved[0])["metric"], "disk_free_bytes")
                    self.assertEqual(json.loads(saved[1])["value"], after)
                    self.assertTrue(saved[2].startswith(label))

    def test_plans_staging_legacy_and_observed_volume_delta_are_separate(self):
        lines = [
            "2026-12-18 10:00:00 | free=35% | actions=auto_clean:2GB,dup_clean:3files:8MB,dup_img_clean:2:4MB",
            "2026-12-18 10:05:00 | free=35% | actions=dup_plan:exact:3files:900bytes,dup_plan:image:1files:500bytes",
            "2026-12-18 10:10:00 | free=35% | actions=dup_staged:exact:1files:100bytes,auto_clean_staged:18bytes",
            "2026-12-18 10:15:00 | free=35% | actions=hk_removed:200bytes,hk_volume_delta:-40bytes",
            "2026-12-18 10:20:00 | free=35% | actions=noop | culprit=hk_removed:999999bytes",
        ]
        out = pp.build_weekly_summary(lines, now=time.mktime(time.strptime("2026-12-18 11:00:00", "%Y-%m-%d %H:%M:%S")))
        self.assertIsNone(out["space_freed_mb"])
        self.assertEqual(out["storage"]["legacy_unverified_events"], 3)
        self.assertEqual(out["storage"]["recorded_cleanup_bytes"], 200)
        self.assertEqual(out["storage"]["observed_volume_delta_bytes"], -40)
        self.assertEqual(out["storage"]["cache_staged_bytes"], 18)
        self.assertEqual(out["duplicates"]["exact_files"], 1)
        self.assertEqual(out["duplicates"]["exact_staged_bytes"], 100)
        self.assertEqual(out["duplicates"]["image_files"], 0)
        self.assertEqual(out["duplicates"]["exact_planned_files"], 3)
        self.assertEqual(out["duplicates"]["image_planned_bytes"], 500)
        self.assertIn("no files", dashboard.explain_action("auto_clean_report:5MB").lower())

    def test_old_adapter_does_not_create_cleanup_evidence_without_verified_moves(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = pp.auto_clean_cycle(now=2_000_000_000, cfg={}, state_path=str(Path(tmp)/"state.json"),
                scan_fn=lambda **kw: {"items":[{"path": "/fake/cache", "category": "yarn_cache",
                                                 "size_bytes": 50, "age_days": 60}]},
                apply_fn=lambda *a, **kw: {"freed_bytes": 100, "staged_bytes": 50, "moved": []})
            self.assertEqual(out["applied"]["freed_bytes"], 0)
            self.assertEqual(out["applied"]["staged_bytes"], 0)
            self.assertEqual(out["actions"], [])
