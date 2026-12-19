"""Storage effect direction uses the measured quantity, not a global lower-is-better rule."""
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from sys_optimizer import core, resources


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
