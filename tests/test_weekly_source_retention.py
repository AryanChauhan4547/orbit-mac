"""Retention observations from inert in-memory SQLite, never Mac evidence."""
import sqlite3
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from sys_optimizer import core

END = 1_800_000_000
STEP = 300
INTERVALS = 7 * 24 * 60 * 60 // STEP


class WeeklySQLiteRetentionFixture(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.executescript(core._SCHEMA_SQL)
        self.db.executemany(
            "INSERT INTO telemetry_samples(epoch, ts_iso, payload_json) VALUES(?,?,?)",
            ((END - i * STEP, "synthetic", "{}") for i in range(INTERVALS)),
        )

    def counts(self):
        return self.db.execute(
            "SELECT COUNT(*), COUNT(DISTINCT epoch) FROM telemetry_samples"
        ).fetchone()

    def test_default_can_retain_2016_distinct_synthetic_timestamps(self):
        core.prune_retention(self.db, {}, now=END)
        self.assertEqual(self.counts(), (INTERVALS, INTERVALS))
        # This generated payload contains no attribution: row count alone is
        # not proof of source, build, or cycle completion. Do not require the
        # production schema to stay missing those fields in future versions.
        payloads = self.db.execute(
            "SELECT DISTINCT payload_json FROM telemetry_samples"
        ).fetchall()
        self.assertEqual(payloads, [("{}",)])

    def test_short_retention_drops_older_observations(self):
        core.prune_retention(self.db, {"RETENTION_DAYS": 1}, now=END)
        # The cutoff is inclusive: now plus all 288 prior five-minute points.
        self.assertEqual(self.counts(), (289, 289))

    def test_duplicates_can_evict_distinct_bins_under_row_limit(self):
        self.db.executemany(
            "INSERT INTO telemetry_samples(epoch, ts_iso, payload_json) VALUES(?,?,?)",
            ((END, "synthetic-repeat", "{}") for _ in range(10_000)),
        )
        core.prune_retention(self.db, {}, now=END)
        self.assertEqual(self.counts(), (10_000, 1))


if __name__ == "__main__":
    unittest.main()
