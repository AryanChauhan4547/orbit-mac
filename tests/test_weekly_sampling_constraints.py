"""Synthetic legacy-log checks, not real scheduling or release evidence."""
import sys
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from sys_optimizer import perf_plus as pp

END = 1_800_000_000
STEP = 300
INTERVALS = 7 * 24 * 60 * 60 // STEP


def line(epoch, action="noop"):
    stamp = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(epoch))
    return f"{stamp} | free=35% | p=1 | swap=0M | disk=200G(30%) | batt=90% | therm=nominal | actions={action}"


class LegacyCoverageConstraints(unittest.TestCase):
    def test_full_synthetic_bins_do_not_prove_build_or_optimization(self):
        rows = [line(END - i * STEP) for i in range(INTERVALS)]
        result = pp.build_weekly_summary(rows, now=END)
        self.assertEqual(result["coverage"]["observed_intervals"], INTERVALS)
        self.assertEqual(result["coverage"]["status"], "complete")
        self.assertFalse(result["coverage"]["release_attributed"])
        self.assertFalse(result["coverage"]["proves_optimization"])
        self.assertIsNone(result["space_freed_mb"])

    def test_twenty_four_missing_bins_are_partial_not_zero_measurements(self):
        rows = [line(END - i * STEP) for i in range(INTERVALS)
                if not 500 <= i < 524]
        result = pp.build_weekly_summary(rows, now=END)
        self.assertEqual(result["coverage"]["observed_intervals"], INTERVALS - 24)
        self.assertEqual(result["coverage"]["status"], "partial")
        self.assertIsNone(result["space_freed_mb"])

    def test_multiple_timestamps_within_one_bin_never_inflate_bins(self):
        result = pp.build_weekly_summary([line(END), line(END - 120)], now=END)
        self.assertEqual(result["coverage"]["observed_cycles"], 2)
        self.assertEqual(result["coverage"]["observed_intervals"], 1)
        self.assertEqual(result["coverage"]["status"], "partial")

    def test_conflicting_same_second_excludes_that_second(self):
        rows = [line(END - i * STEP) for i in range(INTERVALS)]
        rows.append(line(END, "some_different_action"))
        result = pp.build_weekly_summary(rows, now=END)
        self.assertEqual(result["coverage"]["conflicting_seconds"], 1)
        self.assertEqual(result["coverage"]["observed_intervals"], INTERVALS - 1)
        self.assertEqual(result["coverage"]["status"], "partial")


if __name__ == "__main__":
    unittest.main()
