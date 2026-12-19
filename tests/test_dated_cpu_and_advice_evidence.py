"""Generated CPU timestamps, advice text, and existing cooldown behavior only."""
import copy
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from sys_optimizer import cli, dashboard, intelligence, resources
from test_runaway_cpu_evidence import ROOT, AGENT, APP, row, cli_text, fixture_snap, generated_census

NOW = 1_801_500_000
PREV = {"user": 200, "sys": 40, "idle": 200, "nice": 0}
CURRENT = {"host_ticks": {**PREV, "idle": 250},
           "per_core_ticks": [{"core": 0, **PREV, "idle": 240}]}


def seed_database():
    db = sqlite3.connect(":memory:")
    db.row_factory = sqlite3.Row
    db.execute("CREATE TABLE mach_cpu_baseline(id INTEGER PRIMARY KEY, epoch INTEGER, user_ticks INTEGER, "
               "sys_ticks INTEGER, idle_ticks INTEGER, nice_ticks INTEGER, per_core_json TEXT)")
    return db


def seed_baseline(db, epoch):
    db.execute("INSERT OR REPLACE INTO mach_cpu_baseline VALUES(1,?,?,?,?,?,?)",
               (epoch, PREV["user"], PREV["sys"], PREV["idle"], PREV["nice"], json.dumps([{"core": 0, **PREV}])))


class CpuSampleChronology(unittest.TestCase):
    def setUp(self):
        self.db = seed_database()
        self.addCleanup(self.db.close)

    def display(self, *, acquired=None, live=False):
        raw = copy.deepcopy(CURRENT)
        with (mock.patch.object(resources.time, "time", return_value=NOW),
              mock.patch.object(resources.time, "sleep", side_effect=AssertionError("must not add fallback")),
              mock.patch.object(resources, "get_host_cpu_ticks", side_effect=AssertionError("no host probe")),
              mock.patch.object(resources, "get_per_core_cpu_ticks", side_effect=AssertionError("no core probe"))):
            data = resources.compute_cpu_usage(raw, ro_conn=self.db, sample_if_missing=live, sample_epoch=acquired)
        self.assertEqual(raw, CURRENT)
        return data

    def assert_unavailable(self, data, why):
        self.assertEqual(data["source"], "unavailable")
        self.assertEqual(data["baseline_status"], why)
        self.assertIsNone(data["baseline_age_seconds"])
        self.assertIsNone(data["busy_pct"])
        self.assertEqual(data["cores"], [{"core": 0}])

    def test_future_and_same_second_baseline_never_used_or_sampled_again(self):
        for recorded in (NOW + 30, NOW):
            seed_baseline(self.db, recorded)
            for live in (False, True):
                with self.subTest(recorded=recorded, live=live):
                    self.assert_unavailable(self.display(live=live), "not_earlier")

    def test_compare_against_current_acquisition_not_a_later_render_time(self):
        seed_baseline(self.db, NOW - 10)
        self.assert_unavailable(self.display(acquired=NOW - 20), "not_earlier")
        value = self.display(acquired=NOW - 5)
        self.assertEqual(value["baseline_age_seconds"], 5)
        self.assertEqual(value["busy_pct"], 0.0)
        self.assert_unavailable(self.display(acquired=NOW + 1), "timestamp_unverified")

    def test_only_a_real_earlier_idle_delta_yields_observed_zero(self):
        seed_baseline(self.db, NOW - 30)
        value = self.display()
        self.assertEqual(value["source"], "sqlite_baseline")
        self.assertEqual(value["baseline_status"], "earlier")
        self.assertEqual(value["baseline_age_seconds"], 30)
        self.assertEqual(value["busy_pct"], 0.0)
        self.assertEqual(value["cores"][0]["busy_pct"], 0.0)

    def test_unknown_baseline_timestamp_is_not_a_substitute_observation(self):
        for recorded in (None, 0, "bad-timestamp"):
            with self.subTest(recorded=recorded):
                seed_baseline(self.db, recorded)
                self.assert_unavailable(self.display(live=True), "timestamp_unverified")

    def test_existing_missing_baseline_fallback_is_unchanged(self):
        raw = copy.deepcopy(CURRENT)
        after = {**CURRENT["host_ticks"], "idle": 300}
        per_core = [{"core": 0, **CURRENT["per_core_ticks"][0], "idle": 280}]
        with (mock.patch.object(resources.time, "time", return_value=NOW),
              mock.patch.object(resources.time, "sleep") as delay,
              mock.patch.object(resources, "get_host_cpu_ticks", return_value=after) as host,
              mock.patch.object(resources, "get_per_core_cpu_ticks", return_value=per_core) as cores):
            data = resources.compute_cpu_usage(raw, ro_conn=self.db)
        delay.assert_called_once_with(0.08)
        host.assert_called_once_with()
        cores.assert_called_once_with()
        self.assertEqual(data["source"], "live_sample")
        self.assertEqual(data["busy_pct"], 0.0)
        self.assertEqual(raw["host_ticks"], after)


class CpuEffectAndAdviceEvidence(unittest.TestCase):
    def test_cli_rejects_nonfinite_cpu_numbers_and_keeps_true_zero(self):
        for invalid in ("nan", "inf", "-inf"):
            with self.subTest(invalid=invalid):
                snap = fixture_snap(generated_census((ROOT, AGENT, row(APP, invalid))))
                snap["cpu_usage"]["busy_pct"] = float(invalid)
                snap["cpu_usage"]["user_pct"] = 0
                snap["cpu_usage"]["cores"][1]["busy_pct"] = float(invalid)
                snap["telemetry"]["cpu"]["load_1m"] = float(invalid)
                text = cli_text("performance", snap)
                self.assertIn("busy=unavailable user=0%", text)
                self.assertIn("C0:0%, C1:unavailable", text)
                self.assertIn("CPU unavailable", text)
                self.assertIn("Load Avg  : unavailable, 1.10, 1.20", text)
                self.assertNotIn(invalid+"%", text.lower())

    def test_one_reported_sample_never_becomes_a_sustained_notification(self):
        sample = generated_census((ROOT, AGENT, row(APP, "159")))
        seen = []
        with tempfile.TemporaryDirectory(prefix="orbit-cpu-advice-") as tmp, mock.patch.object(
                intelligence, "emergency_stop_active", return_value=False):
            res = intelligence.intelligence_cycle(now=NOW, processes=sample,
                notify_fn=lambda title, body: seen.append((title, body)) or True,
                state_path=str(Path(tmp, "state.json")), lifecycle_path=str(Path(tmp, "cycle.jsonl")))
        self.assertEqual(res["actions"], ["runaway_cpu:OrbitReview.app"])
        self.assertEqual(res["notified"], 1)
        self.assertEqual(len(seen), 1)
        _, body = seen[0]
        self.assertIn("159% CPU in the reported process sample", body)
        self.assertIn("Notify-only", body)
        self.assertNotIn("sustained", body.lower())
        self.assertNotIn("across cycles", dashboard.explain_action(res["actions"][0]).lower())
        self.assertIn("reported process sample", dashboard.explain_action(res["actions"][0]))
        # Existing explicit history-count eligibility is not modified.
        row_history = {"top_apps": [{"name": "fixture", "cpu_pct": 159, "sustained": 1}]}
        self.assertEqual(intelligence.runaway_cpu(row_history), [])
        row_history["top_apps"][0]["sustained"] = 3
        self.assertEqual(intelligence.runaway_cpu(row_history)[0]["action"], "notify_only")

    def test_corrected_copy_keeps_preexisting_dedupe_key_and_cooldown(self):
        sample = generated_census((ROOT, AGENT, row(APP, "159")))
        sender = mock.Mock(return_value=True)
        old = ("OrbitReview.app at 159% CPU sustained. Notify-only: Orbit never "
               "interrupts active work; check/restart it when convenient.")
        with tempfile.TemporaryDirectory(prefix="orbit-cpu-cooldown-") as tmp, mock.patch.object(
                intelligence, "emergency_stop_active", return_value=False):
            status = str(Path(tmp, "statuses.json"))
            previous = cli._deduped_notify_fn("intelligence", "high", send_fn=sender,
                                             state_path=status, now_fn=lambda: NOW)
            self.assertTrue(previous("Orbit: runaway CPU", old))
            persisted = Path(status).read_bytes()

            suppressed = cli._deduped_notify_fn("intelligence", "high", send_fn=sender,
                                               state_path=status, now_fn=lambda: NOW + 12)
            options = {"processes": sample, "state_path": str(Path(tmp, "state.json")),
                       "lifecycle_path": str(Path(tmp, "cycle.jsonl"))}
            result = intelligence.intelligence_cycle(now=NOW + 12, notify_fn=suppressed, **options)
            self.assertEqual(result["actions"], ["runaway_cpu:OrbitReview.app"])
            self.assertEqual(result["notified"], 0)
            self.assertEqual(sender.call_count, 1)
            self.assertEqual(Path(status).read_bytes(), persisted)

            after = cli._deduped_notify_fn("intelligence", "high", send_fn=sender,
                                          state_path=status, now_fn=lambda: NOW + 3601)
            result = intelligence.intelligence_cycle(now=NOW + 3601, notify_fn=after, **options)
            self.assertEqual(result["notified"], 1)
            self.assertEqual(sender.call_count, 2)
            self.assertIn("in the reported process sample", sender.call_args.args[1])
            self.assertNotIn("sustained", sender.call_args.args[1])
            self.assertEqual(set(json.loads(Path(status).read_text())["seen"]),
                             set(json.loads(persisted)["seen"]))


if __name__ == "__main__":
    unittest.main()
