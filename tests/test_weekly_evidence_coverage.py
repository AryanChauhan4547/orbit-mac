"""A weekly schedule is not a week of evidence; no production reads/writes."""
from pathlib import Path
import json
import sqlite3
import sys
import tempfile
import time
import unittest
from unittest import mock
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from sys_optimizer import cli, core, perf_plus as pp
import test_integration_wiring as wiring

END = 1_800_000_000
STEP = 300
N = 7 * 86400 // STEP

def line(epoch, actions="noop", free=35):
    ts = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(epoch))
    return f"{ts} | free={free}% | p=1 | swap=0M | disk=200G(30%) | batt=90% | therm=nominal | actions={actions}"

class WeeklyCoverage(unittest.TestCase):
    def test_manual_work_is_never_inferred_from_activity_coverage_or_approval_count(self):
        for coverage, rows in (("unavailable", []), ("partial", [line(END)]),
                               ("complete", [line(END-i*STEP) for i in range(N)])):
            for supplied, expected in ((0, 0), (3, 3), (None, None), (True, None), (-1, None),
                                       ("0", None)):
                with self.subTest(coverage=coverage, supplied=supplied):
                    out = pp.build_weekly_summary(rows, supplied, END)
                    self.assertEqual(out["coverage"]["status"], coverage)
                    self.assertEqual(out["pending_approvals"], expected)
                    self.assertEqual(out["approval_count_status"],
                                     "unavailable" if expected is None else "observed")
                    self.assertEqual(out["approval_count_scope"],
                                     "current_pending_database_records_all_risk_classes")
                    self.assertEqual(out["manual_work_for_user"], "unknown")
        self.assertIsNone(pp.build_weekly_summary([], now=END)["pending_approvals"])

    def test_unreadable_or_malformed_query_is_not_a_zero(self):
        for row in (None, (), (0, 2), (True,), (-1,), ("0",), (None,)):
            with self.subTest(row=row):
                conn = mock.Mock()
                conn.execute.return_value.fetchone.return_value = row
                self.assertIsNone(cli._weekly_pending_approvals(conn))

    def test_scheduled_summary_persists_and_surfaces_observed_zero_vs_unavailable(self):
        real_weekly = pp.weekly_summary_cycle
        cases = (("empty", [], 0), ("rows", [("B", "pending"), ("A", "pending"), ("B", "approved")], 2),
                 ("read_denied", [("B", "pending")], None))
        for tag, seeds, expected in cases:
            with self.subTest(tag=tag), tempfile.TemporaryDirectory() as td:
                conn = core.open_writer_db(str(Path(td) / "generated.db"))
                harness = wiring.LoopHarness()
                try:
                    for i, (tier, status) in enumerate(seeds):
                        conn.execute("INSERT INTO approvals(created_epoch,updated_epoch,risk_class,rule_id,"
                                     "title,command,params_json,status) VALUES(?,?,?,?,?,?,?,?)",
                                     (END,END,tier,"fixture"+str(i),"test","inert","{}",status))
                    conn.commit()
                    if tag == "read_denied":
                        conn.set_authorizer(lambda op, table, column, db, origin:
                            sqlite3.SQLITE_DENY if op == sqlite3.SQLITE_READ and table == "approvals"
                            else sqlite3.SQLITE_OK)
                    paths, notes = [], []
                    def persist(now, logs, notify_fn=None, pending_approvals=None):
                        def notify(title, body):
                            notes.append(body)
                            notify_fn(title, body)
                        result = real_weekly(now, logs, state_path=str(Path(td)/"generated-state"),
                            summary_dir=td, notify_fn=notify, pending_approvals=pending_approvals)
                        paths.append(result["path"])
                        return result
                    # Security Guard has a separate local review list. Even a genuine
                    # database zero must not be presented as no other work pending.
                    security_file = Path(td) / "security-baseline.json"
                    security_record = '{"pending_approvals":[{"name":"generated separate review"}]}'
                    security_file.write_text(security_record)
                    with mock.patch.object(pp, "SEC_BASELINE_FILE", str(security_file)):
                        harness.run_cycle(writer=conn, weekly_fn=persist)
                    self.assertEqual(security_file.read_text(), security_record)
                    self.assertEqual(len(paths), 1)
                    stored = json.loads(Path(paths[0]).read_text())
                    self.assertEqual(stored["pending_approvals"], expected)
                    self.assertEqual(stored["manual_work_for_user"], "unknown")
                    self.assertEqual(stored["approval_count_status"], "unavailable" if expected is None else "observed")
                    self.assertEqual(len(notes), 1)
                    self.assertIn("Database approval queue: count unavailable." if expected is None else
                                  "Database approval queue: {} pending.".format(expected), notes[0])
                    if expected is None:
                        self.assertNotIn("0 pending", notes[0].lower())
                finally:
                    harness.doCleanups()
                    conn.close()

    def test_non_due_cycle_does_not_query_approval_count(self):
        harness = wiring.LoopHarness()
        try:
            with mock.patch.object(pp, "weekly_summary_due", return_value=False), \
                    mock.patch.object(cli, "_weekly_pending_approvals") as count:
                harness.run_cycle()
                count.assert_not_called()
        finally:
            harness.doCleanups()

    def test_retained_cap_is_partial_even_if_weekly_schedule_ran(self):
        with tempfile.TemporaryDirectory() as td:
            path = str(Path(td) / "legacy.log")
            for i in range(210):
                core.append_legacy_log(line(END - (209 - i)*STEP), log_path=path)
            rows = core.read_recent_legacy_logs(2200, log_path=path)
            self.assertEqual(len(rows), 200)
            notices = []
            res = pp.weekly_summary_cycle(END, rows, state_path=str(Path(td)/"state.json"),
                summary_dir=td, notify_fn=lambda title, body: notices.append((title, body)))
            report = json.loads(Path(res["path"]).read_text())
            cov = report["coverage"]
            self.assertEqual((cov["status"], cov["observed_intervals"], cov["expected_intervals"]),
                             ("partial", 200, N))
            self.assertEqual(cov["observed_span_seconds"], (200-1)*STEP)
            self.assertFalse(cov["release_attributed"])
            self.assertIn("partial", notices[0][0].lower())
            self.assertIn("200/2016", notices[0][1])
            self.assertNotIn("freed", notices[0][1].lower())

    def test_sparse_duplicate_malformed_and_outside_are_not_a_week(self):
        a = line(END - 7*86400 + STEP, "hk_removed:10bytes", 70)
        b = line(END, "hk_removed:20bytes", 50)
        rows = [b, a, a, line(END-7*86400, "hk_removed:400bytes"),
                line(END+60, "hk_removed:500bytes"), "bad | actions=hk_removed:600bytes",
                time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(END-60)) + " | ERROR: failed"]
        rep = pp.build_weekly_summary(rows, now=END)
        c = rep["coverage"]
        self.assertEqual((c["status"], c["observed_intervals"], c["duplicate_lines"],
                          c["undated_or_noncycle_lines"], c["outside_window_lines"]), ("partial", 2, 1, 2, 2))
        self.assertEqual(rep["storage"]["recorded_cleanup_bytes"], 30)
        self.assertEqual((rep["free_ram_pct"]["first"], rep["free_ram_pct"]["last"]), (70, 50))

    def test_full_interval_control_not_an_optimization_or_release_claim(self):
        rows = [line(END - i*STEP) for i in range(N)]
        out = pp.build_weekly_summary(rows, now=END)
        self.assertEqual(out["coverage"]["status"], "complete")
        self.assertEqual(out["coverage"]["observed_intervals"], N)
        self.assertFalse(out["coverage"]["release_attributed"])
        self.assertFalse(out["coverage"]["proves_optimization"])
        rows[N//2] = rows[0]
        self.assertEqual(pp.build_weekly_summary(rows, now=END)["coverage"]["status"], "partial")

    def test_no_eligible_samples_returns_unavailable(self):
        summary = pp.build_weekly_summary([line(END-30*86400)], now=END)
        self.assertEqual(summary["coverage"]["status"], "unavailable")
        self.assertIsNone(summary["coverage"]["observed_span_seconds"])
        self.assertEqual(summary["log_entries"], 0)

    def test_conflicts_excluded_and_input_remains_bounded(self):
        early = line(END-600, "hk_removed:999bytes")
        rows = [early] * 500 + [line(END-STEP, "hk_removed:50bytes")] * 2197 + [
            line(END, "hk_removed:300bytes"), line(END, "hk_removed:400bytes"), "bad"]
        out = pp.build_weekly_summary(rows, now=END)
        self.assertEqual(out["coverage"]["older_input_lines_not_examined"], 500)
        self.assertEqual(out["coverage"]["conflicting_seconds"], 1)
        self.assertEqual(out["storage"]["recorded_cleanup_bytes"], 50)

    def test_failed_save_does_not_consume_seven_day_cadence_or_notify(self):
        with tempfile.TemporaryDirectory() as td:
            not_dir = Path(td)/"file"
            not_dir.write_text("preserve me")
            state = Path(td)/"state.json"
            notices = []
            result = pp.weekly_summary_cycle(END, [line(END)], state_path=str(state),
                summary_dir=str(not_dir), notify_fn=lambda *a:notices.append(a))
            self.assertFalse(result["saved"])
            self.assertEqual(result["actions"], ["weekly_summary_write_failed"])
            self.assertEqual(notices, [])
            self.assertEqual(not_dir.read_text(), "preserve me")
            self.assertTrue(pp.weekly_summary_due(END, state_path=str(state)))
