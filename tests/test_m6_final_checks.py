import os
import shutil
import sqlite3
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src")))
from sys_optimizer import core, governor, resources


class TestM6FinalChecks(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.mkdtemp(prefix="orbit_final_")
        self.cfg = dict(core.DEFAULT_CONF)
        self.now = 2_000_000_000

    def tearDown(self):
        shutil.rmtree(self.td, ignore_errors=True)

    # Check 8: Full 64-entry task ledger, 65th rejection, active protection, eviction, restart recovery
    def test_01_full_64_ledger_capacity_and_active_protection(self):
        # 1. Fill exactly 64 protected entries across pending/admitted/running/uncertain
        statuses = ("pending", "admitted", "running", "uncertain")
        ledger = {
            f"prot_{i}": {"task": f"t_{i}", "status": statuses[i % 4], "updated_epoch": 1000 + i, "pid": 99999}
            for i in range(64)
        }
        dq = []
        # 2. Attempted 65th registration must be safely deferred without growing ledger past 64 or evicting any active entry
        res = governor.evaluate_admission(
            "task_65",
            priority="low",
            governor_state="CONSERVE",
            cfg=self.cfg,
            defer_queue=dq,
            now_epoch=self.now,
            exec_id="prot_65",
            task_ledger=ledger,
        )
        self.assertEqual(res["decision"], "defer")
        self.assertEqual(res["reason"], "task_ledger_capacity_exhausted")
        self.assertEqual(len(ledger), 64)
        self.assertNotIn("prot_65", ledger)
        self.assertEqual(len(dq), 0)

        # 3. mark_task_state against SQLite refuses 65th protected entry
        dbp = os.path.join(self.td, "ledger_full.db")
        conn = core.open_writer_db(dbp)
        core.set_cached(conn, governor._KV_TASK_LEDGER_KEY, 604800, ledger)
        conn.commit()
        ok65 = governor.mark_task_state(conn, "task_65", "prot_65", "running", now_epoch=self.now)
        self.assertFalse(ok65)
        saved = core.get_cached(conn, governor._KV_TASK_LEDGER_KEY)
        self.assertEqual(len(saved), 64)
        core.close_writer_db(conn)

        # 4. Restart recovery with full 64-entry ledger marks foreign 'running' as 'uncertain' without eviction
        marked = governor.reconcile_uncertain_tasks(ledger, current_pid=os.getpid(), now_epoch=self.now)
        self.assertEqual(marked, 16)
        self.assertEqual(len(ledger), 64)
        # Uncertain entry is held, never double-executed
        adm_unc = governor.evaluate_admission("t_2", "low", "NORMAL", self.cfg, exec_id="prot_2", task_ledger=ledger)
        self.assertEqual(adm_unc["decision"], "hold_uncertain")

    def test_02_mixed_ledger_evicts_completed_and_expired_preserving_active(self):
        ledger = {}
        for i in range(40):
            ledger[f"act_{i}"] = {"task": f"a_{i}", "status": "pending", "updated_epoch": 1000 + i}
        for i in range(30):
            st = "completed" if i % 2 == 0 else "expired"
            ledger[f"fin_{i}"] = {"task": f"f_{i}", "status": st, "updated_epoch": 500 + i}
        pruned = governor._prune_task_ledger(ledger)
        self.assertEqual(len(pruned), 64)
        for i in range(40):
            self.assertIn(f"act_{i}", pruned)
        # Oldest finished entries (fin_0..fin_5) evicted, newest kept
        self.assertNotIn("fin_0", pruned)
        self.assertIn("fin_29", pruned)

    # Check 5: Isolated V4 history.db tests record_m5_effectiveness commit & readback
    def test_03_isolated_effectiveness_persistence_on_db_copy(self):
        iso_db = os.path.join(self.td, "history_iso.db")
        conn = core.open_writer_db(iso_db)
        before_cnt = conn.execute("SELECT COUNT(*) FROM effectiveness_log").fetchone()[0]
        res = resources.record_m5_effectiveness(
            conn,
            "isolated_verify",
            "unlink_allowlisted",
            {"value": 100.0},
            {"value": 80.0},
            bytes_reclaimed=4096,
            now_epoch=self.now,
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["verdict"], "improved")
        core.close_writer_db(conn)

        rc = sqlite3.connect(f"file:{iso_db}?mode=ro", uri=True)
        after_cnt = rc.execute("SELECT COUNT(*) FROM effectiveness_log").fetchone()[0]
        self.assertEqual(after_cnt, before_cnt + 1)
        self.assertEqual(rc.execute("PRAGMA integrity_check").fetchone()[0], "ok")
        self.assertEqual(rc.execute("PRAGMA foreign_key_check").fetchall(), [])
        rc.close()

    # Check 4: Live Safari detection via run_cmd("/bin/ps")
    def test_04_live_safari_detection_returns_valid_structure(self):
        sf = resources.collect_safari_webkit_footprint()
        self.assertEqual(sf["bundle_id"], "com.apple.Safari")
        self.assertTrue(sf["advisory_only"])
        self.assertIsInstance(sf["main_process_count"], int)
        self.assertIsInstance(sf["webkit_helper_count"], int)

    # Check 7: Battery telemetry validity & bounds
    def test_05_battery_telemetry_validity(self):
        ok_sig = governor.extract_telemetry_signals(
            {"epoch": self.now, "power": {"on_battery": True, "battery_pct": 59, "low_power_mode": 1}},
            now_epoch=self.now + 5,
        )
        self.assertEqual(ok_sig["battery_pct"], 59.0)
        self.assertTrue(ok_sig["low_power_mode"])
        bad_sig = governor.extract_telemetry_signals(
            {"epoch": self.now, "power": {"on_battery": True, "battery_pct": -10}},
            now_epoch=self.now + 5,
        )
        self.assertIsNone(bad_sig["battery_pct"])


if __name__ == "__main__":
    unittest.main()
