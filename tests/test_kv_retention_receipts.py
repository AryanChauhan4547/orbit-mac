"""Only generated, isolated SQLite fixtures. No system cleanup, GC or native probes."""
from contextlib import closing
from pathlib import Path
import gc
import os
import sqlite3
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from sys_optimizer import cli, core, resources, storage
import test_integration_wiring as wiring


class CacheRetentionEvidence(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.now = wiring.EPOCH
        self.path = str(Path(tmp.name) / "generated.sqlite")
        self.db = core.open_writer_db(self.path)
        self.addCleanup(self.db.close)
        for key, age, ttl in (("expired", 61, 60), ("boundary", 60, 60), ("fresh", 5, 60)):
            core.set_cached(self.db, key, ttl, {"fixture": True}, now=self.now-age)
        self.db.execute("CREATE TABLE caller_work(value INTEGER)")
        self.db.commit()
        gc_stub = mock.patch.object(gc, "collect", return_value=3)
        self.gc = gc_stub.start()
        self.addCleanup(gc_stub.stop)

    def peer(self, sql, args=()):
        with closing(sqlite3.connect("file:" + self.path + "?mode=ro", uri=True)) as db:
            return db.execute(sql, args).fetchall()

    def remaining(self):
        return self.peer("SELECT key FROM kv_cache WHERE key IN ('expired','boundary','fresh') ORDER BY key")

    @staticmethod
    def deny(*ops):
        def authorize(kind, arg, *_):
            return sqlite3.SQLITE_DENY if kind == sqlite3.SQLITE_TRANSACTION and arg in ops else sqlite3.SQLITE_OK
        return authorize

    def test_committed_and_witnessed_plus_measured_zero(self):
        first = storage.optimize_orbit_memory(self.db, self.now)
        self.assertEqual((first["kv_cache_status"], first["kv_cache_expired_before"],
                          first["kv_cache_expired_after"], first["kv_cache_expired_pruned"]),
                         ("committed_and_read_back", 1, 0, 1))
        self.assertIs(first["ok"], True)
        self.assertEqual(self.remaining(), [("boundary",),("fresh",)])
        second = storage.optimize_orbit_memory(self.db, self.now)
        self.assertEqual((second["kv_cache_expired_before"], second["kv_cache_expired_after"],
                          second["kv_cache_expired_pruned"]), (0,0,0))
        self.assertFalse(self.db.in_transaction)
        self.assertEqual(self.gc.call_count, 2)

    def assert_unconfirmed(self, result, status):
        self.assertFalse(result["ok"]); self.assertEqual(result["kv_cache_status"],status)
        self.assertIsNone(result["kv_cache_expired_pruned"])
        self.assertIsNone(result["kv_cache_expired_after"])

    def test_real_commit_denial_no_receipt_no_future_commit_leak(self):
        self.db.set_authorizer(self.deny("COMMIT"))
        self.assert_unconfirmed(storage.optimize_orbit_memory(self.db, self.now),"commit_unconfirmed")
        self.assertFalse(self.db.in_transaction)
        self.db.set_authorizer(None); self.db.commit()
        self.assertEqual(len(self.remaining()),3)

    def test_rollback_denial_never_leaves_a_publishable_failed_transaction(self):
        self.db.set_authorizer(self.deny("COMMIT","ROLLBACK"))
        self.assert_unconfirmed(storage.optimize_orbit_memory(self.db, self.now),"rollback_unconfirmed")
        with self.assertRaises(sqlite3.ProgrammingError):
            self.db.commit()
        self.assertEqual(len(self.remaining()),3)

    def test_readonly_denial_and_silent_ignored_deletion_never_confirm(self):
        with closing(sqlite3.connect("file:" + self.path + "?mode=ro", uri=True)) as ro:
            self.assert_unconfirmed(storage.optimize_orbit_memory(ro,self.now),"database_unavailable")
        self.db.execute("CREATE TRIGGER ignore_fixture BEFORE DELETE ON kv_cache "
                        "BEGIN SELECT RAISE(IGNORE); END")
        self.db.commit()
        self.assert_unconfirmed(storage.optimize_orbit_memory(self.db,self.now),"change_unconfirmed")
        self.assertEqual(len(self.remaining()),3)

    def test_owned_transaction_only_and_real_explicit_checkpoint(self):
        self.db.execute("INSERT INTO caller_work VALUES(11)")
        self.assert_unconfirmed(storage.optimize_orbit_memory(self.db,self.now),"caller_transaction_pending")
        self.assertTrue(self.db.in_transaction)
        self.assertEqual(self.peer("SELECT * FROM caller_work"),[])
        self.assertEqual(len(self.remaining()),3)
        self.assert_unconfirmed(storage.optimize_orbit_memory(self.db,self.now,cache_checkpoint=lambda _:True),
                                "checkpoint_unconfirmed")
        self.assertEqual(self.peer("SELECT * FROM caller_work"),[])
        self.db.rollback()
        if sys.version_info >= (3,12):
            with closing(sqlite3.connect(self.path,autocommit=True)) as auto:
                out=storage.optimize_orbit_memory(auto,self.now)
                self.assertEqual(out["kv_cache_expired_pruned"],1)
                self.assertFalse(auto.in_transaction)
            self.assertEqual(len(self.remaining()),2)

    def test_direct_housekeeping_does_not_commit_a_callers_open_transaction(self):
        self.db.execute("INSERT INTO caller_work VALUES(11)")
        with mock.patch.object(storage.shutil,"disk_usage",return_value=mock.Mock(free=1000)):
            result=storage.run_autonomous_housekeeping(self.db, allowlist=(), now_epoch=self.now)
        self.assert_unconfirmed(result["memory_optimization"],"caller_transaction_pending")
        self.assertTrue(self.db.in_transaction)
        self.assertEqual(self.peer("SELECT * FROM caller_work"),[])
        self.assertEqual(len(self.remaining()),3)
        self.db.rollback()

    def test_committed_but_postcommit_readback_denied_is_not_credited(self):
        class ReadbackDeny:
            def __init__(self, writer):
                self.writer, self.committed = writer,False
            def __getattr__(self, name):
                return getattr(self.writer, name)
            def execute(self, sql, *args):
                if self.committed and sql.startswith("SELECT COUNT"):
                    raise sqlite3.OperationalError("synthetic readback denied")
                out = self.writer.execute(sql,*args)
                if sql=="COMMIT":
                    self.committed=True
                return out
        self.assert_unconfirmed(storage.optimize_orbit_memory(ReadbackDeny(self.db),self.now),"readback_unconfirmed")
        self.assertFalse(self.db.in_transaction)
        self.assertEqual(len(self.remaining()),2)

    def test_late_optout_after_inside_transaction_count_rolls_back(self):
        with mock.patch.object(storage._cp,"mutation_allowed",side_effect=[True,True,False]):
            self.assert_unconfirmed(storage.optimize_orbit_memory(self.db,self.now),"safety_veto")
        self.assertFalse(self.db.in_transaction); self.assertEqual(len(self.remaining()),3)

    def test_readonly_projection_never_accepts_legacy_counts_or_incoherent_receipts(self):
        good={"ok":True,"kv_cache_status":"committed_and_read_back","kv_cache_expired_before":1,
              "kv_cache_expired_after":0,"kv_cache_expired_pruned":1}
        for opt in (None, {"ok":True,"kv_cache_expired_pruned":10}, dict(good,ok=False),
                    dict(good,kv_cache_expired_pruned=True), dict(good,kv_cache_expired_after=1)):
            hk = {"ok":True,"dry_run":False,"memory_optimization":opt}
            self.assertIsNone(cli._cache_retention_view(hk)["confirmed_rows_pruned"])
        for rejected in ({"ok":False,"dry_run":False}, {"ok":True,"dry_run":True}):
            self.assertIsNone(cli._cache_retention_view(dict(rejected,memory_optimization=good))["confirmed_rows_pruned"])

    def _run_scheduled(self, deny_commit_number=None):
        # Authorizer callbacks run at statement PREPARE time, not every use of
        # a cached COMMIT. Disable statement caching for the nth-COMMIT fixture.
        self.db.close()
        self.db=sqlite3.connect(self.path,cached_statements=0)
        self.db.row_factory=sqlite3.Row
        self.addCleanup(self.db.close)
        # Past scheduler work exists, exactly as after governor KV updates.
        self.db.execute("INSERT INTO caller_work VALUES(42)")
        commit_count = 0
        def authorizer(op, arg, *_):
            nonlocal commit_count
            if op==sqlite3.SQLITE_TRANSACTION and arg=="COMMIT":
                commit_count+=1
                if commit_count==deny_commit_number:
                    return sqlite3.SQLITE_DENY
            return sqlite3.SQLITE_OK
        self.db.set_authorizer(authorizer)
        harness=wiring.LoopHarness("runTest")
        snapshot=wiring._snapshot()
        real_hk=storage.run_autonomous_housekeeping
        def hk(writer, **kw):
            # Real housekeeping/DB result on already-due cache maintenance only,
            # no filesystem scans or system cleanup in the fixture.
            self.assertIs(kw["cache_checkpoint"],cli._finish_cli_transaction)
            with mock.patch.object(storage,"get_cached",return_value=self.now-5):
                return real_hk(writer, **kw, allowlist=())
        try:
            line=harness.run_cycle(writer=self.db,housekeeping_fn=hk,snapshot_fn=lambda:snapshot,quiet_actions=True)
            effects=list(resources.record_m5_effectiveness.call_args_list)
            return line, snapshot, harness.lifecycle[0], effects
        finally:
            harness.doCleanups()

    def test_real_scheduled_row_receipt_never_means_host_performance(self):
        line,snap,life,effects=self._run_scheduled()
        self.assertIn("kv_prune:1",line); self.assertFalse(effects)
        proof=snap["orbit_cache_retention"]
        self.assertEqual(proof["confirmed_rows_pruned"],1)
        self.assertIsNone(proof["ram_bytes_measured"]); self.assertIsNone(proof["disk_bytes_measured"])
        self.assertEqual(life["measure"]["observations"]["orbit_expired_cache_rows"],proof)
        self.assertEqual(self.peer("SELECT * FROM caller_work"),[(42,)])
        self.assertEqual(len(self.remaining()),2)

    def test_scheduler_checkpoint_denial_never_schedules_row_deletion(self):
        line,snap,life,effects=self._run_scheduled(1)
        self.assertNotIn("kv_prune:",line); self.assertFalse(effects)
        self.assertEqual(snap["orbit_cache_retention"]["status"],"checkpoint_unconfirmed")
        self.assertNotIn("orbit_expired_cache_rows",life["measure"]["observations"])
        self.assertEqual(self.peer("SELECT * FROM caller_work"),[])
        self.assertEqual(len(self.remaining()),3)

    def test_scheduler_cache_commit_denial_keeps_prior_telemetry_but_never_credits_prune(self):
        line,snap,life,effects=self._run_scheduled(2)
        self.assertNotIn("kv_prune:",line); self.assertFalse(effects)
        self.assertEqual(snap["orbit_cache_retention"]["status"],"commit_unconfirmed")
        self.assertNotIn("orbit_expired_cache_rows",life["measure"]["observations"])
        self.assertEqual(self.peer("SELECT * FROM caller_work"),[(42,)])
        self.assertEqual(len(self.remaining()),3)
