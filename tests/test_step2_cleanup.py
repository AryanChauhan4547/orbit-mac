import os, shutil, sqlite3, sys, tempfile, time, unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src")))
from sys_optimizer import core, governor, storage


class TestStep2StorageMemory(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.mkdtemp(prefix="orbit_s2_")
        self.allow = os.path.join(self.td, "orbit_tmp")
        os.makedirs(self.allow, exist_ok=True)
        self.now = 2_000_000_000

    def tearDown(self):
        shutil.rmtree(self.td, ignore_errors=True)

    def _mkfile(self, path, size=1024, age_sec=7200):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(b"x" * size)
        t = self.now - age_sec
        os.utime(path, (t, t))
        return path

    def test_01_eligible_orbit_temp_files(self):
        p = self._mkfile(os.path.join(self.allow, "artifact.tmp"), size=2048, age_sec=7200)
        res = storage.run_autonomous_housekeeping(allowlist=(self.allow,), now_epoch=self.now)
        self.assertEqual(res["files_deleted"], 1)
        self.assertEqual(res["bytes_reclaimed"], 2048)
        self.assertFalse(os.path.exists(p))

    def test_02_expired_orbit_logs_and_incomplete_dl(self):
        p1 = self._mkfile(os.path.join(self.allow, "old.log"), size=512, age_sec=7200)
        p2 = self._mkfile(os.path.join(self.allow, "dl.part"), size=1024, age_sec=7200)
        p_new = self._mkfile(os.path.join(self.allow, "fresh.tmp"), size=1024, age_sec=60)
        res = storage.run_autonomous_housekeeping(allowlist=(self.allow,), now_epoch=self.now)
        self.assertEqual(res["files_deleted"], 2)
        self.assertFalse(os.path.exists(p1))
        self.assertFalse(os.path.exists(p2))
        self.assertTrue(os.path.exists(p_new))

    def test_03_symlink_and_traversal_rejected(self):
        target = self._mkfile(os.path.join(self.td, "secret.txt"), size=512, age_sec=7200)
        link = os.path.join(self.allow, "evil_link.tmp")
        os.symlink(target, link)
        ok, reason, _ = storage._is_safe_orbit_candidate(link, (self.allow,), now_epoch=self.now)
        self.assertFalse(ok)
        self.assertEqual(reason, "symlink_rejected")
        ok2, reason2, _ = storage._is_safe_orbit_candidate(os.path.join(self.allow, "..", "secret.txt"), (self.allow,), now_epoch=self.now)
        self.assertFalse(ok2)
        self.assertEqual(reason2, "path_traversal")
        self.assertTrue(os.path.exists(target))

    def test_04_protected_user_and_service_dirs_never_deleted(self):
        for sub in ("Documents", "Desktop", "Downloads", ".colima", "pgdata", "Postgres.app", ".venv"):
            p = self._mkfile(os.path.join(self.td, sub, "important.dat"), size=512, age_sec=7200)
            ok, reason, _ = storage._is_safe_orbit_candidate(p, (self.td,), now_epoch=self.now)
            self.assertFalse(ok, f"Should reject {sub}")
            self.assertTrue(os.path.exists(p))

    def test_05_dry_run_and_bounds(self):
        for i in range(5):
            self._mkfile(os.path.join(self.allow, f"f{i}.tmp"), size=100, age_sec=7200)
        res = storage.run_autonomous_housekeeping(
            cfg={"ORBIT_CLEANUP_MAX_FILES": 2},
            allowlist=(self.allow,),
            dry_run=True,
            now_epoch=self.now,
        )
        self.assertEqual((res["eligible_files"], res["eligible_bytes"]), (2, 200))
        self.assertEqual((res["files_deleted"], res["bytes_reclaimed"]), (0, 0))
        self.assertEqual(len(os.listdir(self.allow)), 5)

    def test_06_sqlite_cleanup_events_min_interval_and_kv_prune(self):
        dbp = os.path.join(self.td, "h.db")
        conn = core.open_writer_db(dbp)
        core.set_cached(conn, "expired_key", 10, {"a": 1}, now=1000)
        conn.commit()  # seed durable fixture data; no implicit commit of caller work
        self._mkfile(os.path.join(self.allow, "a.tmp"), size=256, age_sec=7200)
        res1 = storage.run_autonomous_housekeeping(conn, allowlist=(self.allow,), now_epoch=self.now)
        self.assertEqual(res1["files_deleted"], 1)
        self.assertGreaterEqual(res1["memory_optimization"]["kv_cache_expired_pruned"], 1)
        cnt = conn.execute("SELECT COUNT(*) FROM cleanup_events WHERE rule_id='orbit_housekeeping'").fetchone()[0]
        self.assertEqual(cnt, 1)
        # Second run within min_interval is skipped
        self._mkfile(os.path.join(self.allow, "b.tmp"), size=256, age_sec=7200)
        res2 = storage.run_autonomous_housekeeping(conn, allowlist=(self.allow,), now_epoch=self.now + 60)
        self.assertEqual(res2.get("skipped"), "min_interval_not_elapsed")
        core.close_writer_db(conn)

    def test_07_memory_pressure_admission_blocks_housekeeping(self):
        adm = governor.evaluate_admission("orbit_housekeeping", "low", "MEMORY_PROTECT", core.DEFAULT_CONF)
        self.assertEqual(adm["decision"], "defer")
