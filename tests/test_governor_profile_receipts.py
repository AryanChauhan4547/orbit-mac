"""The governor must confirm the actual consumer, independent row and timeline."""
import os
import sqlite3
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from sys_optimizer import core, governor as g


class GovernorReceipts(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.conf = Path(self.tmp.name) / "profile.conf"
        self.db = str(Path(self.tmp.name) / "data.db")
        self.conn = core.open_writer_db(self.db)
        self.addCleanup(self.conn.close)
        p = patch.object(g, "RUNTIME_CONF", str(self.conf))
        p.start(); self.addCleanup(p.stop)

    def state(self):
        # Same consumers used for subsequent fresh process and CLI read.
        cfg = core.load_config(runtime_path=str(self.conf))
        with closing(sqlite3.connect(self.db)) as other:
            row = other.execute("SELECT active_profile FROM governor_state WHERE id=1").fetchone()
            count = other.execute("SELECT count(*) FROM timeline_events WHERE kind='profile_change'").fetchone()[0]
        return cfg["GOVERNOR_PROFILE"], cfg["AUTO_CLEAN"], row and row[0], count

    def test_independent_commit_and_consumer_all_fields(self):
        for name in ("balanced", "eco", "performance", "heavy_dev", "diagnostic", "silent", "maintenance"):
            with self.subTest(name=name):
                receipt = g.set_profile(self.conn, name)
                self.assertTrue(receipt["ok"], receipt)
                self.assertEqual("independently_observed", receipt["database_receipt"])
                self.assertEqual((name, name), (self.state()[0], self.state()[2]))
                self.assertFalse(self.conn.in_transaction)
        self.assertEqual(7, self.state()[3])

    def test_denied_or_silent_write_does_not_leak_pending_sql(self):
        self.assertTrue(g.set_profile(self.conn, "balanced")["ok"])
        before = self.conf.read_bytes()
        for effect in (PermissionError("fixture"), lambda *a, **k: None):
            with self.subTest(effect=type(effect).__name__), patch.object(g, "atomic_write_text", side_effect=effect):
                out = g.set_profile(self.conn, "diagnostic")
            self.assertFalse(out["ok"]); self.assertFalse(self.conn.in_transaction)
            self.assertEqual(("balanced", 1, "balanced", 1), self.state())
            self.assertEqual(before, self.conf.read_bytes())

    def test_caller_owned_or_query_only_or_no_database_never_applies(self):
        self.conn.execute("BEGIN")
        self.conn.execute("INSERT INTO governor_state(id,active_profile,mode,updated_epoch) VALUES(1,'eco','manual',123)")
        self.assertEqual("caller_transaction_active", g.set_profile(self.conn, "silent")["error"])
        self.assertTrue(self.conn.in_transaction); self.assertFalse(self.conf.exists())
        self.assertIsNone(self.state()[2]); self.conn.rollback()
        self.conn.execute("PRAGMA query_only=ON")
        self.assertFalse(g.set_profile(self.conn, "balanced")["ok"])
        self.assertFalse(g.set_profile(None, "balanced")["ok"])
        self.assertTrue(g.set_profile(None, "balanced", dry_run=True)["ok"])
        self.assertFalse(self.conf.exists())

    def test_timeline_denied_and_ignored_do_not_publish(self):
        for sql in ("SELECT RAISE(FAIL, 'no timeline')", "SELECT RAISE(IGNORE)"):
            self.conn.execute("CREATE TEMP TRIGGER skip BEFORE INSERT ON timeline_events BEGIN "+sql+"; END")
            self.assertFalse(g.set_profile(self.conn, "silent")["ok"])
            self.assertFalse(self.conf.exists()); self.assertIsNone(self.state()[2])
            self.conn.execute("DROP TRIGGER skip")

    def deferred_fk(self):
        self.conn.executescript("""CREATE TABLE parentgo(id INTEGER PRIMARY KEY);
             CREATE TABLE childgo(id INTEGER REFERENCES parentgo DEFERRABLE INITIALLY DEFERRED);
             CREATE TEMP TRIGGER fail_late AFTER INSERT ON timeline_events
             BEGIN INSERT INTO childgo VALUES(3); END;""")

    def test_commit_failure_restores_observed_prior_bytes_and_mode(self):
        self.assertTrue(g.set_profile(self.conn, "balanced")["ok"])
        self.conf.write_bytes(b"# personal comment\r\n" + self.conf.read_bytes())
        self.conf.chmod(0o600); before = self.conf.read_bytes()
        self.deferred_fk()
        out = g.set_profile(self.conn, "diagnostic")
        self.assertEqual("database_commit_failed", out["error"])
        self.assertEqual("previous_image_observed", out["compensation"])
        self.assertEqual(before, self.conf.read_bytes())
        self.assertEqual(0o600, self.conf.stat().st_mode & 0o777)
        self.assertEqual(("balanced", 1, "balanced", 1), self.state())

    def test_commit_failure_when_previously_absent_removes_own_file_only(self):
        self.deferred_fk()
        self.assertEqual("previous_image_observed", g.set_profile(self.conn, "diagnostic")["compensation"])
        self.assertFalse(self.conf.exists()); self.assertIsNone(self.state()[2])

    def test_unknown_compensation_does_not_claim_db_or_runtime_match(self):
        self.assertTrue(g.set_profile(self.conn, "balanced")["ok"])
        self.deferred_fk()
        actual = g.atomic_write_text
        def refuse_second(path, text, **kwargs):
            if 'GOVERNOR_PROFILE="balanced"' in text:
                raise OSError("generated restoration denial")
            return actual(path, text, **kwargs)
        with patch.object(g, "atomic_write_text", side_effect=refuse_second):
            out = g.set_profile(self.conn, "diagnostic")
        self.assertFalse(out["ok"]); self.assertEqual("unconfirmed_or_changed", out["compensation"])
        self.assertEqual(("diagnostic", 0, "balanced", 1), self.state())
        view = g.get_active_profile(self.conn)
        self.assertEqual(("diagnostic", "balanced", "drift"), (view["active_profile"], view["recorded_profile"], view["consistency"]))

    def test_recommendation_is_not_active_and_missing_file_not_false_balanced(self):
        view = g.get_active_profile(self.conn, {"telemetry":{"power":{"on_battery":True,"battery_pct":10}}})
        self.assertIsNone(view["active_profile"]); self.assertEqual("eco", view["recommended"]["profile"])
        self.assertEqual("not_configured", view["consistency"])
        self.assertTrue(g.set_profile(self.conn, "silent")["ok"]); self.conf.unlink()
        self.assertIsNone(g.get_active_profile(self.conn)["active_profile"])
        self.assertEqual("drift", g.get_active_profile(self.conn)["consistency"])

    def test_late_admission_and_unverified_runtime(self):
        self.assertFalse(g.set_profile(self.conn, "silent", admission=lambda: False)["ok"])
        self.assertFalse(self.conf.exists()); self.assertIsNone(self.state()[2])
        self.conf.write_text('GOVERNOR_PROFILE="eco"\nAUTO_CLEAN=wrong\n')
        self.assertIsNone(g.get_active_profile(self.conn)["active_profile"])
        self.conf.unlink(); self.conf.symlink_to(Path(self.tmp.name)/"unused")
        self.assertFalse(g.set_profile(self.conn, "silent")["ok"])
        self.assertTrue(self.conf.is_symlink())

    def test_failed_rollback_does_not_leave_partial_profile_for_generic_close(self):
        self.assertTrue(g.set_profile(self.conn, "balanced")["ok"])
        def deny_rollback(action, arg, *_):
            return sqlite3.SQLITE_DENY if (action == sqlite3.SQLITE_TRANSACTION and arg == "ROLLBACK") else sqlite3.SQLITE_OK
        self.conn.set_authorizer(deny_rollback)
        with patch.object(g, "atomic_write_text", side_effect=PermissionError("fixture")):
            result = g.set_profile(self.conn, "diagnostic")
        self.assertFalse(result["ok"])
        core.close_writer_db(self.conn)
        self.assertEqual(("balanced", 1, "balanced", 1), self.state())

    def test_custom_manual_reason_respects_existing_hold(self):
        out = g.set_profile(self.conn, "balanced", reason="focus", user_selected=True)
        self.assertEqual("manual",out["mode"])
        self.assertEqual("manual",g.get_active_profile(self.conn)["mode"])
