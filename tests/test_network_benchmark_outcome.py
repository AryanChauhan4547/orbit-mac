"""Benchmark outcome evidence using mocked measurements and disposable SQLite only."""
from contextlib import ExitStack, redirect_stdout
import io
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import threading
import unittest
import urllib.request
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from orbit_ui import server
from sys_optimizer import cli, core, governor, network

MEASUREMENT = json.dumps({"dl_throughput": 250000000, "ul_throughput": 50000000,
                          "responsiveness": 920})


def fixture_cli_result(home, writable=True, measure=None):
    """Exercise the CLI with a harmless measurement stub and a real, isolated test DB."""
    home = Path(home)
    path = str(home / "fixture.db")
    measured = measure or network.run_network_quality_on_demand

    def connect():
        conn = core.open_writer_db(path)
        if not writable:
            conn.execute("PRAGMA query_only = ON")
        return conn

    def adopt_fixture(**kwargs):
        return measured(nq_bin=sys.executable, **kwargs)

    output = io.StringIO()
    with ExitStack() as stack:
        for target, key, args in [
            (cli, "load_config", {"return_value": {}}),
            (cli, "SHARE_DIR", {"new": str(home)}),
            (cli, "LOCK_FILE", {"new": str(home / "fixture.lock")}),
            (cli, "open_writer_db", {"side_effect": connect}),
            (cli, "_startup_journal_recovery", {"return_value": {"unresolved": 0}}),
            (governor, "get_m3_governor_snapshot", {"return_value": {"state": "NORMAL"}}),
            (network, "run_cmd", {"return_value": (0, MEASUREMENT, "")}),
            (network, "run_network_quality_on_demand", {"side_effect": adopt_fixture}),
        ]:
            stack.enter_context(mock.patch.object(target, key, **args))
        with redirect_stdout(output):
            code = cli.main(["--network-quality", "--confirm", "--json"])
    return code, output.getvalue(), ""


class BenchmarkPersistenceTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.db = str(self.home / "fixture.db")
        self.conn = core.open_writer_db(self.db)
        self.addCleanup(self.conn.close)

    def measure(self, conn):
        with mock.patch.object(network, "run_cmd", return_value=(0, MEASUREMENT, "")):
            return network.run_network_quality_on_demand(confirm=True, rw_conn=conn,
                                                        nq_bin=sys.executable)

    def test_saved_only_after_commit_is_visible_to_another_connection(self):
        out = self.measure(self.conn)
        self.assertTrue(out["measured"] and out["saved"])
        db = sqlite3.connect(self.db)
        self.addCleanup(db.close)
        self.assertEqual(db.execute("SELECT network_down_mbps FROM benchmark_runs").fetchall(),
                         [(250.0,)])
        cached = db.execute("SELECT payload_json FROM kv_cache WHERE key=?",
                            (network._KV_NET_LAST_BENCH_KEY,)).fetchone()
        self.assertTrue(json.loads(cached[0])["saved"])

    def test_measurement_retained_when_no_storage(self):
        out = self.measure(None)
        self.assertTrue(out["measured"])
        self.assertFalse(out["saved"])
        self.assertEqual(out["download_mbps"], 250.0)

    def test_cache_write_error_rolls_back_the_history_row(self):
        with mock.patch.object(network, "set_cached", side_effect=sqlite3.OperationalError("fixture full")):
            out = self.measure(self.conn)
        self.assertTrue(out["measured"])
        self.assertFalse(out["saved"])
        self.conn.commit()  # A later caller commit must not resurrect a partial result.
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM benchmark_runs").fetchone()[0], 0)

    def test_ignore_trigger_does_not_appear_as_a_saved_record(self):
        self.conn.execute("CREATE TRIGGER ignore_fixture BEFORE INSERT ON benchmark_runs "
                          "BEGIN SELECT RAISE(IGNORE); END")
        out = self.measure(self.conn)
        self.assertTrue(out["measured"])
        self.assertFalse(out["saved"])
        self.assertIsNone(core.get_cached(self.conn, network._KV_NET_LAST_BENCH_KEY))

    def test_interrupted_cache_write_rolls_back_even_on_cancellation(self):
        with mock.patch.object(network, "set_cached", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                self.measure(self.conn)
        self.assertFalse(self.conn.in_transaction)
        self.conn.commit()
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM benchmark_runs").fetchone()[0], 0)

    def test_explicit_transaction_is_finished_in_python_autocommit_mode(self):
        opts = {"autocommit": True} if sys.version_info >= (3, 12) else {"isolation_level": None}
        conn = sqlite3.connect(self.db, **opts)
        self.addCleanup(conn.close)
        out = self.measure(conn)
        self.assertTrue(out["saved"])
        self.assertFalse(conn.in_transaction)
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM benchmark_runs").fetchone()[0], 1)
        with mock.patch.object(network, "set_cached", side_effect=sqlite3.OperationalError("fixture")):
            failed = self.measure(conn)
        self.assertTrue(failed["measured"])
        self.assertFalse(failed["saved"])
        self.assertFalse(conn.in_transaction)
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM benchmark_runs").fetchone()[0], 1)

    def test_cache_ignore_cannot_be_reported_as_an_atomic_save(self):
        self.conn.execute("CREATE TRIGGER ignore_cached_bench BEFORE INSERT ON kv_cache "
                          "BEGIN SELECT RAISE(IGNORE); END")
        out = self.measure(self.conn)
        self.assertTrue(out["measured"])
        self.assertFalse(out["saved"])
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM benchmark_runs").fetchone()[0], 0)

    def test_changed_dashboard_measurement_fields_are_never_verified(self):
        self.conn.execute("CREATE TRIGGER clear_displayed_data AFTER INSERT ON kv_cache "
                          "BEGIN UPDATE benchmark_runs SET network_down_mbps=NULL, "
                          "network_up_mbps=NULL, network_rpm=NULL; END")
        out = self.measure(self.conn)
        self.assertTrue(out["measured"])
        self.assertFalse(out["saved"])
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM benchmark_runs").fetchone()[0], 0)

    def test_cache_write_cannot_silently_invalidate_the_history_record(self):
        self.conn.execute("CREATE TRIGGER invalidate_sample AFTER INSERT ON kv_cache "
                          "BEGIN DELETE FROM benchmark_runs WHERE suite='network_quality'; END")
        out = self.measure(self.conn)
        self.assertTrue(out["measured"])
        self.assertFalse(out["saved"])
        self.assertIsNone(core.get_cached(self.conn, network._KV_NET_LAST_BENCH_KEY))

    def test_does_not_commit_unrelated_pending_caller_transaction(self):
        core.set_cached(self.conn, "fixture_pending", 3600, {"uncommitted": True})
        out = self.measure(self.conn)
        self.assertFalse(out["saved"])
        self.assertTrue(self.conn.in_transaction)
        self.assertIsNotNone(core.get_cached(self.conn, "fixture_pending"))
        with sqlite3.connect(self.db) as separate:
            self.assertIsNone(separate.execute("SELECT 1 FROM kv_cache WHERE key='fixture_pending'").fetchone())
        self.conn.rollback()


class NetworkBenchmarkApiTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        with mock.patch.object(server, "collect_live_snapshot", return_value={}):
            self.httpd, self.token = server.create_server(
                port=0, db_path=str(self.home / "fixture.db"),
                index_html_path=str(ROOT / "src/orbit_ui/index.html"),
                emergency_file=str(self.home / "emergency"))
        self.addCleanup(self.httpd.server_close)
        task = threading.Thread(target=self.httpd.serve_forever,
                                kwargs={"poll_interval": 0.02}, daemon=True)
        task.start()
        self.addCleanup(task.join, 3)
        self.addCleanup(self.httpd.shutdown)

    def request(self, command_result):
        base = "http://127.0.0.1:" + str(self.httpd.server_address[1])
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        request = urllib.request.Request(base + "/api/action/network-quality", method="POST",
                                         headers={"X-Orbit-Token": self.token})
        with mock.patch.object(server, "_run_cmd", return_value=command_result), \
                opener.open(request, timeout=5) as response:
            return json.load(response)

    def test_readonly_disk_cli_and_api_do_not_tell_the_ui_saved(self):
        args = fixture_cli_result(self.home, writable=False)
        result = self.request(args)
        self.assertFalse(result["ok"], result)
        self.assertTrue(result["measured"])
        self.assertFalse(result["saved"])
        self.assertNotEqual(args[0], 0)
        self.assertEqual(result["result"]["network_quality"]["download_mbps"], 250.0)

    def test_cli_does_not_commit_unconfirmed_work_during_cleanup(self):
        def leave_unconfirmed(rw_conn, **kwargs):
            rw_conn.execute("BEGIN")
            core.set_cached(rw_conn, "fixture_partial", 3600, {"partial": True})
            return {"ok": True, "measured": True, "saved": False}

        code, _, _ = fixture_cli_result(self.home, measure=leave_unconfirmed)
        self.assertNotEqual(code, 0)
        conn = sqlite3.connect(self.home / "fixture.db")
        self.addCleanup(conn.close)
        self.assertIsNone(conn.execute("SELECT 1 FROM kv_cache WHERE key='fixture_partial'").fetchone())

    def test_real_commit_cli_and_api_report_measured_and_saved(self):
        args = fixture_cli_result(self.home)
        out = self.request(args)
        self.assertEqual(args[0], 0)
        self.assertTrue(out["ok"] and out["measured"] and out["saved"])

    def test_zero_exit_or_incomplete_evidence_cannot_claim_success(self):
        for raw in ["", "non JSON", "null", "[]", '{"ok": true}',
                    '{"ok": true, "network_quality": {"ok": true}}']:
            with self.subTest(raw=raw):
                out = self.request((0, raw, ""))
                self.assertFalse(out["ok"])
                self.assertFalse(out["measured"])
                self.assertFalse(out["saved"])


if __name__ == "__main__":
    unittest.main()
