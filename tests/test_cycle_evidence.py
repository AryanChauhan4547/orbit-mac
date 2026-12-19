"""Local-only evidence from the real scheduled router; actual system actions are stubs."""
from contextlib import redirect_stderr
from io import StringIO
import builtins
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/"src"))
import test_integration_wiring as harness
from sys_optimizer import cli,core,intelligence


class CycleEvidenceTests(unittest.TestCase):
    def runner(self):
        r=harness.LoopHarness()
        self.addCleanup(r.doCleanups)
        return r

    @staticmethod
    def event(r):
        return json.loads(Path(r.lifecycle_path).read_text().splitlines()[-1])

    def test_real_writers_read_back_in_order_and_no_blanket_success(self):
        r=self.runner()
        line=r.run_cycle(housekeeping_result={"ok":True,"dry_run":False,"files_deleted":1,"bytes_reclaimed":50,
                            "free_disk_before_bytes":150,"free_disk_after_bytes":100})
        e=self.event(r)
        self.assertLess(r.order.index("legacy_log"),r.order.index("lifecycle_record"))
        self.assertEqual(Path(r.legacy_path).read_text(),line+"\n")
        self.assertEqual(e["verify"],{"legacy_cycle_log":"observed_on_readback",
                                      "overall_optimization":"not_established_by_cycle_log"})
        self.assertEqual(e["measure"]["observations"]["volume_free_bytes"]["delta"],-50)
        self.assertEqual(e["rollback"]["status"],"unverified")
        self.assertIn("orphan:1",e["reported_actions"])

    def test_failure_and_unconfirmed_are_persisted_by_independent_lifecycle_writer(self):
        r=self.runner()
        def broken(_):raise OSError("fixture: log unavailable")
        with self.assertRaisesRegex(OSError,"log unavailable"):
            r.run_cycle(legacy_writer=broken)
        self.assertEqual(self.event(r)["verify"]["legacy_cycle_log"],"write_failed")
        self.assertFalse(Path(r.legacy_path).exists())
        r.doCleanups()
        r=self.runner()
        with redirect_stderr(StringIO()) as err:
            r.run_cycle(legacy_writer=lambda _:False,expected_rc=2)
        self.assertIn("could not be confirmed",err.getvalue())
        self.assertEqual(self.event(r)["verify"]["legacy_cycle_log"],"readback_unconfirmed")

    def test_no_lifecycle_receipt_is_not_cycle_success_and_existing_line_remains(self):
        r=self.runner()
        with redirect_stderr(StringIO()):
            line=r.run_cycle(lifecycle_writer=lambda _:False,expected_rc=2)
        self.assertTrue(Path(r.legacy_path).is_file());self.assertIn(line,Path(r.legacy_path).read_text())
        self.assertFalse(Path(r.lifecycle_path).exists())

    def test_empty_and_late_pause_preserve_scoped_rollbacks_and_old_records(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"lifecycle.jsonl"
            prior='{"action":"historic","verify":"log_line_written","rollback":"trash_undo_manifests"}\n'
            path.write_text(prior)
            self.assertTrue(cli._write_cycle_lifecycle(100,[],lifecycle_path=str(path)))
            self.assertTrue(cli._write_cycle_lifecycle(101,["hk_removed:50bytes","safe_mode"],
                    paused={"paused":True,"reason":"late_pause"},lifecycle_path=str(path)))
            lines=path.read_text().splitlines(keepends=True);self.assertEqual(lines[0],prior)
            noop,late=[json.loads(l) for l in lines[1:]]
            self.assertEqual(noop["verify"]["legacy_cycle_log"],"not_checked")
            self.assertEqual(noop["rollback"]["status"],"not_applicable")
            self.assertEqual(noop["measure"]["status"],"not_measured")
            self.assertEqual(late["act"],"paused:late_pause")
            self.assertEqual(late["reported_actions"],["hk_removed:50bytes","safe_mode"])
            self.assertEqual(late["rollback"]["status"],"unverified")
            self.assertEqual(late["measure"]["observations"],{})

    def test_legacy_read_and_readback_faults_preserve_history_or_decline_confirmation(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"legacy.log";orig=b"first\nsecond\n";path.write_bytes(orig)
            with mock.patch.object(builtins,"open",side_effect=PermissionError("synthetic")):
                with self.assertRaises(PermissionError):core.append_legacy_log("third",str(path))
            self.assertEqual(path.read_bytes(),orig)
            path.write_bytes(b"\xff\n")
            with self.assertRaises(UnicodeError): core.append_legacy_log("third",str(path))
            self.assertEqual(path.read_bytes(),b"\xff\n")
            path.write_bytes(orig)
            with mock.patch.object(core,"atomic_write_text",return_value=None):
                self.assertFalse(core.append_legacy_log("third",str(path)))
            self.assertEqual(path.read_bytes(),orig)
            path.write_text("same\n")
            with mock.patch.object(core,"atomic_write_text",return_value=None):
                self.assertFalse(core.append_legacy_log("same",str(path),max_lines=1))
            self.assertTrue(core.append_legacy_log("same",str(path),max_lines=1))
            path.write_bytes(orig)
            with self.assertRaises(ValueError): core.append_legacy_log("extra\nline",str(path))
            self.assertEqual(path.read_bytes(),orig)

    def test_measure_skips_one_sided_or_fabricated_outcomes(self):
        e=cli._cycle_measurements(
            {"ok":True,"dry_run":True,"free_disk_before_bytes":5,"free_disk_after_bytes":10},
            {"triggered":True,"dns_before_ms":20,"dns_after_ms":None},
            {"quit_followup":{"state":"exit_observed","source":"exit_code_zero"}})
        self.assertEqual(e,{})
        e=cli._cycle_measurements({},{"triggered":True,"dns_before_ms":180,"dns_after_ms":7},
            {"quit_followup":{"state":"exit_observed","source":"ps_absence_and_original_pids_confirmed_gone",
                             "verified_scope":"recorded_processes_at_observation_only"}})
        self.assertEqual(e["dns_latency_ms"]["delta"],-173)
        self.assertIsNone(e["ram_process_followup"]["memory_gain_attributed_mb"])

    def test_matching_app_after_relaunch_is_not_original_pid_continuity(self):
        r=cli._cycle_measurements(ram={"quit_followup":{"state":"still_running",
                                  "source":"observed_current_user_process"}})["ram_process_followup"]
        self.assertEqual(r["state"],"matching_process_seen")
        self.assertEqual(r["scope"],"current_user_match_not_original_pid_continuity")
        self.assertIsNone(r["memory_gain_attributed_mb"])
        self.assertNotIn("ram_process_followup",cli._cycle_measurements(ram={"quit_followup":{"state":"still_running"}}))

    def test_torn_prior_jsonl_is_never_joined_or_rotated_away(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"events.jsonl";prior=b'{"old":1}\n{"action":"torn"'
            for cap in (5,1024):
                path.write_bytes(prior)
                self.assertFalse(intelligence.append_lifecycle({"action":"fixture"},str(path),max_bytes=cap))
                self.assertEqual(path.read_bytes(),prior)
            path.write_bytes(b'{"old":1}\n')
            self.assertTrue(intelligence.append_lifecycle({"action":"fixture"},str(path)))
            self.assertEqual([json.loads(x) for x in path.read_bytes().splitlines()],
                             [{"old":1},{"action":"fixture"}])

    def test_dns_only_router_attempt_keeps_rollback_unverified_even_after_failed_command(self):
        for ok in (True,False):
            r=self.runner()
            def persist(_conn,_cfg,snapshot,**kw):
                snapshot["dns_self_heal"] = {"triggered":True,"ok":ok}
                if ok: snapshot["dns_self_heal"].update(dns_before_ms=240,dns_after_ms=19)
            r.run_cycle(quiet_actions=True,persist_fn=persist)
            e=self.event(r)
            self.assertNotIn("dns_cache_flush",e["reported_actions"])
            self.assertEqual(e["attempted_operations"]["dns_cache_flush"],
                             "reported_success" if ok else "reported_failure")
            self.assertEqual(e["rollback"]["status"],"unverified")
            self.assertEqual("dns_latency_ms" in e["measure"]["observations"],ok)
            r.doCleanups()

    def test_lifecycle_readback_failure_is_not_reported_saved(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"events.jsonl";path.write_text('{"old":1}\n')
            opening=builtins.open
            def fail_readback(p,mode,*a,**kw):
                if str(p)==str(path) and mode=="rb":raise OSError("fixture: independent read denied")
                return opening(p,mode,*a,**kw)
            with mock.patch.object(builtins,"open",side_effect=fail_readback):
                self.assertFalse(intelligence.append_lifecycle({"stage":"fixture"},str(path)))
            self.assertEqual(path.read_text().splitlines()[0],'{"old":1}')


if __name__=="__main__": unittest.main()
