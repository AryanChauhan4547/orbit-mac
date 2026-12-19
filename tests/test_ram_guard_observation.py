"""Only invented PS text, fixture identities, private state and a disabled quit runner."""
from pathlib import Path
import errno
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"src"))
from sys_optimizer import cli, perf_plus as pp, resources, telemetry


class RamGuardObservation(unittest.TestCase):
    SEEN=1_800_000_300
    UID=501
    SELF=1851
    APPPID=1852

    def setUp(self):
        d=tempfile.TemporaryDirectory();self.addCleanup(d.cleanup)
        self.home=Path(d.name); self.state=self.home/"rg.json"
        self.write_pending()
        # Never inspect the machine's actual processes in any fixture.
        fake=mock.patch.object(resources.os,"getpgid",
                               side_effect=ProcessLookupError(errno.ESRCH,"fixture PID is absent"))
        self.pid_probe=fake.start();self.addCleanup(fake.stop)

    def write_pending(self, **change):
        pending={"name":"DemoApp","epoch":self.SEEN-300,"mb":321,"bundle_id":"org.fixture.demo","pids":[self.APPPID]}
        self.state.write_text(json.dumps({"pending_quit":dict(pending,**change)}))

    def proc(self,pid,name,mb=1,uid=None):
        return f"{pid} 1 {self.UID if uid is None else uid} 0 0 {mb*1024} 00:17 S {name}"

    def sample(self, *, extra=(), rc=0, marker=True, stderr="", epoch=None, limit=1, monotonic=1000.0):
        rows=[self.proc(1,"/sbin/launchd",uid=0),self.proc(self.SELF,"/fixture/interpreter",20)] if marker else []
        text="\n".join(rows+list(extra))
        with (mock.patch.object(resources,"run_cmd",return_value=(rc,text,stderr)) as cmd,
              mock.patch.object(resources,"_parse_lsappinfo",return_value={}),
              mock.patch.object(resources.os,"getuid",return_value=self.UID),
              mock.patch.object(resources.os,"getpid",return_value=self.SELF),
              mock.patch.object(resources,"get_proc_rusage",return_value=None),
              mock.patch.object(resources.time,"time",return_value=self.SEEN if epoch is None else epoch),
              mock.patch.object(resources.time,"monotonic",return_value=monotonic)):
            p=resources.collect_processes(limit=limit,observe_quit=True)
        self.assertEqual(cmd.call_count,1); self.assertEqual(cmd.call_args.args[0][0],"ps")
        return p

    def follow(self,procs,*,now=None,dry=False,wall=None,monotonic=1001.0):
        with (mock.patch.object(pp,"_default_quit_runner",side_effect=AssertionError("no apps may be touched")),
              mock.patch.object(pp,"_destructive_blocked",return_value=None),
              mock.patch.object(resources.time,"time",return_value=self.SEEN if wall is None else wall),
              mock.patch.object(resources.time,"monotonic",return_value=monotonic)):
            return pp.ram_guard_cycle(now=self.SEEN if now is None else now,processes=procs,
                        pressure=1,free_pct=80,cfg={"PERF_PLUS_RAM_GUARD":"notify"},
                        state_path=str(self.state),home=str(self.home),dry_run=dry)

    def test_private_followup_is_due_only_for_an_existing_pending_request(self):
        self.assertTrue(pp.ram_guard_followup_due(str(self.state)))
        self.assertFalse(pp.ram_guard_followup_due(str(self.home/"missing")))
        self.state.write_text('{"last_quit_observation":{"name":"Fixture"}}')
        self.assertFalse(pp.ram_guard_followup_due(str(self.state)))

    def test_actual_snapshot_dispatch_requests_followup_only_for_pending_scheduled_tick(self):
        class StopAfterProcessSample(Exception): pass
        for mode,read_only,needs in (("run",False,True),("run",True,False),
                                     ("collect",False,False),("dashboard",True,False)):
            with (self.subTest(mode=mode,read_only=read_only),
                mock.patch.object(pp,"RAM_GUARD_STATE_FILE",str(self.state)),
                mock.patch.object(resources,"collect_processes",return_value={}) as collector,
                mock.patch.object(telemetry,"collect_fast_telemetry",side_effect=StopAfterProcessSample)):
                with self.assertRaises(StopAfterProcessSample):
                    cli.build_snapshot({},{"mode":mode},read_only=read_only)
                expected=mock.call(15,observe_quit=True) if needs else mock.call(15)
                self.assertEqual(collector.call_args_list,[expected])

    def test_dropping_below_top_limit_does_not_claim_exit(self):
        s=self.sample(extra=[self.proc(self.APPPID,"/Applications/DemoApp.app/Contents/MacOS/worker")])
        self.assertNotIn("DemoApp",[row["name"] for row in s["top_coalitions"]])
        r=self.follow(s);self.assertEqual(r["quit_followup"]["state"],"still_running")
        self.assertIn("ram_guard_still_running:DemoApp",r["actions"])
        self.assertIsNone(r["quit_followup"]["memory_gain_attributed_mb"])

    def test_denied_empty_warned_partial_malformed_stale_all_keep_pending(self):
        for sample in (self.sample(rc=1),self.sample(marker=False),self.sample(stderr="permission unavailable"),
                       self.sample(extra=["malformed row"]),self.sample(epoch=self.SEEN-301),
                       self.sample(epoch=self.SEEN+16), {}, {"top_coalitions":[]}):
            with self.subTest(public=sample.get("total_processes")):
                r=self.follow(sample);self.assertEqual(r["quit_followup"]["state"],"unavailable")
                self.assertIn("ram_guard_quit_unverified:DemoApp",r["actions"])
                self.assertIn("pending_quit",json.loads(self.state.read_text()))

    def test_delayed_live_decision_cannot_be_refreshed_by_frozen_scheduler_timestamp(self):
        s=self.sample()
        for wall,mono in ((self.SEEN+301,1001.),(self.SEEN,1301.),
                          (self.SEEN-5,1001.),(self.SEEN,999.)):
            r=self.follow(s,now=self.SEEN,wall=wall,monotonic=mono)
            self.assertEqual(r["quit_followup"]["reason"],"no_fresh_followup")
            self.assertIn("pending_quit",json.loads(self.state.read_text()))
            self.pid_probe.assert_not_called()

    def test_real_mocked_census_confirms_absence_without_freeing_claim(self):
        # Another user's same-named app is not evidence that this user's one persists.
        s=self.sample(extra=[self.proc(999,"/Applications/DemoApp.app/Contents/MacOS/DemoApp",uid=777)])
        r=self.follow(s)
        self.assertEqual(r["quit_followup"]["state"],"exit_observed")
        self.assertIn("ram_guard_exit_observed:DemoApp",r["actions"])
        self.assertIsNone(r["quit_followup"]["memory_gain_attributed_mb"])
        state=json.loads(self.state.read_text());self.assertNotIn("pending_quit",state)
        self.assertEqual(state["last_quit_observation"]["request_footprint_mb"],321)

    def test_parseable_omission_permission_or_any_live_pid_does_not_prove_exit(self):
        s=self.sample()  # both census sentinels, yet no row for this particular app
        self.write_pending(pids=[self.APPPID,self.APPPID+20])
        def one_present(pid):
            if pid==self.APPPID: return 700
            raise ProcessLookupError(errno.ESRCH,"fixture: gone")
        for callback, reason in ((one_present,"original_pid_still_present"),
                                 (PermissionError(errno.EPERM,"fixture: denied"),"pid_presence_unavailable"),
                                 (ProcessLookupError("fixture: status unknown"),"pid_presence_unavailable")):
            self.pid_probe.side_effect=callback
            r=self.follow(s)
            self.assertEqual(r["quit_followup"]["state"],"unavailable")
            self.assertEqual(r["quit_followup"]["reason"],reason)
            self.assertIn("pending_quit",json.loads(self.state.read_text()))
        self.pid_probe.side_effect=ProcessLookupError(errno.ESRCH,"fixture: no such PID")
        self.pid_probe.reset_mock()
        r=self.follow(s);self.assertEqual(r["quit_followup"]["verified_scope"],"recorded_processes_at_observation_only")
        self.assertEqual({args.args[0] for args in self.pid_probe.call_args_list},{self.APPPID,self.APPPID+20})
        self.assertIsNone(r["quit_followup"]["whole_app_termination_attributed"])

    def test_json_round_trip_drops_verification_capability_and_private_full_inventory(self):
        # public top record already contains user-visible identifiers. The followup
        # census itself must not add a complete process list to persisted snapshots.
        s=self.sample(extra=[self.proc(self.APPPID,"/Applications/SecretFixture.app/Contents/MacOS/internal")])
        copy=json.loads(json.dumps(s));self.assertNotIn("_names",copy)
        r=self.follow(copy);self.assertEqual(r["quit_followup"]["state"],"unavailable")
        self.assertIn("pending_quit",json.loads(self.state.read_text()))

    def test_reused_pid_or_legacy_unbound_identity_remains_unknown(self):
        r=self.follow(self.sample(extra=[self.proc(self.APPPID,"/fixture/unrelated")]))
        self.assertEqual(r["quit_followup"]["state"],"unavailable")
        for b in ("","org.fixture.demo"):
            self.write_pending(pids=[],bundle_id=b)
            r=self.follow(self.sample());self.assertEqual(r["quit_followup"]["state"],"unavailable")
        self.assertIn("pending_quit",json.loads(self.state.read_text()))

    def test_preview_does_not_change_state_and_weekly_keeps_requests_separate(self):
        before=self.state.read_bytes()
        r=self.follow(self.sample(),dry=True);self.assertEqual(r["quit_followup"]["state"],"exit_observed")
        self.assertEqual(self.state.read_bytes(),before)
        end=pp.time.mktime(pp.time.strptime("2026-12-18 23:55:00","%Y-%m-%d %H:%M:%S"))
        rows=["2026-12-18 10:00:00 | free=25% | actions=ram_guard_quit:Old:800MB,ram_guard_verified:Old",
              "2026-12-18 10:05:00 | free=25% | actions=ram_guard_quit_requested:DemoApp:321MB",
              "2026-12-18 10:10:00 | free=25% | actions=ram_guard_exit_observed:DemoApp"]
        wk=pp.build_weekly_summary(rows,now=end)["ram_guard"]
        self.assertEqual([q["name"] for q in wk["quit_requests"]],["Old","DemoApp"])
        self.assertEqual([q["name"] for q in wk["apps_observed_exited"]],["DemoApp"])
        self.assertIsNone(wk["quit_mb_total"]);self.assertIsNone(wk["memory_gain_attributed_mb"])


if __name__=="__main__": unittest.main()
