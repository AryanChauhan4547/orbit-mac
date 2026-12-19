"""Acquisition → triage → isolated effective config; no OS probe or command is executed."""
import sys
from contextlib import ExitStack
from pathlib import Path
from unittest import mock
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import test_governor_scheduled_receipts as scheduled
from sys_optimizer import cli, core, dev_env as dev, governor, telemetry as tel


class CollectorEvidence(scheduled.unittest.TestCase):
    def setUp(self):
        self.fixture=scheduled.ScheduledGovernor()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.folder=self.fixture.tracker.parent
        self.lookup={
            "sysctl":(0,"{ sec = 123, usec = 0 }\ntotal = 32M used = 0M\n1073741824\n8\n4\n4\n{ 1.00 1.25 1.50 }\n48\n1",""),
            "df":(0,"Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/fixture 500000000 120000000 380000000 24% /Generated",""),
            "sysload":(0,"Combined Level = Great\nThermal Level = Great",""),
            "batt":(0,"Now drawing from 'AC Power'\n -InternalBattery-0 84%; charging;",""),
            "lpm":(0,"System-wide power settings:\n lowpowermode   0\n",""),
        }

    def build(self, *, running=None, cmdout=None):
        def fake(argv, **kw):
            if argv[0] in ("sysctl","df"):
                return self.lookup[argv[0]]
            if argv[0]=="pmset":
                return self.lookup[argv[2] if len(argv)==3 else "lpm"]
            return 1,"","synthetic unavailable"
        with ExitStack() as st:
            st.enter_context(mock.patch.object(tel,"run_cmd",side_effect=fake))
            for key,result in [("get_nsprocessinfo_state",None),("_collect_vm_stat",{}),("collect_disk_io",{}),
                               ("get_host_cpu_ticks",{}),("get_per_core_cpu_ticks",[]),("read_epoch",0)]:
                st.enter_context(mock.patch.object(tel,key,return_value=result))
            t=tel.collect_fast_telemetry(dict(core.DEFAULT_CONF))
            program=self.folder/("missing" if running is None else "fixture-program")
            if running is not None:
                program.write_text("inert fixture: never execute");program.chmod(0o700)
            for name,path in (("COLIMA_BIN",program),("COLIMA_PID",self.folder/"no-pid"),
                              ("COLIMA_ACTIVE_DIR",self.folder/"no-tracker"),("REAL_DOCKER",self.folder/"no-docker")):
                st.enter_context(mock.patch.object(dev,name,str(path)))
            st.enter_context(mock.patch.object(dev,"read_epoch",return_value=0))
            st.enter_context(mock.patch.object(dev,"run_cmd",return_value=cmdout or (124,"","timeout")))
            col=dev.probe_colima(dict(core.DEFAULT_CONF), t["power"], deep_probe=True)
        self.fixture.snap={"telemetry":t,"colima":col}
        self.fixture.signals=governor.extract_telemetry_signals(self.fixture.snap)
        return t,col

    def test_clean_positive_readable_configuration(self):
        t,col=self.build()
        self.assertTrue(all(t["governor_inputs"].values()))
        self.assertEqual("configured_program_absent",col["governor_colima_observation"])
        self.assertTrue(self.fixture.tick()["applied"])

    def test_existing_positive_status_known_and_workload_priority(self):
        _, col=self.build(running=True,cmdout=(0,"","INFO[0000] colima is running using Virtualization.Framework\nINFO[0000] arch: aarch64"))
        self.assertEqual("reported_running",col["governor_colima_observation"])
        self.assertEqual("awaiting_confirmation", self.fixture.tick()["reason"])

    def test_denied_disk_power_thermal_lpm_or_corrupted_cpu_cannot_apply(self):
        for key in ("df","sysload","batt","lpm","sysctl"):
            good=self.lookup[key]
            try:
                for bad in ((1,"","denied"), (0,good[1],"partial read"), (0,"not a measurement","")):
                    with self.subTest(key=key, rc=bad[0], err=bad[2]):
                        self.lookup[key]=bad
                        t,_=self.build()
                        self.assertFalse(all(t["governor_inputs"].values()))
                        self.assertEqual("telemetry_unavailable",self.fixture.tick()["reason"])
                        self.assertEqual("diagnostic",self.fixture.actual())
            finally: self.lookup[key]=good

    def test_unproven_colima_negative_and_active_trackers_are_indeterminate(self):
        for reply in ((124,"","timeout"),(1,"","FATA[0000] colima is not running"),(0,"","")):
            self.build(running=True,cmdout=reply)
            self.assertEqual("workload_unverified",self.fixture.tick()["reason"])
        self.build()
        self.fixture.snap["colima"]["active_docker_cmds"]=2
        self.assertEqual("workload_unverified",self.fixture.tick()["reason"])

    def test_direct_high_priority_measurement_not_assumed_colima_absence(self):
        self.lookup["df"]=(0,"Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/fixture 500000000 499000000 1000000 99% /Generated","")
        self.build(running=True,cmdout=(124,"","timeout"))
        r=self.fixture.tick()
        self.assertTrue(r["applied"],r)
        self.assertEqual("maintenance",r["to"])

    def test_clean_sysctl_exit_does_not_make_default_cpu_genuine(self):
        code,text,err=self.lookup["sysctl"]
        self.lookup["sysctl"]=(0,text.replace("\n8\n","\nunknown\n").replace("{ 1.00 1.25 1.50 }","missing"),"")
        t,_=self.build()
        self.assertEqual(8,t["cpu"]["hw_ncpu"])  # historic display fallback only
        self.assertFalse(t["governor_inputs"]["cpu"]); self.assertFalse(self.fixture.tick()["applied"])

    def full_cycle(self, fail_checkpoint=False):
        import test_integration_wiring as wiring
        from sys_optimizer import perf_plus as pp, incidents, security, twin
        import sqlite3
        from contextlib import closing
        t,col=self.build()
        snap=wiring._snapshot()
        snap.update(telemetry=t,colima=col,cpu_usage={},battery_detail={},security={"posture":{}},health_score={"total":90,"grade":"A"})
        real_get,real_rec,real_set=governor.get_active_profile,governor.recommend_profile,governor.set_profile
        decision,save=pp.governor_auto_decision,pp._save_state
        actual_persist=cli._persist_snapshot
        if fail_checkpoint:
            self.fixture.conn.executescript("CREATE TABLE fk_par(id PRIMARY KEY); CREATE TABLE fk_ch(id REFERENCES fk_par DEFERRABLE INITIALLY DEFERRED);"
                "CREATE TEMP TRIGGER deny_telemetry_commit AFTER INSERT ON telemetry_samples BEGIN INSERT INTO fk_ch VALUES(77); END;")
        def snap_fn():
            governor.get_active_profile.side_effect=real_get; governor.recommend_profile.side_effect=real_rec
            governor.set_profile.side_effect=real_set;pp.governor_auto_decision.side_effect=decision
            pp._save_state.side_effect=save
            governor.evaluate_governor_step.return_value={"state":"NORMAL","signals":governor.extract_telemetry_signals(snap),
                    "deferred_tasks": [], "task_ledger":None,"transitioned":False}
            dev.perform_colima_idle_check.side_effect=lambda *a,**kw: {"actions":[],"colima":col}
            return snap
        with ExitStack() as st:
            for obj,k,v in ((cli,"_record_network_sample_fast",{}),(security,"accept_security_baseline",{}),
                            (incidents,"sync_incidents_and_alerts",{}),(twin,"update_twin_baselines",{}),(cli,"prune_retention",None)):
                st.enter_context(mock.patch.object(obj,k,return_value=v))
            h=wiring.LoopHarness()
            try:
                line=h.run_cycle(writer=self.fixture.conn,persist_fn=actual_persist,snapshot_fn=snap_fn,
                                 cfg={"ORBIT_EMERGENCY_DISABLE":0},quiet_actions=True)
            finally: h.doCleanups()
        with closing(sqlite3.connect(self.fixture.db)) as independent:
            count=independent.execute("SELECT COUNT(*) FROM telemetry_samples").fetchone()[0]
        return snap["profile_decision"],line,count

    def test_whole_loop_real_snapshot_commits_before_observed_switch(self):
        result,line,count=self.full_cycle()
        self.assertTrue(result["applied"],result)
        self.assertIn("profile:diagnostic->balanced",line)
        self.assertEqual(1,count); self.assertEqual("balanced",self.fixture.actual())

    def test_whole_loop_denied_telemetry_commit_never_switches(self):
        result,line,count=self.full_cycle(fail_checkpoint=True)
        self.assertFalse(result["applied"]); self.assertEqual("cycle_database_checkpoint_unconfirmed",result["reason"])
        self.assertNotIn("profile:diagnostic->balanced",line)
        self.assertEqual(0,count); self.assertEqual("diagnostic",self.fixture.actual())

    def test_conflicting_thermal_display_does_not_become_a_measured_eco_request(self):
        self.lookup["sysload"]=(0,"Thermal Level = Great\nhistorical thermal level = Poor","")
        t,_=self.build()
        self.assertFalse(t["governor_inputs"]["thermal"]);self.assertFalse(self.fixture.tick()["applied"])
        self.assertEqual("diagnostic",self.fixture.actual())
