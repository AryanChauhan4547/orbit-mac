"""Simulated normal scheduled profile action; all hardware and OS action paths are inert."""
import json
import os
import sqlite3
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from sys_optimizer import cli, core, governor, perf_plus as pp

NOW=1_800_000_000

class ScheduledGovernor(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        folder=Path(tmp.name)
        self.conf=str(folder/"runtime")
        self.tracker=folder/"tracker"
        self.db=folder/"history"
        self.conn=core.open_writer_db(str(self.db)); self.addCleanup(self.conn.close)
        for obj,name,val in ((governor,"RUNTIME_CONF",self.conf),(core,"CONF_FILE",str(folder/"config")),(pp,"PERF_PLUS_STATE",str(self.tracker))):
            m=patch.object(obj,name,val); m.start(); self.addCleanup(m.stop)
        m=patch.object(cli.time,"time", return_value=NOW);m.start();self.addCleanup(m.stop)
        m=patch.object(cli,"_auto_actions_paused", return_value={"paused":False});self.pause=m.start();self.addCleanup(m.stop)
        self.cfg={"ORBIT_EMERGENCY_DISABLE":0}
        self.recovery={"unresolved":0}
        self.snap={"colima":{"running":False,"governor_colima_observation":"configured_program_absent","governor_tracked_commands_observed":True,"active_docker_cmds":0}, "telemetry":{"epoch":NOW,
                   "governor_inputs":dict.fromkeys(("cpu","pressure","power_source","lpm","thermal","disk"), True),
                   "power":{"on_battery":False,"battery_pct":85,"low_power_mode":0},
                   "memory":{"vm_pressure_level":1,"free_pct":50},
                   "cpu":{"hw_ncpu":6,"load_1m":1}, "sysload":{"thermal_healthy":True,"thermal_state":"nominal"},
                   "disk":{"critical":False}}}
        self.signals=governor.extract_telemetry_signals(self.snap)
        self.assertTrue(governor.set_profile(self.conn,"diagnostic",reason="fixture")["ok"])
        self.tracker.write_text(json.dumps({"gov_candidate":"balanced","gov_candidate_count":1,"unrelated":62}))

    def tick(self):
        return cli._profile_tick(self.conn,self.cfg,self.snap,self.signals,self.recovery)

    def actual(self):
        with closing(sqlite3.connect(self.db)) as reader:
            return reader.execute("SELECT active_profile FROM governor_state WHERE id=1").fetchone()[0]

    def test_valid_cycle_commits_its_own_snapshot_and_confirms_cooldown(self):
        self.conn.execute("CREATE TABLE scheduled(epoch INTEGER)")
        self.conn.execute("INSERT INTO scheduled VALUES(?)",(NOW,))
        self.assertTrue(self.conn.in_transaction)
        out=self.tick()
        self.assertTrue(out["applied"],out)
        with closing(sqlite3.connect(self.db)) as other:
            self.assertEqual([(NOW,)],other.execute("SELECT epoch FROM scheduled").fetchall())
        self.assertEqual("balanced",self.actual())
        stored=json.loads(self.tracker.read_text())
        self.assertEqual((NOW,62),(stored["gov_last_switch_epoch"],stored["unrelated"]))

    def test_failed_runtime_does_not_consume_cooldown_and_healthy_retry_works(self):
        with patch.object(governor,"atomic_write_text",side_effect=OSError("denied")):
            out=self.tick()
        self.assertEqual("apply_unconfirmed",out["status"]);self.assertEqual("diagnostic",self.actual())
        self.assertNotIn("gov_last_switch_epoch",json.loads(self.tracker.read_text()))
        self.assertTrue(self.tick()["applied"])

    def test_cycle_checkpoint_failure_never_changes_runtime(self):
        self.conn.executescript("CREATE TABLE pa(id INTEGER PRIMARY KEY); CREATE TABLE ch(id REFERENCES pa DEFERRABLE INITIALLY DEFERRED);")
        self.conn.execute("INSERT INTO ch VALUES(7)")
        out=self.tick()
        self.assertEqual("cycle_database_checkpoint_unconfirmed",out["reason"])
        self.assertEqual("diagnostic",self.actual())
        self.assertEqual(0,core.load_config(runtime_path=self.conf)["AUTO_CLEAN"])
        self.assertNotIn("gov_last_switch_epoch",json.loads(self.tracker.read_text()))

    def test_missing_future_stale_partial_and_invalid_signals_refuse(self):
        for valid in (False,1,None):
            with self.subTest(valid=valid):
                self.signals["available"]=valid
                self.assertFalse(self.tick()["applied"])
        self.signals["available"]=True
        for epoch in (NOW-601,NOW+2,float("nan")):
            self.snap["telemetry"]["epoch"]=epoch
            self.assertFalse(self.tick()["applied"])
        self.snap["telemetry"]["epoch"]=NOW
        for obj,key,val in (("power","on_battery",None),("cpu","load_1m",float("nan")),("memory","vm_pressure_level",True),
                            ("disk","critical",None),("sysload","thermal_healthy",None)):
            prev=self.snap["telemetry"][obj][key];self.snap["telemetry"][obj][key]=val
            self.assertFalse(self.tick()["applied"]);self.snap["telemetry"][obj][key]=prev
        self.assertEqual("diagnostic",self.actual())
        self.assertNotIn("gov_last_switch_epoch",json.loads(self.tracker.read_text()))

    def test_late_safety_before_publication_retains_prior_profile(self):
        self.pause.side_effect=[{"paused":False},{"paused":False},{"paused":True}]
        out=self.tick();self.assertEqual("admission_changed",out["reason"])
        self.assertEqual("diagnostic",self.actual());self.assertNotIn("gov_last_switch_epoch",json.loads(self.tracker.read_text()))

    def test_uncertain_prior_or_tracker_or_manual_hold_not_broadened(self):
        old=self.tracker.read_bytes();self.tracker.write_text("{not valid")
        self.assertFalse(self.tick()["applied"]);self.assertEqual("{not valid",self.tracker.read_text())
        self.tracker.write_bytes(old)
        self.assertTrue(governor.set_profile(self.conn,"silent")["ok"])
        self.assertEqual("manual_profile_respected_24h",self.tick()["reason"])
        self.recovery["unresolved"]=1
        self.assertEqual("journal_unresolved",self.tick()["reason"])
        self.assertEqual("silent",self.actual())

    def test_readback_separates_applied_from_failed_cooldown_receipt(self):
        with patch.object(pp,"_save_state",return_value=None):
            out=self.tick()
        self.assertTrue(out["applied"]);self.assertEqual("unconfirmed",out["tracker"])
        self.assertNotIn("gov_last_switch_epoch",json.loads(self.tracker.read_text()))

    def test_database_auto_switch_time_still_guards_when_tracker_save_fails(self):
        with patch.object(pp,"_save_state",return_value=None):
            self.assertEqual("unconfirmed", self.tick()["tracker"])
        self.snap["telemetry"]["cpu"]["load_1m"]=6.0
        old=json.loads(self.tracker.read_text())
        old.update(gov_candidate="performance",gov_candidate_count=3)
        self.tracker.write_text(json.dumps(old))
        self.assertEqual("cooldown", self.tick()["reason"])
        self.assertEqual("balanced",self.actual())

    def test_existing_config_and_environment_off_never_switch_or_touch_tracker(self):
        path=Path(core.CONF_FILE)
        before=self.tracker.read_bytes()
        for body in ("PERF_PLUS_GOVERNOR_AUTO=0", "ORBIT_GOVERNOR_ENABLED='off'", "PERF_PLUS_GOVERNOR_AUTO=",
                     'PERF_PLUS_GOVERNOR_AUTO="1', "PERF_PLUS_GOVERNOR_AUTO=1\nPERF_PLUS_GOVERNOR_AUTO=0",
                     "PERF_PLUS_GOVERNOR_AUTO=2"):
            path.write_text(body)
            self.assertEqual("disabled_or_unknown",self.tick()["reason"],body)
            self.assertEqual(before,self.tracker.read_bytes());self.assertEqual("diagnostic",self.actual())
        path.write_text("PERF_PLUS_GOVERNOR_AUTO=0")
        self.assertEqual(0,core.load_config(str(path),self.conf)["PERF_PLUS_GOVERNOR_AUTO"])
        path.write_text("PERF_PLUS_GOVERNOR_AUTO=1")
        with patch.dict(os.environ,{"PERF_PLUS_GOVERNOR_AUTO":"0"}):
            self.assertEqual("disabled_or_unknown",self.tick()["reason"])
        self.assertTrue(self.tick()["applied"])

    def test_owner_turns_switch_off_during_planning(self):
        plan=pp.governor_auto_decision
        def decide(*args,**kwargs):
            Path(core.CONF_FILE).write_text("PERF_PLUS_GOVERNOR_AUTO=0")
            return plan(*args,**kwargs)
        with patch.object(pp,"governor_auto_decision",side_effect=decide):
            self.assertEqual("disabled_or_unknown",self.tick()["reason"])
        self.assertEqual("diagnostic",self.actual())

    def test_explicit_base_or_env_off_vetoes_only_new_enabling_write(self):
        path=Path(core.CONF_FILE)
        start=self.tracker.read_bytes()
        for key in ("AUTO_CLEAN",):
            path.write_text(key+"=0")
            self.assertEqual("explicit_cleanup_off_or_unknown",self.tick()["reason"])
            path.unlink()
            with patch.dict(os.environ,{key:"0"}):
                self.assertEqual("explicit_cleanup_off_or_unknown",self.tick()["reason"])
        self.assertEqual(start,self.tracker.read_bytes());self.assertEqual("diagnostic",self.actual())
        # Effective diagnostic AUTO_CLEAN=0 is not evidence of a durable owner veto.
        self.cfg["AUTO_CLEAN"]=0
        self.assertTrue(self.tick()["applied"])

    def test_fresh_emergency_file_during_planning_blocks_without_a_receipt(self):
        plan=pp.governor_auto_decision
        for key in ("ORBIT_EMERGENCY_DISABLE","PERF_PLUS_EMERGENCY_STOP"):
            with self.subTest(key=key):
                path=Path(core.CONF_FILE);path.write_text(key+"=0")
                start=self.tracker.read_bytes()
                def plan_then_change(*args,**kwargs):
                    path.write_text(key+"=1")
                    return plan(*args,**kwargs)
                with patch.object(pp,"governor_auto_decision",side_effect=plan_then_change):
                    out=self.tick()
                self.assertEqual("emergency_setting_active_or_unknown",out["reason"])
                self.assertEqual("deferred",out["status"]);self.assertEqual("diagnostic",self.actual())
                self.assertEqual(start,self.tracker.read_bytes());self.assertNotIn("receipt",out)

    def test_emergency_or_clean_veto_after_sql_stage_preserves_rows_and_tracker(self):
        actual=governor.set_profile;start=self.tracker.read_bytes()
        path=Path(core.CONF_FILE)
        for line,expected in (("AUTO_CLEAN=0","explicit_cleanup_off_or_unknown"),
                              ("ORBIT_EMERGENCY_DISABLE=1","emergency_setting_active_or_unknown")):
            path.write_text("")
            def stage(*args,**kwargs):
                previous=kwargs["admission"]
                def deny():
                    path.write_text(line)
                    return previous()
                return actual(*args, **dict(kwargs,admission=deny))
            with patch.object(governor,"set_profile",side_effect=stage):
                out=self.tick()
            self.assertEqual(("deferred","admission_changed",expected), (out["status"],out["reason"],out["gate_reason"]))
            self.assertEqual("not_attempted",out["receipt"]["runtime_write"])
            self.assertEqual("diagnostic",self.actual());self.assertEqual(start,self.tracker.read_bytes())
            self.assertFalse(self.conn.in_transaction)
