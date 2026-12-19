"""Generated configs, the real offline dashboard, and a scheduler with all actions inert."""
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import unittest
from unittest import mock
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"src"))
from sys_optimizer import cleanup_policy as cp, core, dashboard
import test_integration_wiring as wiring


class ScheduledStoragePolicyView(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.base=Path(tmp.name)/"prefs"; self.runtime=Path(tmp.name)/"runtime"
        for name, value in (("CONF_FILE",self.base),("RUNTIME_CONF",self.runtime)):
            patch=mock.patch.object(core,name,str(value));patch.start();self.addCleanup(patch.stop)
        self.clear={"paused":False,"reason":None}
        self.scopes=("global","tier_a","duplicates")
        self.labels=("global_cleanup","auto_clean","dup_clean")

    def run_dashboard(self, **inputs):
        h=wiring.LoopHarness("runTest"); snapshots=[]
        def build():
            snap=wiring._snapshot(); snapshots.append(snap);return snap
        try:
            h.run_cycle(snapshot_fn=build,quiet_actions=True,**inputs)
            path=Path(h.tmp,"dashboard.html")
            text=path.read_text()
            data=json.loads(re.search(r'<script id="sysopt-data" type="application/json">(.*?)</script>',text,re.S)[1])
            calls=[h.m[key].call_count for key in ("housekeeping","heavy","auto_clean","dup")]
            modules={m["key"]:m for m in data["adaptive"]["modules"]["modules"]}
            return data["snapshot"]["automatic_cleanup_policy"], calls, [modules[k] for k in self.labels], snapshots
        finally:h.doCleanups()

    def test_active_full_dashboard_transfers_scheduled_evidence_to_fresh_gui_snapshot(self):
        self.base.write_text("AUTO_CLEAN=1\nPERF_PLUS_AUTO_CLEAN=report\nPERF_PLUS_DUP_CLEAN=0\n")
        cfg=core.load_config(str(self.base),str(self.runtime))
        policy, calls, labels, snaps=self.run_dashboard(cfg=cfg)
        self.assertGreaterEqual(len(snaps),2)
        self.assertIsNot(snaps[0],snaps[1])
        self.assertEqual(policy,snaps[0]["automatic_cleanup_policy"])
        self.assertEqual([policy[k]["mode"] for k in self.scopes],["apply","report","off"])
        self.assertEqual([p["state"] for p in labels],["eligible","report_only","off"])
        self.assertEqual(calls,[1,1,1,0])
        self.assertTrue(all(not m["toggleable"] and "does not mean it ran" in m["disabled_reason"] for m in labels))
        self.assertEqual(len({policy[k]["observed_epoch"] for k in self.scopes}),1)

    def test_configured_global_off_is_never_mistaken_for_an_action_or_safety_fault(self):
        self.base.write_text("AUTO_CLEAN=0\n");self.runtime.write_text("AUTO_CLEAN=1\n")
        policy,calls,labels,_=self.run_dashboard(cfg=core.load_config(str(self.base),str(self.runtime)))
        self.assertEqual(calls,[0,0,0,0]);self.assertEqual([m["state"] for m in labels],["off"]*3)
        self.assertTrue(all(r["configured_mode"]=="off" and r["scheduler_pause"] is None for r in policy.values()))
        self.assertTrue(all("base:AUTO_CLEAN" in r["configured_sources"] for r in policy.values()))

    def test_scheduler_wide_safe_or_journal_pause_applies_to_all_scopes_without_new_actions(self):
        for kwargs,reason in (({"safe":True},"safe_mode"),
                              ({"journal_error":OSError("synthetic journal unavailable")},"safety_unverified:journal_unresolved")):
            with self.subTest(reason=reason):
                policy,calls,labels,_=self.run_dashboard(**kwargs)
                self.assertEqual(calls,[0,0,0,0]);self.assertEqual([m["state"] for m in labels],["blocked"]*3)
                self.assertTrue(all(r["mode"]=="off" and r["configured_mode"]=="apply"
                                    and r["scheduler_pause"]==reason for r in policy.values()))
                self.assertTrue(all(reason in m["disabled_reason"] for m in labels))

    def test_late_scheduler_pause_labels_final_state_not_earlier_work(self):
        policy,calls,labels,_=self.run_dashboard(hardening_fn=lambda **_:{"safe_mode":True})
        self.assertEqual(calls[:2],[1,1]);self.assertEqual(calls[2:],[0,0])
        self.assertTrue(all(row["scheduler_pause"]=="safe_mode" for row in policy.values()))
        self.assertTrue(all(m["state"]=="blocked" for m in labels))

    def test_partial_preferences_unknown_or_read_gate_failure_never_look_enabled(self):
        self.base.write_text("PERF_PLUS_AUTO_CLEAN=maybe\nPERF_PLUS_DUP_CLEAN=report\n")
        cfg=core.load_config(str(self.base),str(self.runtime)); gate=cp.Gate(cfg)
        with mock.patch.object(core,"destructive_blocked_reason",return_value=None) as check:
            view=gate.describe_scheduled(self.clear,1000)
        check.assert_called_once()
        mods=dashboard.build_module_toggles(cleanup_policy=view)["modules"]
        badges={m["key"]:m for m in mods}
        self.assertIsNone(view["tier_a"]["configured_mode"])
        self.assertEqual(badges["auto_clean"]["state"],"blocked")
        self.assertIn("preference unavailable",badges["auto_clean"]["disabled_reason"])
        self.assertEqual(badges["dup_clean"]["state"],"report_only")
        for observation in (OSError("synthetic denial"), "safety_unverified:safe_mode_unreadable", False):
            options={"side_effect":observation} if isinstance(observation,Exception) else {"return_value":observation}
            with mock.patch.object(core,"destructive_blocked_reason",**options) as check:
                view=gate.describe_scheduled(self.clear,1000)
            self.assertEqual(check.call_count,1)
            self.assertTrue(all(r["mode"]=="off" and r["safety_gate"] for r in view.values()))

    def test_actual_generated_hard_safety_file_gives_same_read_only_provenance_for_all(self):
        safe=self.base.parent/"safe-mode.json"; missing=self.base.parent/"no-sentinel"
        observed=core.destructive_blocked_reason
        def local_reason(cfg, **kwargs):
            return observed(cfg,env={},sentinel_path=str(missing),safe_mode_path=str(safe),**kwargs)
        for contents, expected in (('{"active":true}',"safe_mode"),('invalid-json',"safety_unverified:safe_mode_unreadable")):
            safe.write_text(contents)
            with mock.patch.object(core,"destructive_blocked_reason",side_effect=local_reason) as check:
                policy=cp.Gate().describe_scheduled(self.clear,1000)
            check.assert_called_once()
            self.assertTrue(all(r["safety_gate"]==expected and r["configured_mode"]=="apply"
                                and r["sources"]==["existing_safety_gate"] for r in policy.values()))
            self.assertEqual(safe.read_text(),contents)

    def test_corrupt_or_legacy_partial_fields_do_not_get_an_eligible_badge(self):
        gate=cp.Gate()
        view=gate.describe_scheduled(self.clear,1000)
        self.assertEqual(view["global"]["mode"],"apply")
        cases=[{}, {"global":{"mode":"apply"}},
               dict(view) | {"global":dict(view["global"],safety_gate="safe_mode")},
               dict(view) | {"global":dict(view["global"],configured_sources=["base_file_unverified"])}]
        for data in cases:
            row=dashboard.build_module_toggles(cleanup_policy=data)["modules"][0]
            self.assertEqual((row["key"],row["state"],row["kind"]),("global_cleanup","unknown","unavailable"))
            self.assertFalse(row["toggleable"])
