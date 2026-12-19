"""No host scans, removals, or service/OS operations: real loader + inert scheduled routes."""
import json
import os
import sys
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest import mock
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"src"))
from sys_optimizer import cleanup_policy as cp, core, perf_plus as pp, storage
import test_integration_wiring as wiring


class CleanupOptOut(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup);self.root=Path(tmp.name)
        self.base=self.root/"base";self.rt=self.root/"runtime"
        for key,val in (("CONF_FILE",self.base),("RUNTIME_CONF",self.rt)):
            p=mock.patch.object(core,key,str(val));p.start();self.addCleanup(p.stop)
        settings={"AUTO_CLEAN","PERF_PLUS_AUTO_CLEAN","PERF_PLUS_DUP_CLEAN"}
        p=mock.patch.dict(os.environ, {k:v for k,v in os.environ.items() if k not in settings},clear=True)
        p.start();self.addCleanup(p.stop)

    def load(self):
        return core.load_config(str(self.base),str(self.rt))

    def test_actual_loader_more_restrictive_source_wins_without_rewriting(self):
        self.rt.write_text("AUTO_CLEAN=1\n")
        self.base.write_text("AUTO_CLEAN=0\nPERF_PLUS_AUTO_CLEAN=1\n")
        self.assertEqual(0,self.load()["AUTO_CLEAN"])
        self.assertEqual("base:AUTO_CLEAN",self.load()["automatic_cleanup_policy"]["global"]["sources"][0])
        self.base.write_text("AUTO_CLEAN=1\nPERF_PLUS_AUTO_CLEAN=report\nPERF_PLUS_DUP_CLEAN=0")
        cfg=self.load();p=cp.Gate(cfg).snapshot()
        self.assertEqual(["apply","report","off"],[p[k]["mode"] for k in ("global","tier_a","duplicates")])
        self.rt.write_text("AUTO_CLEAN=0")
        self.assertEqual(["off"]*3,[cp.Gate(self.load()).mode(k) for k in ("global","tier_a","duplicates")])
        self.rt.write_text("AUTO_CLEAN=1")
        with mock.patch.dict(os.environ,{"AUTO_CLEAN":"0"}):
            self.assertEqual("off",cp.Gate(self.load()).mode("tier_a"))
        self.assertEqual("AUTO_CLEAN=1",self.rt.read_text());self.assertTrue(self.base.read_text().endswith("=0"))

    def test_unavailable_bad_duplicate_or_changed_files_do_not_enable(self):
        self.rt.write_text("AUTO_CLEAN=1")
        for text in ('AUTO_CLEAN=','AUTO_CLEAN="1','AUTO_CLEAN=maybe','AUTO_CLEAN=0\nAUTO_CLEAN=1','export AUTO_CLEAN=1'):
            self.base.write_text(text)
            self.assertEqual("off",cp.Gate(self.load()).mode("global"),text)
            self.assertEqual(text,self.base.read_text())
        self.base.unlink();self.base.symlink_to(self.root/"absent")
        self.assertTrue(all(s["mode"]=="off" for s in cp.Gate(self.load()).snapshot().values()))
        self.assertTrue(self.base.is_symlink())
        self.base.unlink();self.base.write_text("AUTO_CLEAN=1")
        gate=cp.Gate();self.assertEqual("apply",gate.mode("global"))
        self.base.write_text("AUTO_CLEAN=0")
        self.assertEqual("off",gate.mode("global"))
        self.base.unlink()
        self.assertEqual("apply",cp.Gate().mode("global"))  # genuine undeclared default, not an unreadable file

    def run_routes(self,argv=(),flip_after_hk=False):
        h=wiring.LoopHarness()
        def snapshot():
            snap=wiring._snapshot()
            if flip_after_hk:
                def before_next(*_,**kw):
                    self.base.write_text("AUTO_CLEAN=0")
                    return {"ok":True,"dry_run":False,"files_deleted":0,"bytes_reclaimed":0}
                storage.run_autonomous_housekeeping.side_effect=before_next
            return snap
        try:
            line=h.run_cycle(argv=argv,cfg=self.load(),snapshot_fn=snapshot,quiet_actions=True)
            calls=[h.m[k].call_count for k in ("housekeeping","heavy","auto_clean","dup")]
            heavy=h.m["heavy"].call_args
            return calls,line,heavy
        finally:h.doCleanups()

    def test_all_four_existing_scheduled_entries_and_explicit_clean(self):
        self.rt.write_text("AUTO_CLEAN=1");self.base.write_text("AUTO_CLEAN=0")
        calls,line,_=self.run_routes()
        self.assertEqual([0,0,0,0],calls);self.assertNotIn("hk_removed:",line)
        calls,_,heavy=self.run_routes(("--clean",))
        self.assertEqual([0,1,0,0],calls);self.assertIs(heavy.kwargs["automatic"],False)
        self.base.write_text("AUTO_CLEAN=1")
        calls,_,heavy=self.run_routes()
        self.assertEqual([1,1,1,1],calls);self.assertIs(heavy.kwargs["automatic"],True)
        self.base.write_text("AUTO_CLEAN=1\nPERF_PLUS_AUTO_CLEAN=0\nPERF_PLUS_DUP_CLEAN=0")
        self.assertEqual([1,1,0,0],self.run_routes()[0])

    def test_late_global_off_skips_remaining_scheduled_routes(self):
        self.base.write_text("AUTO_CLEAN=1")
        self.assertEqual([1,0,0,0],self.run_routes(flip_after_hk=True)[0])

    def test_tier_a_off_report_apply_and_late_veto_in_real_cycle(self):
        item={"path":str(self.root/"never-removed"),"age_days":65,"category":"yarn_cache","size_bytes":1024}
        for i,(mode,scans,applies) in enumerate((("0",0,0),("report",1,0),("1",1,1))):
            self.base.write_text("PERF_PLUS_AUTO_CLEAN="+mode)
            scan=mock.Mock(return_value={"items":[item]});apply=mock.Mock(return_value={"moved":[],"freed_bytes":9999})
            r=pp.auto_clean_cycle(now=1800000000,cfg=self.load(),state_path=str(self.root/f"t{i}"),scan_fn=scan,apply_fn=apply)
            self.assertEqual((scans,applies),(scan.call_count,apply.call_count));self.assertNotIn("9999",str(r.get("actions",[])))
            if mode=="report":self.assertTrue(r["report_only"])
        self.base.write_text("PERF_PLUS_AUTO_CLEAN=1")
        def scan(**kw):
            self.base.write_text("PERF_PLUS_AUTO_CLEAN=report")
            return {"items":[item]}
        apply=mock.Mock();r=pp.auto_clean_cycle(now=1800000000,cfg=self.load(),state_path=str(self.root/"late"),scan_fn=scan,apply_fn=apply)
        self.assertTrue(r["report_only"]);apply.assert_not_called()
        self.assertEqual("report",r["cleanup_policy"]["mode"])

    def test_duplicates_off_and_report_use_inert_source_never_stage(self):
        state=self.root/"dups";state.write_text(json.dumps({"dup_crosscheck_v1":1}))
        for text,expected in (("PERF_PLUS_DUP_CLEAN=0",0),("PERF_PLUS_DUP_CLEAN=report",1)):
            self.base.write_text(text);scan=mock.Mock(return_value=[])
            with mock.patch.object(pp,"_stage_exact_candidates",side_effect=AssertionError("no stage")):
                result=pp.dup_clean_cycle(now=1800000000,cfg=self.load(),state_path=str(state),scan_fn=scan)
            self.assertEqual(expected,scan.call_count)
            if expected:self.assertTrue(result["report_only"]);self.assertEqual((0,0),(result["staged_bytes"],result["freed_bytes"]))

    def test_direct_storage_helpers_block_before_enumeration_no_fake_bytes(self):
        self.base.write_text("AUTO_CLEAN=0")
        with mock.patch.object(storage,"_run_autonomous_housekeeping") as h, mock.patch.object(storage,"_perform_heavy_cleanup") as heavy:
            for r in (storage.run_autonomous_housekeeping(cfg=self.load()),
                      storage.perform_heavy_cleanup(self.load(),False,automatic=True)):
                self.assertFalse(r.get("actions"));self.assertEqual(0,r["bytes_reclaimed"]);self.assertIn("skipped",r)
            h.assert_not_called();heavy.assert_not_called()
            storage.perform_heavy_cleanup(self.load(),False,automatic=False)
            self.assertEqual(1,heavy.call_count)

    def test_last_bounded_remove_and_tool_veto_uses_no_real_operation(self):
        self.base.write_text("AUTO_CLEAN=1");gate=cp.Gate(self.load())
        def prior(*a,**kw):
            self.base.write_text("AUTO_CLEAN=0");return {"ok":True}
        with cp.automatic(gate,"global"),mock.patch.object(storage,"_crosscheck_gate",side_effect=prior), \
             mock.patch.object(storage.os,"unlink",side_effect=AssertionError("never remove")), \
             mock.patch.object(storage,"run_cmd",side_effect=AssertionError("never start tool")):
            self.assertEqual((False,"automatic_cleanup_opt_out"),storage._gated_remove("/generated/never-touched"))
            self.assertEqual((-1,"automatic_cleanup_opt_out"),storage._gated_tool_prune("/generated",["inert"],1,1800000000))

    def test_existing_housekeeping_log_veto_leaves_generated_bytes_unchanged(self):
        f=self.root/"generated.log";f.write_bytes(b"0123456789"*6)
        before=f.read_bytes();self.base.write_text("AUTO_CLEAN=1");g=cp.Gate(self.load())
        with cp.automatic(g,"global"),mock.patch.object(storage,"_LAUNCHD_STDERR_MAX_BYTES",16),mock.patch.object(storage,"_LAUNCHD_STDERR_KEEP_BYTES",8):
            self.assertEqual("apply",g.mode("global"));self.base.write_text("AUTO_CLEAN=0")
            res=storage._rotate_launchd_stderr_log(str(f))
        self.assertFalse(res["rotated"]);self.assertEqual(0,res["bytes_reclaimed"]);self.assertEqual(before,f.read_bytes())

    def test_late_optout_in_cooldown_does_not_prune_app_owned_store(self):
        self.base.write_text("AUTO_CLEAN=1"); cfg=self.load()
        def cooldown(*args,**kw):
            self.base.write_text("AUTO_CLEAN=0")
            return 1800000000-60
        from sys_optimizer import governor
        with mock.patch.object(governor,"is_circuit_open",return_value=False), mock.patch.object(storage,"get_cached",side_effect=cooldown), \
             mock.patch.object(storage,"optimize_orbit_memory",side_effect=AssertionError("no prune")):
            res=storage.run_autonomous_housekeeping(mock.Mock(),cfg=cfg,now_epoch=1800000000)
        self.assertEqual(0,res["memory_optimization"]["kv_cache_expired_pruned"])
        self.assertEqual("off",res["cleanup_policy"]["mode"])

    def test_tier_a_inert_mid_work_optout_preserves_known_work_and_reports_scope(self):
        self.base.write_text("AUTO_CLEAN=1")
        item={"path":str(self.root/"only-a-fixture"),"category":"yarn_cache","age_days":69,"size_bytes":1024}
        def apply(m,**kw):
            self.base.write_text("AUTO_CLEAN=0")
            return {"moved":[{"size_bytes":28,"state":"verified","postcheck":{"ok":True}}],"freed_bytes":999999}
        state=self.root/"no-cadence"
        result=pp.auto_clean_cycle(now=1800000000,cfg=self.load(),state_path=str(state),
                                   scan_fn=lambda **kw: {"items":[item]},apply_fn=apply)
        self.assertEqual("off",result["cleanup_policy"]["mode"]);self.assertTrue(result["policy_changed_during_work"])
        self.assertEqual((28,0),(result["applied"]["staged_bytes"],result["applied"]["freed_bytes"]))
        self.assertFalse(state.exists())

    def test_bom_owner_off_and_hidden_control_never_restore_default_apply(self):
        self.rt.write_text("AUTO_CLEAN=1")
        for raw in (b"\xef\xbb\xbfAUTO_CLEAN=0\n", b"\x00AUTO_CLEAN=0", b"prefix\x1bAUTO_CLEAN=0",
                    "line\n\ufeffAUTO_CLEAN=0".encode(), "prefix\u200bAUTO_CLEAN=0".encode()):
            with self.subTest(length=len(raw)):
                self.base.write_bytes(raw)
                self.assertEqual(0,self.load()["AUTO_CLEAN"])
                self.assertEqual(["off"]*3,[cp.Gate(self.load()).mode(k) for k in ("global","tier_a","duplicates")])
                self.assertEqual(self.base.read_bytes(),raw)

    def test_existing_emergency_preference_is_fresh_and_bom_safe_in_scoped_paths(self):
        from sys_optimizer import governor
        for key in ("ORBIT_EMERGENCY_DISABLE","PERF_PLUS_EMERGENCY_STOP"):
            self.base.write_bytes(b"\xef\xbb\xbf"+(key+"=1\n").encode())
            cfg = self.load()
            self.assertEqual("off",cp.Gate(cfg).mode("global"))
            self.assertEqual("emergency_setting_active_or_unknown",governor.switch_policy_block_reason(cfg))
            self.base.write_text(key+"=0"); cfg=self.load()
            item={"path":str(self.root/"dummy"),"age_days":80,"category":"yarn_cache","size_bytes":40}
            def signal(**kw):
                self.base.write_text(key+"=1");return {"items":[item]}
            apply=mock.Mock();st=self.root/("state-"+key)
            result=pp.auto_clean_cycle(now=1800000000,cfg=cfg,state_path=str(st),scan_fn=signal,apply_fn=apply)
            apply.assert_not_called();self.assertFalse(st.exists())
            self.assertEqual("off",result["cleanup_policy"]["mode"])

    def test_late_existing_emergency_or_safe_marker_vetoes_real_housekeeping_boundary(self):
        real=core.destructive_blocked_reason
        stop=self.root/"test-emergency";safe=self.root/"test-safe.json"
        def gate(cfg,**kw):
            return real(cfg,sentinel_path=str(stop),safe_mode_path=str(safe),**kw)
        self.base.write_text("AUTO_CLEAN=1")
        for marker,content in ((stop,""),(safe,'{"active":true}'),(safe,"{invalid")):
            with self.subTest(marker=marker.name,content=content):
                f=self.root/"generated-stderr";f.write_bytes(b"0123456789"*6)
                before=f.read_bytes();consent=cp.Gate(self.load())
                with mock.patch.object(core,"destructive_blocked_reason",side_effect=gate), \
                     mock.patch.object(storage,"_LAUNCHD_STDERR_MAX_BYTES",16),mock.patch.object(storage,"_LAUNCHD_STDERR_KEEP_BYTES",8), \
                     cp.automatic(consent,"global"):
                    self.assertTrue(cp.mutation_allowed())
                    marker.write_text(content)
                    self.assertFalse(cp.mutation_allowed())
                    r=storage._rotate_launchd_stderr_log(str(f))
                    self.assertFalse(r["rotated"]);self.assertEqual(0,r["bytes_reclaimed"])
                    self.assertEqual("existing_safety_gate",consent.admission("global")["sources"][0])
                self.assertEqual(before,f.read_bytes())
                marker.unlink()
