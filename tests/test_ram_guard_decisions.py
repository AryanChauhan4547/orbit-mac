"""Generated app rows/times only. No real process inspection, notifications or quit requests."""
import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
from sys_optimizer import cli, perf_plus as pp, resources
from idle_guard_fixture import freeze, history, sample


class DecisionEvidence(unittest.TestCase):
    now=1_800_000_000
    def setUp(self):
        freeze(self,self.now)
        td=tempfile.TemporaryDirectory();self.addCleanup(td.cleanup); self.base=Path(td.name)
        self.state=self.base/'state.json'; self.allow=self.base/'allow.json';self.idle=self.base/'idle.json'
        self.allow.write_text(json.dumps(['Safari','Music','ChatGPT'])); self.idle.write_text(json.dumps({'fixture':history('fixture',self.now,1000)}))
        self.quit=mock.Mock(return_value=0); self.native=mock.Mock(return_value=True)
        self.candidate={'name':'Safari.app','coalition_key':'fixture','phys_footprint_mb':880,'cpu_pct':0.2,'pids':[12345678]}
    def cycle(self,change=None,blocked=None,**kw):
        inp=dict(now=self.now, processes={'top_coalitions':[sample(dict(self.candidate,**(change or {})),self.now),{'name':'ChatGPT','phys_footprint_mb':1000}]},
                 pressure=1,free_pct=48,frontmost='Finder',cfg={'PERF_PLUS_RAM_GUARD':'full'}, notify_fn=self.native,
                 quit_runner=self.quit,protection_probe={'children':[],'established_connections':0}, home=str(self.base),
                 state_path=str(self.state),allowlist_path=str(self.allow),idle_state_path=str(self.idle));inp.update(kw)
        with mock.patch.object(pp,'_destructive_blocked',return_value=blocked): r=pp.ram_guard_cycle(**inp)
        view=pp.read_ram_guard_decisions(now=self.now,report=r['decision_report']);return r,{x['app']:x for x in view['rows']}
    def test_healthy_memory_vs_advisory_protection_and_not_observed(self):
        r,rows=self.cycle();self.quit.assert_not_called();self.native.assert_not_called()
        self.assertEqual(rows['Safari']['reason'],'memory_gate_not_met');self.assertEqual(rows['ChatGPT']['reason'],'protected_notify_only');self.assertEqual(rows['Music']['reason'],'not_in_ranked_sample')
        saved=pp.read_ram_guard_decisions(self.now,str(self.state));self.assertEqual(saved['status'],'recent')
        self.assertEqual(pp.read_ram_guard_decisions(self.now+601,str(self.state))['status'],'historical');self.assertNotIn('12345678',json.dumps(saved))
        _,rows=self.cycle(pressure=None,free_pct=None);self.assertEqual(rows['Safari']['reason'],'memory_evidence_incomplete')
    def test_decisive_foreground_cpu_size_timer_cooldown_or_uncertainty(self):
        cases=[({},dict(frontmost='Safari'),'frontmost'),({'cpu_pct':7},{},'cpu_above_gate'),({'phys_footprint_mb':440},{},'footprint_below_gate'),
               ({'coalition_key':'not tracked'},{},'idle_timer_missing'),({},dict(protection_probe={'uncertain':['/private/fixture']}),'safety_unknown'),
               ({},dict(protection_probe={'playback_active':True}),'protection_blocked')]
        for change,kw,reason in cases:
            with self.subTest(reason=reason):
                _,rows=self.cycle(change,free_pct=26,**kw);self.assertEqual(rows['Safari']['reason'],reason)
                self.assertNotIn('/private/fixture',json.dumps(rows));self.quit.assert_not_called()
        self.idle.write_text(json.dumps({'fixture':{'idle_since':self.now-200}}));_,rows=self.cycle(free_pct=26);self.assertEqual(rows['Safari']['reason'],'idle_timer_short')
        self.idle.write_text(json.dumps({'fixture':history('fixture',self.now)}));self.state.write_text(json.dumps({'last_quit_epoch':self.now-400}));_,rows=self.cycle(free_pct=26);self.assertEqual(rows['Safari']['reason'],'cooldown');self.quit.assert_not_called()
    def test_mode_preview_attempt_vs_observation_and_no_gain(self):
        r,rows=self.cycle(free_pct=26,dry_run=True);self.assertFalse(self.state.exists());self.assertEqual(rows['Safari']['reason'],'preview_only');self.quit.assert_not_called()
        _,rows=self.cycle(free_pct=26,blocked='fixture_gate');self.assertEqual(rows['Safari']['reason'],'action_gate_denied');self.quit.assert_not_called()
        self.quit.return_value=1;_,rows=self.cycle(free_pct=26);self.assertEqual(rows['Safari']['reason'],'request_not_accepted');self.state.unlink()
        self.quit.return_value=0;r,rows=self.cycle(free_pct=26);self.assertEqual(rows['Safari']['reason'],'request_accepted_exit_unverified');self.assertIsNone(r['decision_report']['followup'])
        r,rows=self.cycle(free_pct=48);self.assertEqual(r['decision_report']['followup'],{'app':'Safari','state':'exit_unverified'});self.assertNotIn('12345678',json.dumps(r['decision_report']))
    def test_changed_target_unknown_or_unrelated_late_foreground_only_veto(self):
        for front,expected in [('Safari','frontmost'),('', 'safety_unknown'),('Other Editor','foreground_context_changed')]:
            with self.subTest(front=front), mock.patch.object(resources,'_get_frontmost_app_name',return_value=front) as reread:
                _,rows=self.cycle(free_pct=26);self.assertEqual(rows['Safari']['reason'],expected);reread.assert_called_once_with(strict=True);self.quit.assert_not_called()
        with mock.patch.object(resources,'_get_frontmost_app_name',side_effect=AssertionError('must not probe if blocked')) as reread:
            self.cycle();reread.assert_not_called()
    def test_invalid_pressure_cpu_never_authorize_and_measured_alternative_still_applies(self):
        for free,level in ((-1,-1),(101,1),(True,1),(48,True),(48,float('inf')),(float('nan'),-1),('bad',2.9)):
            with self.subTest(free=free,level=level):
                _,rows=self.cycle(free_pct=free,pressure=level);self.assertEqual(rows['Safari']['reason'],'memory_evidence_incomplete');self.quit.assert_not_called()
        for key in ('cpu_pct','phys_footprint_mb'):
            for bad in (None,-1,True,'bad',float('nan'),float('inf')):
                with self.subTest(key=key,bad=bad):
                    _,rows=self.cycle({key:bad}, free_pct=25);self.assertEqual(rows['Safari']['reason'],'measurement_unavailable');self.quit.assert_not_called()
        _,rows=self.cycle(free_pct=-1,pressure=2,dry_run=True);self.assertEqual(rows['Safari']['reason'],'preview_only')
        _,rows=self.cycle(free_pct=28,pressure=-1,dry_run=True);self.assertEqual(rows['Safari']['reason'],'preview_only');self.quit.assert_not_called()
    def test_excluded_custom_notify_and_typed_persistence_scope(self):
        for allow in ([],['Music']):
            self.allow.write_text(json.dumps(allow));_,rows=self.cycle(free_pct=25);self.assertEqual(rows['Safari']['reason'],'not_allowlisted')
        self.allow.write_text(json.dumps(['Fixture App']));_,rows=self.cycle({'name':'Fixture App'},blocked='pause');self.assertEqual(rows['Fixture App']['reason'],'action_gate_denied')
        self.state.unlink()
        with mock.patch.object(pp,'_save_state'):
            r,rows=self.cycle();self.assertEqual(pp.read_ram_guard_decisions(self.now,report=r['decision_report'])['source'],'in_process_not_a_disk_receipt')
            self.assertEqual(pp.read_ram_guard_decisions(self.now,str(self.state))['status'],'unavailable')
        for item in (dict(schema=True,mode='full'),dict(schema=1,mode='notify')):
            r=dict(item,epoch=self.now,rows=[{'app':'Fixture','reason':'request_accepted_exit_unverified'}]);self.assertEqual(pp.read_ram_guard_decisions(self.now,report=r)['status'],'unavailable')
        self.quit.assert_not_called()
    def test_readback_rejects_contradictions_and_requires_typed_epoch_for_scoped_exit(self):
        r,_=self.cycle();report=r['decision_report']; accepted={'app':'Safari','reason':'request_accepted_exit_unverified','details':[]}
        fore=dict(accepted,reason='frontmost');no_name=dict(accepted,app='');other=dict(accepted,app='Other')
        for patch in ({'rows':[fore,accepted]},{'rows':[accepted],'allowlist':'unavailable'},{'rows':[accepted,other]}, {'rows':[no_name]},
                      {'followup':{'app':'Safari','state':'recorded_pids_absent'}},{'schema':1}):
            bad=dict(report,**patch);self.assertEqual(pp.read_ram_guard_decisions(self.now,report=bad)['status'],'unavailable')
        proof={'app':'Safari','state':'recorded_pids_absent','scope':'original_recorded_pids_only','request_epoch':self.now-300,'observed_epoch':self.now}
        self.assertEqual(pp.read_ram_guard_decisions(self.now,report=dict(report,followup=proof))['followup'],proof)
        for change in ({'scope':'whole_app'},{'request_epoch':self.now},{'observed_epoch':self.now+750}):
            self.assertEqual(pp.read_ram_guard_decisions(self.now,report=dict(report,followup=dict(proof,**change)))['status'],'unavailable')
    def test_read_only_surface_marks_historical_evidence_separately_from_current_pause(self):
        self.cycle(); before=self.state.read_bytes()
        with (mock.patch.object(pp,'RAM_GUARD_STATE_FILE',str(self.state)),mock.patch.object(cli,'_auto_actions_paused',return_value={'paused':True,'reason':'safe_mode'}),
              mock.patch.object(cli,'load_config',return_value={}),mock.patch.object(cli,'open_readonly_db',return_value=None),
              mock.patch.object(resources,'collect_processes',return_value={}),mock.patch.object(resources,'evaluate_app_policies',return_value={'advisory_only':True}),
              mock.patch.object(cli.time,'time',return_value=self.now+800)):
            for isjson in (True,False):
                buf=io.StringIO()
                with contextlib.redirect_stdout(buf): rc=cli.main(['--app-policies']+(['--json'] if isjson else []))
                self.assertEqual(rc,0);self.assertIn('safe_mode',buf.getvalue())
                if isjson:
                    data=json.loads(buf.getvalue());self.assertTrue(data['app_policies']['advisory_only']);self.assertEqual(data['ram_guard_decisions']['status'],'historical')
                else:self.assertIn('Memory was not tight enough',buf.getvalue())
        self.assertEqual(self.state.read_bytes(),before);self.quit.assert_not_called()
