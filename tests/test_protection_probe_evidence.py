"""Generated final-guard transcripts only. No application/terminal/socket is contacted."""
import json,os,subprocess,tempfile,unittest
from pathlib import Path
from unittest import mock
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
from sys_optimizer import perf_plus as pp,core
from idle_guard_fixture import sample,history,freeze

class ProbeEvidence(unittest.TestCase):
    now=1800000000; app='Fixture Editor'
    def setUp(self):
        d=tempfile.TemporaryDirectory();self.addCleanup(d.cleanup);self.root=Path(d.name);freeze(self,self.now)
        self.ps=f'1 0 0 /sbin/launchd\n{os.getpid()} 1 0 /fixture/runner\n991111 1 0 /Applications/{self.app}.app/Contents/MacOS/{self.app}\n'
        self.row=sample({'name':self.app,'pids':[991111],'phys_footprint_mb':1900,'cpu_pct':.2,'category':'other'},self.now)
        self.allow=self.root/'allow';self.allow.write_text(json.dumps([self.app]));self.idle=self.root/'idle';self.idle.write_text(json.dumps({self.app:history(self.app,self.now)}))
    def cycle(self,ps=None,lsof=None,docs=None,*,inject=True):
        state=self.root/'state';state.unlink(missing_ok=True);quit=mock.Mock(return_value=0)
        results={'ps':ps if ps is not None else (0,self.ps,''), 'lsof':lsof if lsof is not None else (1,'',''), 'osascript':docs if docs is not None else (0,'false','')}
        def run(argv,**kw):
            answer=results[os.path.basename(argv[0])]
            if isinstance(answer,BaseException):raise answer
            return answer
        with mock.patch.object(pp,'_destructive_blocked',return_value=None),mock.patch.object(core,'run_cmd',side_effect=run) as production_adapter:
            r=pp.ram_guard_cycle(self.now,{'top_coalitions':[self.row]},1,26,cfg={'QUIET_ALERTS':1},frontmost='Finder',quit_runner=quit,protection_runner=run if inject else None,
                home=str(self.root),state_path=str(state),allowlist_path=str(self.allow),idle_state_path=str(self.idle))
            if not inject:self.assertGreater(production_adapter.call_count,0)
        return r,quit.call_count
    def test_clean_explicit_selected_no_match_only_and_unambiguous_document_results(self):
        for docs in [(0,'false',''),(0,'orbit-no-documents\n','')]:
            r,requests=self.cycle(docs=docs);self.assertTrue(r['quit_requested']);self.assertEqual(requests,1)
        r,requests=self.cycle(lsof=(0,'p991111\nf8u\nf10\n',''));self.assertIn('network_activity',r['protection']['reasons']);self.assertEqual(requests,0)
        r,requests=self.cycle(docs=(0,'false, true',''));self.assertIn('unsaved_work',r['protection']['reasons']);self.assertEqual(requests,0)
    def test_broken_partial_or_denied_children_cannot_hide_a_workload(self):
        for result in [(0,self.ps+'broken line',''),(0,self.ps,'truncated'),(124,'','timeout'),(0,self.ps.split('\n',1)[1],''),
                       (0,self.ps.replace(' 0 /Applications',' nan /Applications'),''),(0,self.ps+self.ps.splitlines()[0]+'\n','')]:
            with self.subTest(result=result):
                r,requests=self.cycle(ps=result);self.assertTrue(r['protection']['uncertain']);self.assertEqual(requests,0)
    def test_failed_network_or_doc_commands_remain_unknown_through_native_adapter(self):
        for args in (dict(lsof=TimeoutError()),dict(lsof=(1,'','permission denied')),dict(lsof=(1,'diagnostic','')),dict(lsof=(0,'','')),
                     dict(lsof=(0,'p991111\nmalformed','')),dict(lsof=(0,'p991112','')),dict(docs=(1,'','not permitted')),
                     dict(docs=(0,'unknown','')),dict(docs=(0,'','')),dict(docs=(0,'false','partial')),dict(docs=(0,'false,missing value',''))):
            for inject in (True,False):
                with self.subTest(args=args,inject=inject):
                    r,requests=self.cycle(inject=inject,**args);self.assertTrue(r['protection']['uncertain']);self.assertEqual(requests,0)
    def test_excess_descendants_are_unknown_not_silently_truncated(self):
        text=self.ps+''.join(f'{800010+i} 991111 0 /fixture/Helper\n' for i in range(201));r,requests=self.cycle(ps=(0,text,''));self.assertIn('process_scope_truncated',r['protection']['uncertain']);self.assertEqual(requests,0)

class StrictForegroundParsing(unittest.TestCase):
    def test_existing_foreground_probe_requires_clear_outputs(self):
        from sys_optimizer import resources as rs
        asn=(0,'ASN:0x0-0x1001:\n','');info=(0,'"LSDisplayName"="Finder"\n','')
        for first,second,expected in ((asn,info,'Finder'),(asn,(0,'LSDisplayName = "Finder"',''),'Finder'),(asn,(0,'"LSDisplayName = "Finder"',''),''),(asn,(0,'LSDisplayName" = "Finder"',''),''),((0,asn[1],'partial'),info,''),((0,asn[1]+'more\n',''),info,''),(asn,(1,'','denied'),''),(asn,(0,'other="Finder"',''),''),(asn,(0,info[1],'warning'),'')):
            with self.subTest(first=first,second=second),mock.patch.object(rs,'run_cmd',side_effect=[first,second]) as observed:
                self.assertEqual(rs._get_frontmost_app_name(strict=True),expected);self.assertLessEqual(observed.call_count,2)
