"""Entire generated four-tick route, no native processes, sockets, files, or notifications."""
import json
from pathlib import Path
import sys,tempfile,unittest
from unittest import mock
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
from sys_optimizer import resources as rs, perf_plus as pp

class SampleWindow(unittest.TestCase):
    epoch=1800000000; mono=10000; owner=501
    def setUp(self):
        td=tempfile.TemporaryDirectory();self.addCleanup(td.cleanup);self.root=Path(td.name);self.state=self.root/'report';self.idle=self.root/'idle';self.allow=self.root/'allow'
        self.allow.write_text('["Safari"]');self.quit=mock.Mock(return_value=0);self.front='Finder';self.at=0;self.delay=0
        for obj,attribute,kw in ((rs,'IDLE_APP_STATE_FILE',{'new':str(self.idle)}),(rs,'_get_frontmost_app_name',{'side_effect':lambda **_:self.front}),
             (rs.os,'getuid',{'return_value':self.owner}),(rs.os,'getpid',{'return_value':7799}),(rs.time,'time',{'side_effect':lambda:self.epoch+self.at+self.delay}),(rs.time,'monotonic',{'side_effect':lambda:self.mono+self.at+self.delay}),
             (pp,'_destructive_blocked',{'return_value':None}),(pp,'_default_quit_runner',{'side_effect':AssertionError('no native process operation')})):
            patch=mock.patch.object(obj,attribute,**kw);patch.start();self.addCleanup(patch.stop)
    def tick(self,at,*,pid=8001,start=200000,cpu=.2,owner=None,ls_ok=True,fd_delay=0,deny=None,stderr="",tail=""):
        self.at=at;self.delay=0;uid=self.owner if owner is None else owner
        def read(args,**kw):
            if args[:2]==['lsappinfo','list']:
                return (0,'1) "Safari" bundleID="com.apple.Safari" pid={} coalition: 11 {{ {} }}'.format(pid,pid),'') if ls_ok else (1,'','denied')
            if args[0]=='ps':return 0,f'1 0 0 0 0 20 20:17 S /sbin/launchd\n7799 1 {self.owner} 0 0 20 20:17 S /fixture/runner\n{pid} 1 {uid} {cpu} 0 1200000 20:17 S /Applications/Safari.app/Contents/MacOS/Safari'+tail,stderr
            raise AssertionError('unexpected collector')
        with mock.patch.object(rs,'run_cmd',side_effect=read) as runner,mock.patch.object(rs,'get_proc_rusage',return_value={'phys_footprint':950*1024**2,'disk_read_bytes':0,'disk_write_bytes':0,'proc_start_abstime':start}):
            obs=rs.collect_processes();self.assertEqual([c.args[0][0] for c in runner.call_args_list],['lsappinfo','ps'])
        if deny:next(r for r in obs['top_coalitions'] if r['name'] in ('Safari','Safari.app'))[deny]=True
        rs.perform_idle_app_warning({'QUIET_ALERTS':1},obs,now=self.epoch+self.at)
        def check(_):self.delay=fd_delay;return {'children':[],'established_connections':0}
        r=pp.ram_guard_cycle(self.epoch+self.at,obs,1,25,cfg={'QUIET_ALERTS':1},frontmost=self.front,
            protection_probe=check,quit_runner=self.quit,state_path=str(self.state),allowlist_path=str(self.allow),idle_state_path=str(self.idle))
        self.delay=0
        return r['decision_report']['rows'][0]['reason'],obs
    def test_four_valid_samples_request_once_without_serializing_instance(self):
        for t in (0,300,600):self.tick(t);self.quit.assert_not_called()
        reason,snap=self.tick(900);self.assertEqual(reason,'request_accepted_exit_unverified');self.quit.assert_called_once()
        raw=json.dumps(snap);stored=json.loads(self.idle.read_text());proof=next(iter(stored.values()))['guard_samples'];self.assertEqual(proof['samples'],4);self.assertNotIn(proof['token'],raw);self.assertNotIn('proc_start_abstime',raw)
    def test_six_hour_gap_relaunch_same_pid_new_start_or_new_pid_resets(self):
        for label,args in [('gap',{'at':21600}),('new-start',{'at':900,'start':200001}),('new-pid',{'at':900,'pid':8002})]:
            with self.subTest(label=label):
                self.idle.unlink(missing_ok=True);self.state.unlink(missing_ok=True)
                for at in (0,300,600):self.tick(at)
                why,_=self.tick(**args);self.assertEqual(why,'idle_observation_window_short');self.quit.assert_not_called()
    def test_active_unknown_leader_owner_and_stale_final_evidence_never_quit(self):
        for label,args in [('no-start',{'start':0}),('no-leader',{'ls_ok':False}),('other-user',{'owner':502}),('busy',{'cpu':8}),('active',{'deny':'active_download'}),('late',{'fd_delay':601}),('incomplete',{'stderr':'incomplete'}),('malformed',{'tail':'\nrow incomplete'})]:
            with self.subTest(label=label):
                self.idle.unlink(missing_ok=True);self.state.unlink(missing_ok=True)
                for at in (0,300,600):self.tick(at)
                why,_=self.tick(900,**args);self.assertNotEqual(why,'request_accepted_exit_unverified');self.quit.assert_not_called()
    def test_no_permission_to_carry_a_legacy_timer_alone(self):
        self.idle.write_text(json.dumps({'coalition:com.apple.Safari:11':{'idle_since':self.epoch-21600,'last_notified':0}}))
        why,_=self.tick(0);self.assertEqual(why,'idle_observation_window_short');self.quit.assert_not_called()
