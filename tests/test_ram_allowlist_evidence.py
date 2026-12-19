"""A private generated preference must survive failed reads and exclusive-creation races."""
import json, os, tempfile, unittest
from pathlib import Path
from unittest import mock
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
from sys_optimizer import perf_plus as pp
from idle_guard_fixture import freeze,history,sample

class AllowlistEvidence(unittest.TestCase):
    def setUp(self):
        freeze(self,1800000000)
        self.d=tempfile.TemporaryDirectory(); self.addCleanup(self.d.cleanup);self.path=Path(self.d.name)/'allow.json'
    def read(self,create=True):return pp._ram_allowlist_record(str(self.path),create_default=create)
    def test_missing_and_explicit_empty_are_distinct(self):
        names,why=self.read(False);self.assertIn('Safari',names);self.assertEqual(why,'not_initialized');self.assertFalse(self.path.exists())
        self.assertIn('Safari',self.read()[0]);self.assertEqual(self.path.stat().st_mode & 0o777,0o600)
        self.path.write_text('{"allowlist":[]}');self.assertEqual(self.read(),([], 'explicit_empty'))
    def test_bad_json_shape_members_and_denied_read_are_never_replaced(self):
        for content in (b'{"allowlist":[',b'null',b'{"no":1}',b'{"allowlist":[],"allowlist":["Safari"]}',b'["Safari",7]',b'["Safari", ""]',b'\xff'):
            self.path.write_bytes(content);self.assertEqual(self.read(),([], 'unavailable'));self.assertEqual(self.path.read_bytes(),content)
        self.path.write_text('[]');old=self.path.read_bytes()
        with mock.patch.object(pp.os,'open',side_effect=PermissionError('denied')):self.assertEqual(self.read(),([], 'unavailable'))
        self.assertEqual(self.path.read_bytes(),old)
    def test_nonregular_or_dangling_parent_never_replaced(self):
        elsewhere=self.path.with_name('elsewhere');self.path.symlink_to(elsewhere);self.assertEqual(self.read(),([], 'unavailable'));self.assertTrue(self.path.is_symlink());self.assertFalse(elsewhere.exists())
        self.path.unlink();self.path.mkdir();self.assertEqual(self.read(),([], 'unavailable'));self.assertTrue(self.path.is_dir())
    def test_competing_empty_preference_wins(self):
        real=os.open
        def open_and_race(path,flags,*args):
            if flags & os.O_CREAT and not self.path.exists():
                self.path.write_text('[]')
            return real(path,flags,*args)
        with mock.patch.object(pp.os,'open',side_effect=open_and_race):self.assertEqual(self.read(),([], 'explicit_empty'))
        self.assertEqual(self.path.read_text(),'[]')
    def test_malformed_configuration_blocks_eligible_synthetic_app(self):
        self.path.write_text('broken'); old=self.path.read_bytes();now=1800000000; idle=self.path.with_name('idle');idle.write_text(json.dumps({'Safari':{'idle_since':now-1600}}));never=mock.Mock(side_effect=AssertionError('no app access'))
        with mock.patch.object(pp,'_destructive_blocked',return_value=None):
            r=pp.ram_guard_cycle(now,{'top_coalitions':[sample({'name':'Safari','phys_footprint_mb':900,'cpu_pct':0.1},now)]},2,25,cfg={},frontmost='Finder',
                allowlist_path=str(self.path),idle_state_path=str(idle),state_path=str(self.path.with_name('report')),protection_probe=never,quit_runner=never)
        self.assertFalse(r['quit_requested']);never.assert_not_called();self.assertEqual(self.path.read_bytes(),old);self.assertEqual(r['decision_report']['allowlist'],'unavailable');self.assertEqual(r['decision_report']['rows'][0]['reason'],'allowlist_unavailable')

    def test_late_allowlist_or_pause_veto_even_after_clean_inert_probe(self):
        now=1800000000; idle=self.path.with_name('idle');idle.write_text(json.dumps({'Safari':history('Safari',now)}))
        with tempfile.TemporaryDirectory(dir=self.d.name) as scratch:
            for outcome,reason in [('empty','not_allowlisted'),('missing','allowlist_unavailable'),('corrupt','allowlist_unavailable'),('pause','action_gate_changed')]:
                self.path.write_text('["Safari"]');stop=mock.Mock(side_effect=[None,'safe_mode' if outcome=='pause' else None]);never=mock.Mock(side_effect=AssertionError('no process action'))
                def check(candidate):
                    if outcome=='empty':self.path.write_text('[]')
                    elif outcome=='missing':self.path.unlink()
                    elif outcome=='corrupt':self.path.write_text('bad')
                    return {'children':[],'established_connections':0}
                with self.subTest(outcome=outcome),mock.patch.object(pp,'_destructive_blocked',stop):
                    r=pp.ram_guard_cycle(now,{'top_coalitions':[sample({'name':'Safari','phys_footprint_mb':900,'cpu_pct':0.1},now)]},2,25,cfg={},frontmost='Finder',
                        allowlist_path=str(self.path),idle_state_path=str(idle),state_path=str(Path(scratch)/outcome),protection_probe=check,quit_runner=never)
                    self.assertFalse(r['quit_requested']);never.assert_not_called();self.assertEqual(r['decision_report']['rows'][0]['reason'],reason)
