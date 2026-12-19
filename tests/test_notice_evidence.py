"""Only invented safe observations, no native notifier, no scan or containment."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
from sys_optimizer import cli,perf_plus as pp

class NoticeEvidence(unittest.TestCase):
    def setUp(self):
        td=tempfile.TemporaryDirectory(); self.addCleanup(td.cleanup); self.home=Path(td.name)
        self.clock=1800000000;self.sent=mock.Mock(return_value=True)
        self.dedupe=self.home/'notice.json';self.baseline=self.home/'baseline.json'
        self.item={'kind':'app_unsigned','name':'Fixture2','path':None,'program':None}
    def sender(self):
        return cli._deduped_notify_fn('security','medium',self.sent,str(self.dedupe),lambda:self.clock)
    def cycle(self,items):
        with (mock.patch.object(pp,'_destructive_blocked',return_value=None),
              mock.patch.object(pp,'collect_security_snapshot',side_effect=AssertionError('no system inspection')),
              mock.patch.object(pp,'crosscheck_removal',side_effect=AssertionError('no checking target for removal')),
              mock.patch.object(pp,'_default_kill',side_effect=AssertionError('no process action')),
              mock.patch.object(pp,'_trash_move',side_effect=AssertionError('no file action'))):
            return pp.security_guard_cycle(self.clock,{'PERF_PLUS_SECURITY_GUARD':'notify'},items,str(self.baseline),self.sender(),home=str(self.home))
    def test_acceptance_cooldown_is_not_delivery_or_failed_submission(self):
        for outcome in (False,None,RuntimeError('unavailable')):
            self.sent.side_effect=outcome if isinstance(outcome,Exception) else None
            self.sent.return_value=outcome
            self.assertEqual(self.sender().receipt('Notice','Fixture2',event_key='id2')['status'],'not_confirmed');self.assertFalse(self.dedupe.exists())
        self.sent.side_effect=None;self.sent.return_value=True
        self.assertEqual(self.sender().receipt('Notice','Fixture2',event_key='id2')['status'],'accepted_by_notifier')
        self.assertEqual(self.sender().receipt('Notice','Fixture2',event_key='id2')['status'],'suppressed_cooldown')
        self.assertEqual(self.sender().receipt('Notice','Fixture3',event_key='id3')['status'],'accepted_by_notifier')
        self.assertEqual(self.sender().receipt('Notice','Fixture2',event_key='id2',event_severity='high')['status'],'accepted_by_notifier')
        self.assertNotIn('Fixture',self.dedupe.read_text());self.assertNotIn('id2',self.dedupe.read_text())
    def test_medium_confidence_last_native_result_and_clear_noncontainment(self):
        self.cycle([]); result=self.cycle([self.item,dict(self.item,name='Fixture3')]);self.assertEqual(self.sent.call_count,2)
        for row in result['alerts']:
            self.assertEqual(row['tier'],'medium');self.assertEqual(row['notification'],{'severity':'medium','status':'accepted_by_notifier'});self.assertTrue(row['advisory_only']);self.assertTrue(row['signals'])
            note=cli._reported_security_tier(row);self.assertEqual(note['tier'],'medium');self.assertEqual(note['observed_effect'],'no_containment_attempt')
        title,body=self.sent.call_args.args;self.assertIn('medium',title);self.assertIn('not a malware verdict',body);self.assertNotIn('path=',body);self.assertNotIn('None',body)
        self.assertEqual(self.cycle([self.item])['alerts'],[]);self.assertEqual(self.sent.call_count,2);self.assertFalse(result['quarantined']);self.assertFalse(result['approvals'])
        self.assertEqual(cli._reported_security_tier({'reason':'new_item'})['tier'],'unavailable')
    def test_known_medium_retries_with_separate_budget_not_authority(self):
        self.cycle([]);self.sent.return_value=False
        self.assertEqual(self.cycle([self.item])['alerts'][0]['notification']['status'],'not_confirmed')
        self.assertIn(pp._sec_item_key(self.item),json.loads(self.baseline.read_text())['items'])
        self.clock+=60;self.assertEqual(self.cycle([self.item])['alerts'],[])
        for _ in range(2):
            self.clock+=300;self.assertEqual(self.cycle([self.item])['alerts'][0]['notification']['status'],'not_confirmed')
        self.clock+=300;self.assertEqual(self.cycle([self.item])['alerts'],[]);self.assertEqual(self.sent.call_count,3)
        self.clock+=86400;self.sent.return_value=True;self.assertEqual(self.cycle([self.item])['alerts'][0]['notification']['status'],'accepted_by_notifier')
    def test_known_signal_escalation_is_only_a_notice_not_approval_or_action(self):
        self.cycle([]); self.cycle([self.item]); conf=dict(pp.sec_confidence(self.item, str(self.home)),tier='high')
        with mock.patch.object(pp,'sec_confidence',return_value=conf):
            r=self.cycle([self.item]);self.assertTrue(r['alerts'][0]['advisory_only']);self.assertEqual(r['alerts'][0]['tier'],'high');self.assertEqual(r['alerts'][0]['notification']['severity'],'high');self.assertFalse(r['approvals']);self.assertFalse(r['quarantined'])
        self.assertEqual(self.sent.call_count,2);self.assertIn('high-confidence',self.sent.call_args.args[0])
    def test_same_identity_real_classifier_substantive_medium_change_is_distinct_but_not_repeated(self):
        self.cycle([]);item={'kind':'outbound','name':'Fixture Tool','program':str(self.home/'Downloads'/'Fixture Tool'),'outbound':True,'signed':True}
        first=self.cycle([item])['alerts'][0];self.assertIn('unknown_outbound',first['signals']);self.assertEqual(first['tier'],'medium')
        self.clock+=360;second=self.cycle([dict(item,signed=False)])['alerts'][0];self.assertIn('unsigned_downloads_network',second['signals']);self.assertEqual(second['tier'],'medium')
        self.clock+=360;self.assertEqual(self.cycle([item])['alerts'],[]);self.assertEqual(self.cycle([dict(item,signed=False)])['alerts'],[]);self.assertEqual(self.sent.call_count,2)
    def test_invalid_numeric_cooldown_record_does_not_block_or_confirm_submission(self):
        self.dedupe.write_text(json.dumps({'schema':2,'seen':{'f'*64:10**1000}}));self.sent.return_value=False
        self.assertEqual(self.sender().receipt('Notice','Fixture2',event_key='fixture')['status'],'not_confirmed');self.sent.assert_called_once()
    def test_corrupt_future_item_receipts_do_not_mute_a_retry(self):
        self.cycle([]);self.sent.return_value=False;self.cycle([self.item]);data=json.loads(self.baseline.read_text());row=next(iter(data['notice_receipts'].values()))
        row['last_attempt_epoch']=10**1000
        for v in row['evidence_receipts'].values():v['last_attempt_epoch']=10**1000
        self.baseline.write_text(json.dumps(data));self.clock=float(self.clock+600);self.sent.return_value=True
        r=self.cycle([self.item]);self.assertEqual(r['alerts'][0]['notification']['status'],'accepted_by_notifier');self.assertEqual(self.sent.call_count,2);self.assertFalse(r['approvals']);self.assertFalse(r['quarantined'])
    def test_existing_unannounced_baseline_remains_quiet(self):
        self.cycle([self.item]); self.assertEqual(self.cycle([self.item])['alerts'],[]);self.sent.assert_not_called()
