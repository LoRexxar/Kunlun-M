"""第二批问题2：人工复核统一事务入口、事件回滚与独立判例票数。"""
import json
from types import SimpleNamespace
from unittest.mock import patch

from django.test import RequestFactory, TestCase

from web.api.views_verify import TaskResultVerifyApiView, TaskVerifyBatchApiView
from web.dashboard.interface.scanresult import (ScanResultBulkVerifyView,
                                                ScanResultVerifyView)
from web.index.models import Project, ScanResultTask, ScanTask, VerdictEvent
from web.pattern_suggest import _norm_pattern, build_suggestion_index
from web.verdict_ledger import (audit_ledger_conflicts, fold_status,
                                pattern_verdict_mix, record_event)


class ReviewFlowTests(TestCase):
    def setUp(self):
        self.project = Project.objects.create(project_name='复核事务')
        self.task = ScanTask.objects.create(
            project_id=self.project.pk, task_name='任务', target_path='target',
            is_finished=1)
        self.result = self.make_result('echo $x;', 'chapter.php:7')
        self.factory = RequestFactory()

    def make_result(self, code, path, active=True):
        return ScanResultTask.objects.create(
            scan_project_id=self.project.pk, scan_task_id=self.task.pk,
            cvi_id='9000', language='php', vulfile_path=path,
            source_code=code, result_type='说明', is_active=active)

    def api_post(self, view, data, **kwargs):
        request = self.factory.post(
            '/?apitoken=local-test', json.dumps(data),
            content_type='application/json')
        request.user = SimpleNamespace(username='审核员', is_authenticated=True)
        with patch('web.index.controller.API_TOKEN', 'local-test'):
            return view.as_view()(request, **kwargs)

    def votes(self):
        index = build_suggestion_index()
        return index

    def test_single_api_repeat_and_unknown_not_count(self):
        first = json.loads(self.api_post(
            TaskResultVerifyApiView, {'status': 'fp', 'verified_by': '甲'},
            result_id=self.result.pk).content)
        self.assertEqual(first['code'], 200)
        self.assertEqual(fold_status(self.result.pk), 'fp')
        self.result.refresh_from_db()
        self.assertEqual(self.result.verification_status, 'fp')
        second = json.loads(self.api_post(
            TaskResultVerifyApiView, {'status': 'fp', 'verified_by': '甲'},
            result_id=self.result.pk).content)
        self.assertEqual(second['code'], 200)
        events = list(VerdictEvent.objects.filter(vul_id=self.result.pk)
                      .order_by('id').values_list('new_status', flat=True))
        self.assertEqual(events, ['fp', 'fp'])
        key = ('9000', _norm_pattern('echo $x;'))
        self.assertNotIn('solid', [v.get('status') for v in self.votes()['exact'].values()])
        self.assertNotIn(key, [k for k, v in self.votes()['exact'].items()
                               if v.get('n', 0) >= 2])
        third = json.loads(self.api_post(
            TaskResultVerifyApiView, {'status': 'unknown', 'verified_by': '甲'},
            result_id=self.result.pk).content)
        self.assertEqual(third['code'], 200)
        self.result.refresh_from_db()
        self.assertEqual(self.result.verification_status, 'unknown')
        self.assertEqual(fold_status(self.result.pk), 'unknown')
        events = list(VerdictEvent.objects.filter(vul_id=self.result.pk)
                      .order_by('id').values_list('new_status', flat=True))
        self.assertEqual(events, ['fp', 'fp', 'unknown'])
        index = self.votes()
        self.assertFalse(index['exact'])

    def test_batch_api_only_changes_active_rows_and_records_event(self):
        inactive = self.make_result('echo $x;', 'old.php:7', active=False)
        reply = json.loads(self.api_post(
            TaskVerifyBatchApiView,
            {'status': 'fp', 'verified_by': '甲'}, task_id=self.task.pk).content)
        self.assertEqual(reply['code'], 200)
        self.assertEqual(reply['data']['count'], 1)
        self.result.refresh_from_db()
        inactive.refresh_from_db()
        self.assertEqual((self.result.verification_status,
                          self.result.verified_by), ('fp', '甲'))
        self.assertEqual((inactive.verification_status, inactive.verified_by), ('', ''))
        self.assertEqual(list(VerdictEvent.objects.filter(vul_id=self.result.pk)
                              .values_list('new_status', 'source')),
                         [('fp', 'bulk')])
        self.assertEqual(VerdictEvent.objects.filter(vul_id=inactive.pk).count(), 0)

    def test_page_bulk_undo_clears_votes_and_audit(self):
        record_event(self.result.pk, '', 'fp', 'human', actor='甲', vul=self.result)
        self.result.verification_status = 'fp'
        self.result.verified_by = '甲'
        self.result.save(update_fields=['verification_status', 'verified_by'])
        request = self.factory.post(
            '/', json.dumps({'ids': [self.result.pk], 'action': 'unconfirm'}),
            content_type='application/json')
        request.user = SimpleNamespace(username='页面审核员', is_authenticated=True)
        reply = json.loads(ScanResultBulkVerifyView.as_view()(request).content)
        self.assertEqual((reply['code'], reply['updated']), (200, 1))
        self.result.refresh_from_db()
        self.assertEqual(self.result.verification_status, '')
        self.assertEqual(fold_status(self.result.pk), '')
        events = list(VerdictEvent.objects.filter(vul_id=self.result.pk)
                      .order_by('id').values_list('new_status', 'source'))
        self.assertEqual(events, [('fp', 'human'), ('', 'undo')])
        self.assertFalse(self.votes()['exact'])

    def test_single_page_undo_and_audit(self):
        record_event(self.result.pk, '', 'fp', 'human', actor='甲', vul=self.result)
        self.result.verification_status = 'fp'
        self.result.save(update_fields=['verification_status'])
        # SimpleNamespace request body not needed for form POST
        request = self.factory.post('/', {'action': 'unconfirm'})
        request.user = SimpleNamespace(username='页面审核员', is_authenticated=True)
        reply = json.loads(ScanResultVerifyView.as_view()(
            request, vul_id=self.result.pk).content)
        self.assertEqual(reply['code'], 200)
        self.result.refresh_from_db()
        self.assertEqual((self.result.verification_status, self.result.verified_by),
                         ('', ''))
        self.assertEqual(VerdictEvent.objects.filter(vul_id=self.result.pk).count(), 2)

    def test_event_write_failure_rolls_back_current_status(self):
        with patch('web.review_service.record_event',
                   side_effect=RuntimeError('事件写入失败')):
            with patch('web.index.controller.API_TOKEN', 'local-test'):
                with self.assertRaises(RuntimeError):
                    TaskResultVerifyApiView.as_view()(
                        self._api_request('tp', '甲'), result_id=self.result.pk)
        self.result.refresh_from_db()
        self.assertEqual((self.result.verification_status, self.result.verified_by),
                         ('', ''))
        self.assertEqual(VerdictEvent.objects.filter(vul_id=self.result.pk).count(), 0)

    def _api_request(self, status, actor):
        request = self.factory.post(
            '/?apitoken=local-test',
            json.dumps({'status': status, 'verified_by': actor}),
            content_type='application/json')
        request.user = SimpleNamespace(username=actor, is_authenticated=True)
        return request

    def test_independent_votes_and_inherited_filter(self):
        second = self.make_result('echo $x;', 'other.php:9')
        record_event(self.result.pk, '', 'fp', 'human', actor='甲', vul=self.result)
        record_event(second.pk, '', 'fp', 'human', actor='乙', vul=second)
        record_event(second.pk, '', 'tp', 'inherit-rescan', actor='丙', vul=second)
        record_event(second.pk, '', 'tp', 'migration', actor='丁', vul=second)
        exact = self.votes()['exact'][('9000', _norm_pattern('echo $x;'))]
        self.assertEqual((exact['verdict'], exact['n'], exact['status']),
                         ('fp', 2, 'solid'))

    def test_ledger_diff_lists_conflicts_without_overwrite(self):
        self.result.verification_status = 'tp'
        self.result.save(update_fields=['verification_status'])
        record_event(self.result.pk, '', 'fp', 'human', actor='甲', vul=self.result)
        diffs = audit_ledger_conflicts()
        self.assertEqual(diffs, [{'result_id': self.result.pk, 'current': 'tp',
                                  'replay': 'fp'}])
        self.result.refresh_from_db()
        self.assertEqual(self.result.verification_status, 'tp')

    def test_pattern_mix_reuses_independent_vote_rules(self):
        pat = _norm_pattern('echo $x;')
        record_event(self.result.pk, '', 'fp', 'human', actor='甲', vul=self.result)
        self.assertEqual(pattern_verdict_mix(pat, '9000')['major_n'], 1)
        record_event(self.result.pk, 'fp', 'fp', 'human', actor='甲', vul=self.result)
        self.assertEqual(pattern_verdict_mix(pat, '9000')['major_n'], 1)
        record_event(self.result.pk, '', 'fp', 'human', actor='乙', vul=self.result)
        mix = pattern_verdict_mix(pat, '9000')
        self.assertEqual((mix['major_n'], mix['status']), (2, 'solid'))
        record_event(self.result.pk, 'fp', 'unknown', 'human', actor='乙', vul=self.result)
        mix = pattern_verdict_mix(pat, '9000')
        self.assertEqual((mix['major_n'], mix['status']), (1, 'thin'))
