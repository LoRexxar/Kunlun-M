from datetime import datetime, timedelta, timezone as utc_zone
import json
from types import SimpleNamespace
from unittest.mock import patch

from django.test import RequestFactory, TestCase

from web.api import views_verify
from web.index.models import ScanResultTask, ScanTask, check_update_or_new_scanresult
from web.verdict_ledger import audit_ledger_conflicts, fold_status


class VerdictProjectionTests(TestCase):
    def test_stale_reappearance_reopens_with_event_and_no_conflict(self):
        self._check_stale(same=False)

    def test_same_time_stale(self):
        self._check_stale(same=True)

    def _check_stale(self, same):
        start = datetime(2026, 1, 10, tzinfo=utc_zone.utc)
        clock = patch.object(ScanTask._meta.get_field('created_at'), 'get_default', return_value=start)
        clock.start()
        self.addCleanup(clock.stop)
        old = ScanTask.objects.create(task_name='旧', target_path='旧', parameter_config='[]',
                                     is_finished=1)
        result = check_update_or_new_scanresult(
            old.pk, '9000', 'php', 'book:1', '书名', '说明')
        req = RequestFactory().post(
            '/?apitoken=local-test',
            data=json.dumps(dict(status='stale', verified_by='复核员')),
            content_type='application/json')
        req.user = SimpleNamespace(is_authenticated=True, username='复核员')
        with patch('web.index.controller.API_TOKEN', 'local-test'):
            views_verify.TaskResultVerifyApiView.as_view()(req, result_id=result.pk)
        result.refresh_from_db()
        self.assertEqual((result.verification_status, result.is_unconfirm),
                         ('stale', True))
        new = ScanTask.objects.create(task_name='旧', target_path='旧', parameter_config='[]',
                                     is_finished=1)
        check_update_or_new_scanresult(new.pk, '9000', 'php', 'book:1', '书名', '说明')
        result.refresh_from_db()
        if same:
            from web.index.models import ResultAnalysis
            self.assertEqual((result.scan_task_id, result.verification_status), (old.pk, 'stale'))
            self.assertEqual(fold_status(result.pk), 'stale')
            self.assertCountEqual(ResultAnalysis.objects.filter(result=result).values_list(
                'task_id', 'analysis'), [(old.pk, '说明'), (new.pk, '说明')])
            return
        self.assertEqual(result.verification_status, '')
        self.assertEqual(fold_status(result.pk), '')
        self.assertEqual(audit_ledger_conflicts(), [])

    def test_same_task_stale_appends_history_without_fake_reopen(self):
        old = ScanTask.objects.create(task_name='旧', target_path='旧', parameter_config='[]',
                                     is_finished=1)
        result = check_update_or_new_scanresult(
            old.pk, '9000', 'php', 'book:1', '书名', '第一条')
        req = RequestFactory().post(
            '/?apitoken=local-test',
            data=json.dumps(dict(status='stale', verified_by='复核员')),
            content_type='application/json')
        req.user = SimpleNamespace(is_authenticated=True, username='复核员')
        with patch('web.index.controller.API_TOKEN', 'local-test'):
            views_verify.TaskResultVerifyApiView.as_view()(req, result_id=result.pk)
        check_update_or_new_scanresult(
            old.pk, '9000', 'php', 'book:1', '书名', '第二条')
        result.refresh_from_db()
        self.assertEqual((result.verification_status, result.is_unconfirm),
                         ('stale', True))
        from web.index.models import VerdictEvent
        self.assertEqual(list(VerdictEvent.objects.filter(
            vul_id=result.pk).values_list('new_status', flat=True)), ['stale'])
        self.assertEqual(fold_status(result.pk), 'stale')
