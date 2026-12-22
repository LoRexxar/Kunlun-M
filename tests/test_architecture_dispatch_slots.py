"""调度槽位原子占用、取消信号失败与启动状态映射。"""
import json
import os
import tempfile
from types import SimpleNamespace
from unittest.mock import Mock, patch

from django.test import RequestFactory, TestCase
from django.utils import timezone

from web.api import views
from web.index import scan_dispatcher as dispatcher
from web.index.models import ScanSlot, ScanTask


class DispatchSlotTests(TestCase):
    def setUp(self):
        self.factory = RequestFactory()
        self.request = self.factory.post('/', {'apitoken': 'local-test'})
        self.request.user = SimpleNamespace(is_authenticated=True)

    def queued(self, name):
        return ScanTask.objects.create(
            task_name=name, target_path='input', parameter_config='',
            options_json=json.dumps({'language': 'python'}), is_finished=3)

    def running(self, pid=123):
        started = timezone.now()
        token = started.timestamp()
        task = ScanTask.objects.create(
            task_name='运行', target_path='input', parameter_config='',
            options_json=json.dumps({'language': 'python', '_dispatch_claim': token}),
            is_finished=2, started_at=started, pid=pid)
        dispatcher._ensure_slots(1)
        ScanSlot.objects.filter(slot=0).update(task_id=task.pk, claim=str(token))
        return task

    def test_seq_limit_starts_one(self):
        first = self.queued('一')
        second = self.queued('二')
        with patch.object(dispatcher, 'cleanup_packages'), \
                patch.object(dispatcher, '_check_target_too_large', return_value=None), \
                patch.object(dispatcher.subprocess, 'Popen', return_value=Mock(pid=81001)) as popen:
            self.assertEqual(dispatcher.try_dispatch(), 1)
            self.assertEqual(dispatcher.try_dispatch(), 0)
            self.assertEqual(popen.call_count, 1)
        first.refresh_from_db()
        second.refresh_from_db()
        self.assertEqual((first.is_finished, second.is_finished), (2, 3))
        self.assertEqual(ScanSlot.objects.filter(task_id=first.pk).count(), 1)
        self.assertEqual(ScanSlot.objects.filter(task_id=second.pk).count(), 0)

    def test_interleaved_dispatch_during_target_check_starts_one(self):
        self.queued('一')
        self.queued('二')
        nested = []
        calls = []

        def check(path):
            calls.append(path)
            if len(calls) == 1:
                nested.append(dispatcher.try_dispatch())
            return None

        with patch.object(dispatcher, 'cleanup_packages'), \
                patch.object(dispatcher, '_check_target_too_large', side_effect=check), \
                patch.object(dispatcher.subprocess, 'Popen', return_value=Mock(pid=81001)) as popen:
            self.assertEqual(dispatcher.try_dispatch(), 1)
        self.assertEqual(nested, [0])
        self.assertEqual(popen.call_count, 1)
        self.assertEqual(ScanTask.objects.filter(is_finished=2).count(), 1)
        self.assertEqual(ScanTask.objects.filter(is_finished=3).count(), 1)

    def test_create_reports_failed_when_start_rejected(self):
        with tempfile.TemporaryDirectory() as root:
            request = self.factory.post('/', {
                'target_path': root, 'language': 'python', 'apitoken': 'local-test'})
            with patch('web.index.controller.API_TOKEN', 'local-test'), \
                    patch('Kunlun_M.settings.WEB_SCAN_ALLOWED_PATHS', ['*'], create=True), \
                    patch.object(dispatcher, 'cleanup_packages'), \
                    patch.object(dispatcher, '_check_target_too_large', return_value='模拟超过限制'):
                response = views.TaskCreateWithConfigApiView.as_view()(request)
        body = json.loads(response.content)
        self.assertEqual(body['code'], 200, body)
        message = body['message']
        self.assertNotEqual(message['status'], 'queued', message)
        self.assertEqual(message['status'], 'failed', message)
        task = ScanTask.objects.get(pk=message['task_id'])
        self.assertEqual((task.is_finished, task.exit_code), (0, -1))
        self.assertIn('模拟超过限制', task.error_message)
        self.assertEqual(ScanSlot.objects.filter(task_id=task.pk).count(), 0)

    def test_cancel_signal_failure_keeps_pid_and_slot(self):
        task = self.running(123)
        with patch.object(os, 'kill', side_effect=OSError('拒绝取消')) as stop, \
                patch.object(dispatcher, 'try_dispatch') as advance, \
                self.captureOnCommitCallbacks(execute=True):
            response = views.TaskCancelApiView.as_view()(self.request, task_id=task.pk)
        body = json.loads(response.content)
        self.assertNotEqual(body['code'], 200, body)
        stop.assert_called_once_with(123, 9)
        advance.assert_not_called()
        task.refresh_from_db()
        self.assertEqual((task.is_finished, task.pid), (2, 123))
        self.assertNotEqual(task.error_message, 'Cancelled by user.')
        self.assertEqual(ScanSlot.objects.filter(task_id=task.pk).count(), 1)

    def test_cancel_success_and_repeat(self):
        task = self.running(123)
        with patch.object(os, 'kill') as stop, \
                patch.object(dispatcher, 'try_dispatch') as advance, \
                self.captureOnCommitCallbacks(execute=True):
            first = views.TaskCancelApiView.as_view()(self.request, task_id=task.pk)
            second = views.TaskCancelApiView.as_view()(self.request, task_id=task.pk)
        self.assertEqual(json.loads(first.content)['code'], 200)
        self.assertNotEqual(json.loads(second.content)['code'], 200)
        stop.assert_called_once_with(123, 9)
        advance.assert_called_once()
        task.refresh_from_db()
        self.assertEqual((task.is_finished, task.pid, task.error_message),
                         (0, None, 'Cancelled by user.'))
        self.assertEqual(ScanSlot.objects.filter(task_id=task.pk).count(), 0)

    def test_dead_process_reap_releases_slot(self):
        task = self.running(456)
        with patch.object(dispatcher.sys, 'platform', 'linux'), \
                patch.object(os.path, 'isdir', return_value=True), \
                patch.object(os, 'stat', side_effect=FileNotFoundError):
            dispatcher._reap_dead_processes()
        task.refresh_from_db()
        self.assertEqual((task.is_finished, task.pid), (0, None))
        self.assertEqual(ScanSlot.objects.filter(task_id=task.pk).count(), 0)
