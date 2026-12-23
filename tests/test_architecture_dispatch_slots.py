"""调度槽位原子占用、取消信号失败与启动状态映射。"""
import json
import os
import tempfile
from types import SimpleNamespace
from unittest.mock import Mock, patch

from concurrent.futures import ThreadPoolExecutor
from django.db import connection, connections
from django.test import RequestFactory, TestCase, TransactionTestCase
from django.utils import timezone

from web.api import views
from web.index import scan_dispatcher as dispatcher, task_lifecycle as life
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
            # 进程由替身启动，存活性也须由替身提供，不能读取宿主的 PID。
            with patch.object(life, 'sys', platform='linux'), patch.object(life, 'os') as system:
                system.path.isdir.return_value = True
                system.stat.return_value = object()
                self.assertEqual(dispatcher.try_dispatch(), 0)
                system.stat.assert_called_once_with('/proc/81001')
            self.assertEqual(popen.call_count, 1)
        first.refresh_from_db()
        second.refresh_from_db()
        self.assertEqual((first.is_finished, second.is_finished), (2, 3))
        self.assertEqual(ScanSlot.objects.filter(task_id=first.pk).count(), 1)
        self.assertEqual(ScanSlot.objects.filter(task_id=second.pk).count(), 0)

    def test_seq_dead_pid_releases_only_one_slot(self):
        first = self.queued('一')
        second = self.queued('二')
        with patch.object(dispatcher, 'cleanup_packages'), \
                patch.object(dispatcher, '_check_target_too_large', return_value=None), \
                patch.object(dispatcher.settings, 'WEB_SCAN_MAX_CONCURRENCY', 1, create=True), \
                patch.object(dispatcher.subprocess, 'Popen',
                             side_effect=[Mock(pid=81001), Mock(pid=81002)]) as popen, \
                patch.object(life, 'sys', platform='linux'), patch.object(life, 'os') as system:
            system.path.isdir.return_value = True
            system.stat.side_effect = FileNotFoundError
            self.assertEqual(dispatcher.try_dispatch(), 1)
            self.assertEqual(dispatcher.try_dispatch(), 1)
            system.stat.assert_called_once_with('/proc/81001')
            self.assertEqual(popen.call_count, 2)
            system.kill.assert_not_called()
        first.refresh_from_db()
        second.refresh_from_db()
        self.assertEqual((first.is_finished, first.pid, first.exit_code), (0, None, -1))
        self.assertEqual((second.is_finished, second.pid), (2, 81002))
        self.assertEqual(list(ScanSlot.objects.exclude(task_id=None).values_list(
            'task_id', flat=True)), [second.pk])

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


class RecoveryBoundaryTests(TransactionTestCase):
    """真实回收入口，进程与信号只用替身。"""

    def setUp(self):
        self.task = ScanTask.objects.create(
            task_name='回收', target_path='书库', parameter_config='[]',
            options_json='{"language":"txt"}', is_finished=3)
        self.assertTrue(life.claim_task(self.task.pk, max_concurrency=1).ok)
        ScanTask.objects.filter(pk=self.task.pk).update(pid=456, execution_attempt='原执行')
        self.task.refresh_from_db()
        self.slot = ScanSlot.objects.get(slot=0)

    def probe(self, effect):
        events = []
        lock = life.lock_capacity

        def acquire():
            self.assertTrue(connection.in_atomic_block)
            events.append('容量锁')
            lock()

        def check_proc(path):
            events.append((path, connection.get_autocommit(), connection.in_atomic_block))
            return True

        def stat(path):
            check_proc(path)
            return effect()

        with patch.object(life, 'sys', platform='linux'), patch.object(life, 'os') as system, \
                patch.object(life, 'lock_capacity', side_effect=acquire):
            system.path.isdir.side_effect = check_proc
            system.stat.side_effect = stat
            dispatcher._reap_dead_processes()
            system.kill.assert_not_called()
        self.assertEqual(events[:2], [('/proc', True, False), ('/proc/456', True, False)])
        return events[2:]

    def assert_retained(self):
        self.task.refresh_from_db()
        slot = ScanSlot.objects.get(slot=0)
        self.assertEqual((slot.task_id, slot.claim), (self.task.pk, self.slot.claim))
        self.assertEqual((self.task.is_finished, self.task.pid), (2, 456))

    def test_dead_pid_probe_precedes_capacity_lock(self):
        self.assertEqual(self.probe(Mock(side_effect=FileNotFoundError)), ['容量锁'])
        self.task.refresh_from_db()
        self.assertEqual((self.task.is_finished, self.task.pid, self.task.exit_code), (0, None, -1))
        self.assertFalse(ScanSlot.objects.filter(task_id=self.task.pk).exists())

    def test_inaccessible_or_live_pid_keeps_claim(self):
        for effect in (Mock(side_effect=PermissionError), Mock(return_value=object())):
            self.assertEqual(self.probe(effect), [])
            self.assert_retained()

    def test_replaced_claim_with_same_pid_survives_old_probe(self):
        def replace():
            db = connections['default']
            try:
                db.ensure_connection()
                self.assertIsNot(db.connection, parent)
                self.assertTrue(db.get_autocommit())
                return ScanTask.objects.filter(pk=self.task.pk).update(
                    dispatch_attempt='新调度', execution_attempt='新执行')
            finally:
                db.close()

        def gone():
            self.assertTrue(connection.get_autocommit())
            with ThreadPoolExecutor(max_workers=1) as pool:
                self.assertEqual(pool.submit(replace).result(timeout=10), 1)
            raise FileNotFoundError

        parent = connection.connection
        self.assertEqual(self.probe(gone), ['容量锁'])
        self.assert_retained()
        self.assertEqual((self.task.dispatch_attempt, self.task.execution_attempt), ('新调度', '新执行'))
