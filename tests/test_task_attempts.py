"""执行隔离与状态流转，仅使用内存库和模拟进程。"""
import json
import os
from datetime import timedelta
from types import SimpleNamespace
from unittest.mock import Mock, mock_open, patch

from django.test import RequestFactory, TestCase
from django.utils import timezone

from web.api import views
from web.dashboard.controller import tasks
from web.index import cleanup, scan_dispatcher as dispatcher
from web.index.models import ScanTask
from tests.test_result_analysis import record


REAL_DISPATCH = dispatcher.try_dispatch


class AttemptTests(TestCase):
    def setUp(self):
        self.request = RequestFactory().post('/')
        self.request.user = SimpleNamespace(is_authenticated=True)
        self.task = ScanTask.objects.create(task_name='合成', target_path='input', source_type='upload',
                                            options_json='{"language":"text"}', is_finished=1,
                                            finished_at=timezone.now(), exit_code=0)

    def retry(self):
        return json.loads(views.TaskRetryApiView.as_view()(self.request, task_id=self.task.pk).content)

    def test_retry(self):
        record(self.task, '旧说明')
        before = ScanTask.objects.values().get(pk=self.task.pk)
        response = self.retry()
        self.task.refresh_from_db()
        self.assertEqual(self.task.is_finished, 1, response)
        self.assertEqual(before, ScanTask.objects.values().get(pk=self.task.pk))
        child = ScanTask.objects.get(pk=response['task_id'])
        self.assertNotEqual(child.visit_token, self.task.visit_token)
        self.assertEqual(child.target_path, self.task.target_path)
        self.assertEqual(child.project_id, self.task.project_id)
        self.assertEqual(json.loads(child.options_json)['retry_of'], self.task.pk)
        self.assertEqual(child.is_finished, 3)

    @patch('web.index.controller.API_TOKEN', 'local-test')
    def test_results(self):
        record(self.task, '旧说明')
        for state in (3, 2, 0, -1, 4, 1):
            ScanTask.objects.filter(pk=self.task.pk).update(is_finished=state)
            for view in (views.TaskResultApiView, views.TaskTaintChainApiView):
                request = RequestFactory().get('/', {'apitoken': 'local-test'})
                data = json.loads(view.as_view()(request, task_id=self.task.pk).content)
                self.assertEqual(data['status'], state == 1, data)

    def test_external(self):
        ScanTask.objects.filter(pk=self.task.pk).update(is_finished=2, pid=None)
        dispatcher._reap_dead_processes()
        self.task.refresh_from_db()
        self.assertEqual(self.task.is_finished, 2)

    def test_token(self):
        self.request = RequestFactory().post('/?token=' + str(self.task.visit_token))
        self.request.user = SimpleNamespace(is_authenticated=False)
        with patch.object(dispatcher, 'try_dispatch') as start, self.captureOnCommitCallbacks(execute=True):
            result = self.retry()
        start.assert_called_once()
        self.assertEqual(views.TaskRetryApiView.as_view()(self.request, task_id=result['task_id']).status_code, 302)
        child = ScanTask.objects.get(pk=result['task_id'])
        self.assertIn(str(child.visit_token), result['detail_url'])
        self.assertNotIn(str(self.task.visit_token), result['detail_url'])
        from urllib.parse import urlsplit
        request = RequestFactory().get(result['detail_url'])
        request.user = self.request.user
        self.assertEqual(urlsplit(result['detail_url']).path, '/dashboard/tasks/detail/' + str(child.id))
        with patch.object(tasks, 'render', return_value='已访问'):
            self.assertEqual(tasks.TaskDetailView.as_view()(request, task_id=child.pk), '已访问')

    @patch.object(cleanup.shutil, 'rmtree')
    @patch.object(os.path, 'isdir', return_value=True)
    def test_cleanup(self, isdir, remove):
        path = os.path.join(cleanup.settings.PACKAGE_PATH, str(self.task.pk), 'src')
        ScanTask.objects.filter(pk=self.task.pk).update(target_path=path, finished_at=timezone.now()-timedelta(days=100))
        child = ScanTask.objects.filter(pk=self.retry()['task_id'])
        with patch.object(os, 'listdir', return_value=[str(self.task.pk)]):
            for state in (3, 2):
                child.update(is_finished=state)
                self.assertEqual(cleanup.cleanup_packages(), 0)
                remove.assert_not_called()
            child.update(is_finished=1)
            self.assertEqual(cleanup.cleanup_packages(), 1)
            remove.assert_called_once()

    def dispatch(self, callback):
        with patch.object(dispatcher, 'cleanup_packages'), patch.object(dispatcher, '_check_target_too_large', return_value=None), \
                patch.object(dispatcher.subprocess, 'Popen', side_effect=callback):
            return dispatcher.try_dispatch()

    def test_upload(self):
        from django.core.files.uploadedfile import SimpleUploadedFile
        request = RequestFactory().post('/', {'archive': SimpleUploadedFile('test.zip', b'123')})
        with patch('builtins.open', mock_open()), patch.object(os.path, 'isdir', return_value=True), \
                patch.object(tasks.TaskNewView, '_safe_extract_zip'), \
                patch.object(tasks.TaskNewView, '_pick_scan_root', return_value='input'):
            tasks.TaskNewView.as_view()(request)
        task = ScanTask.objects.exclude(pk=self.task.pk).get()
        self.assertEqual(task.is_finished, 4)
        self.assertEqual(self.dispatch(self.fail), 0)
        with patch.object(dispatcher, 'try_dispatch') as start:
            tasks.TaskConfigView.as_view()(self.request, task_id=task.pk)
            tasks.TaskConfigView.as_view()(self.request, task_id=task.pk)
            start.assert_called_once()
        self.assertEqual(self.dispatch(lambda *a, **kw: Mock(pid=123)), 1)

    def test_start_cancel(self):
        child = self.retry()['task_id']
        proc = Mock(pid=123)
        proc.poll.return_value = None

        def cancel(*args, **kwargs):
            dispatcher._reap_dead_processes()
            task = ScanTask.objects.get(pk=child)
            self.assertTrue(dispatcher.owns_claim(task))
            self.assertIsNone(task.pid)
            response = views.TaskCancelApiView.as_view()(self.request, task_id=child)
            self.assertEqual(json.loads(response.content)['code'], 200)
            return proc

        self.assertEqual(self.dispatch(cancel), 0)
        proc.terminate.assert_called_once()
        task = ScanTask.objects.get(pk=child)
        self.assertIsNone(task.pid)
        self.assertEqual(task.error_message, 'Cancelled by user.')

    def test_reap(self):
        child = ScanTask.objects.filter(pk=self.retry()['task_id'])
        self.assertEqual(self.dispatch(lambda *a, **kw: Mock(pid=123)), 1)
        external = ScanTask.objects.create(task_name='外部', is_finished=2, started_at=timezone.now(), pid=456)

        def complete(path):
            self.assertEqual(path, '/proc/123')
            child.update(is_finished=1)
            raise FileNotFoundError

        with patch.object(dispatcher.sys, 'platform', 'linux'), patch.object(os.path, 'isdir', return_value=True):
            with patch.object(os, 'stat', side_effect=complete):
                dispatcher._reap_dead_processes()
            self.assertEqual(child.get().is_finished, 1)
            child.update(is_finished=2)
            with patch.object(os, 'stat', side_effect=FileNotFoundError):
                dispatcher._reap_dead_processes()
            self.assertEqual(child.get().is_finished, 0)
            external.refresh_from_db()
            self.assertEqual(external.is_finished, 2)

    @patch.object(dispatcher, 'try_dispatch')
    def test_claimed_cli(self, advance):
        import core
        import sys
        task = ScanTask.objects.filter(pk=self.retry()['task_id'])
        with patch.object(dispatcher, 'try_dispatch', REAL_DISPATCH):
            self.assertEqual(self.dispatch(lambda *a, **kw: Mock(pid=os.getpid())), 1)
        start = task.get().started_at

        def cancel(*args, **kwargs):
            self.assertEqual(task.get().started_at, start)
            task.update(is_finished=0, pid=None, error_message='已取消')

        with patch.object(sys, 'argv', ['kunlun.py', 'scan', '-t', 'input', '--task-id', str(task.get().pk)]), \
                patch.object(core, 'RuleCheck'), patch.object(core, 'TamperCheck'), \
                patch.object(core, 'Running'), patch.object(core, 'log_add'), \
                patch.object(core.cli, 'start', side_effect=cancel) as run:
            self.assertEqual(core.main(), 1)
            self.assertEqual(core.main(), 1)
            run.assert_called_once()
            advance.assert_called_once()
            self.assertEqual(task.get().error_message, '已取消')
            task.update(is_finished=3, started_at=None, options_json=None)
            run.side_effect = RuntimeError('模拟外部执行失败')
            self.assertEqual(core.main(), 1)
            self.assertEqual(task.get().error_message, '模拟外部执行失败')
            advance.assert_called_once()

    def test_slots(self):
        ScanTask.objects.create(task_name='遗留', is_finished=2)
        ScanTask.objects.create(task_name='外部', is_finished=2, started_at=timezone.now(), pid=442)
        child = self.retry()['task_id']
        self.retry()
        self.assertEqual(self.dispatch(lambda *a, **kw: Mock(pid=123)), 1)
        ScanTask.objects.filter(pk=child).update(pid=None)
        self.assertEqual(self.dispatch(self.fail), 0)

    def test_export(self):
        from web.backend.views import exportresult
        for state in (0, 2, 3, 4):
            ScanTask.objects.filter(pk=self.task.pk).update(is_finished=state)
            self.assertEqual(exportresult(self.request, self.task.pk).status_code, 409)

    @patch('web.index.controller.API_TOKEN', 'local-test')
    @patch.object(tasks.settings, 'WEB_SCAN_ALLOWED_PATHS', ['*'], create=True)
    def test_create_modes(self):
        request = RequestFactory().post('/', {'target_path': 'synthetic', 'apitoken': 'local-test',
                                               'language': 'python', 'no_cache': '1'})
        with patch.object(os.path, 'isdir', return_value=True), patch.object(dispatcher, 'try_dispatch') as start:
            draft = json.loads(views.TaskCreateApiView.as_view()(request).content)['message']
            start.assert_not_called()
            task = ScanTask.objects.get(pk=draft['task_id'])
            self.assertEqual(task.is_finished, 4)
            page = RequestFactory().get('/')
            page.user = SimpleNamespace(is_authenticated=True)
            response = tasks.TaskConfigView.as_view()(page, task_id=task.pk)
            self.assertContains(response, 'value="python" selected')
            self.assertContains(response, 'name="no_cache" value="1" checked')
            tasks.TaskConfigView.as_view()(request, task_id=task.pk)
            task.refresh_from_db()
            self.assertEqual(task.is_finished, 3)
            self.assertEqual(json.loads(task.options_json)['no_cache'], 1)
            start.assert_called_once()
            start.reset_mock()
            queued = json.loads(views.TaskCreateWithConfigApiView.as_view()(request).content)['message']
            self.assertEqual(ScanTask.objects.get(pk=queued['task_id']).is_finished, 3)
            start.assert_called_once()

    def test_cancel_advances(self):
        child = self.retry()['task_id']
        self.assertEqual(self.dispatch(lambda *a, **kw: Mock(pid=123)), 1)
        with patch.object(os, 'kill') as stop, patch.object(dispatcher, 'try_dispatch') as advance:
            with self.captureOnCommitCallbacks(execute=True):
                views.TaskCancelApiView.as_view()(self.request, task_id=child)
                views.TaskCancelApiView.as_view()(self.request, task_id=child)
            stop.assert_called_once_with(123, 9)
            advance.assert_called_once()
