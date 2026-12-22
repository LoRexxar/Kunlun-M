"""第二批问题4：启动超时认领恢复、延迟PID归属与按证据版本再次入队。"""
import json
from datetime import timedelta
from unittest.mock import Mock, patch

from django.test import TestCase
from django.utils import timezone

from web.ai_pipeline import enqueue_project_triage
from web.index import scan_dispatcher as dispatcher
from web.index.models import (AiTriageQueue, Project, ScanResultTask,
                              ScanSlot, ScanTask, check_update_or_new_scanresult,
                              save_ai_verdict)


class DispatchRecoveryTests(TestCase):
    def setUp(self):
        self.project = Project.objects.create(project_name='调度恢复')

    def queued(self, name):
        return ScanTask.objects.create(
            project_id=self.project.pk, task_name=name, target_path='input',
            options_json=json.dumps({'language': 'python'}), is_finished=3)

    def test_expired_startup_claim_is_recovered_and_next_task_starts(self):
        old_start = timezone.now() - timedelta(hours=24)
        old = ScanTask.objects.create(
            project_id=self.project.pk, task_name='旧认领', target_path='input',
            options_json=json.dumps({
                'language': 'python', '_dispatch_claim': old_start.timestamp()}),
            is_finished=2, started_at=old_start, pid=None, dispatch_attempt='old-token')
        dispatcher._ensure_slots(1)
        ScanSlot.objects.filter(slot=0).update(
            task_id=old.pk, claim=str(old_start.timestamp()))
        nxt = self.queued('后续')
        started = []

        def popen(cmd, *args, **kwargs):
            started.append(int(cmd[cmd.index('--task-id') + 1]))
            return Mock(pid=93001)

        with patch.object(dispatcher.settings, 'WEB_SCAN_MAX_CONCURRENCY', 1,
                          create=True), \
                patch.object(dispatcher, 'cleanup_packages'), \
                patch.object(dispatcher, '_check_target_too_large', return_value=None), \
                patch.object(dispatcher.subprocess, 'Popen', side_effect=popen):
            self.assertEqual(dispatcher.try_dispatch(), 1)
            self.assertEqual(dispatcher.try_dispatch(), 0)
        old.refresh_from_db()
        nxt.refresh_from_db()
        self.assertEqual((old.is_finished, old.exit_code), (0, -1))
        self.assertIn('claim expired', old.error_message)
        self.assertEqual((nxt.is_finished, nxt.pid), (2, 93001))
        self.assertEqual(started, [nxt.pk])
        self.assertEqual(ScanSlot.objects.get(slot=0).task_id, nxt.pk)

    def test_delayed_pid_write_terminates_old_process_without_releasing_new_slot(self):
        old = self.queued('延迟')
        nxt = self.queued('接续')
        procs = {}
        nested = []

        def popen(cmd, *args, **kwargs):
            task_id = int(cmd[cmd.index('--task-id') + 1])
            proc = Mock(pid=94000 + task_id)
            proc.poll.return_value = None
            procs[task_id] = proc
            if task_id == old.pk and not nested:
                nested.append(True)
                stale_start = timezone.now() - timedelta(hours=24)
                ScanTask.objects.filter(pk=old.pk).update(
                    started_at=stale_start,
                    options_json=json.dumps({
                        'language': 'python',
                        '_dispatch_claim': stale_start.timestamp()}),
                    claim_expires_at=timezone.now() - timedelta(hours=1))
                dispatcher.try_dispatch()
            return proc

        with patch.object(dispatcher.settings, 'WEB_SCAN_MAX_CONCURRENCY', 1,
                          create=True), \
                patch.object(dispatcher, 'cleanup_packages'), \
                patch.object(dispatcher, '_check_target_too_large', return_value=None), \
                patch.object(dispatcher.subprocess, 'Popen', side_effect=popen):
            result = dispatcher.try_dispatch()
        old.refresh_from_db()
        nxt.refresh_from_db()
        self.assertEqual(result, 0)
        self.assertEqual(old.is_finished, 0)
        self.assertEqual((nxt.is_finished, nxt.pid), (2, 94000 + nxt.pk))
        procs[old.pk].terminate.assert_called_once()
        self.assertEqual(ScanSlot.objects.get(slot=0).task_id, nxt.pk)


class QueueVersionTests(TestCase):
    def setUp(self):
        self.project = Project.objects.create(project_name='分诊入队')
        self.task = ScanTask.objects.create(
            project_id=self.project.pk, task_name='任务', target_path='input')
        self.result = ScanResultTask.objects.create(
            scan_project_id=self.project.pk, scan_task_id=self.task.pk,
            cvi_id='1000', language='php', vulfile_path='普通.php:7',
            source_code='普通文案', result_type='说明')

    class SyncExecutor:
        def __init__(self):
            self.submits = 0

        def submit(self, fn, *args, **kwargs):
            self.submits += 1
            fn(*args, **kwargs)

    def test_same_version_idempotent_new_evidence_requeues_and_batches(self):
        # 增加第二批待办，验证分批循环不漏处理。
        for index in range(2):
            ScanResultTask.objects.create(
                scan_project_id=self.project.pk, scan_task_id=self.task.pk,
                cvi_id='1000', language='php',
                vulfile_path='普通%d.php:7' % index, source_code='文案%d' % index,
                result_type='说明')
        executor = self.SyncExecutor()

        def run_one(pid, cap=60):
            row = ScanResultTask.objects.filter(
                scan_project_id=pid, is_active=1, ai_verdict='').order_by('pk').first()
            if row:
                row.ai_verdict = 'fp'
                row.ai_needs_review = False
                row.save(update_fields=['ai_verdict', 'ai_needs_review'])
                return 1
            return 0

        with patch('web.ai_pipeline._get_executor', return_value=executor), \
                patch('web.ai_pipeline._triage_project_inner', side_effect=run_one):
            row = enqueue_project_triage(self.project.pk)
            row.refresh_from_db()
            self.assertEqual((row.status, row.processed, executor.submits), ('done', 3, 1))
            self.assertEqual(AiTriageQueue.objects.filter(project_id=self.project.pk).count(), 1)
            row.refresh_from_db()
            job_key = row.job_key
            enqueue_project_triage(self.project.pk)
            self.assertEqual(executor.submits, 1)
            self.assertEqual(AiTriageQueue.objects.get(project_id=self.project.pk).job_key, job_key)
            # 新任务/新证据再次需要复核时应允许重新入队。
            self.result.ai_verdict = ''
            self.result.ai_needs_review = True
            self.result.result_type = '新说明'
            self.result.save(update_fields=['ai_verdict', 'ai_needs_review', 'result_type'])
            row = enqueue_project_triage(self.project.pk)
            row.refresh_from_db()
            self.assertEqual((row.status, row.processed, executor.submits), ('done', 1, 2))
            self.assertNotEqual(AiTriageQueue.objects.get(project_id=self.project.pk).job_key,
                                job_key)

    def test_error_does_not_infinite_retry_same_version(self):
        executor = self.SyncExecutor()
        with patch('web.ai_pipeline._get_executor', return_value=executor), \
                patch('web.ai_pipeline._triage_project_inner',
                      side_effect=RuntimeError('模拟模型中断')):
            row = enqueue_project_triage(self.project.pk)
            row.refresh_from_db()
            self.assertEqual((row.status, row.attempts, executor.submits), ('error', 1, 1))
            enqueue_project_triage(self.project.pk)
            row.refresh_from_db()
            self.assertEqual((row.status, row.attempts, executor.submits), ('error', 1, 1))

    def test_interleaved_new_version_completes_without_old_job_reset(self):
        class DeferredQueue:
            def __init__(self):
                self.jobs = []

            def submit(self, fn, *args, **kwargs):
                self.jobs.append((fn, args, kwargs))

            def invoke(self, index):
                fn, args, kwargs = self.jobs[index]
                fn(*args, **kwargs)

        queue = DeferredQueue()
        project = Project.objects.create(project_name='交错独立项目')
        old = ScanTask.objects.create(
            project_id=project.pk, task_name='旧资料任务', target_path='target',
            is_finished=1)
        old_result = check_update_or_new_scanresult(
            old.pk, '12', 'text', '普通.txt:7', '普通文案', '旧资料')
        calls = []

        def analyze(pid, *args, **kwargs):
            calls.append(pid)
            if len(calls) == 1:
                new = ScanTask.objects.create(
                    project_id=project.pk, task_name='新资料任务',
                    target_path='target', is_finished=1)
                check_update_or_new_scanresult(
                    new.pk, '12', 'text', '普通.txt:7', '普通文案', '新资料')
                enqueue_project_triage(pid)
                queue.invoke(1)
                return 0
            now = ScanResultTask.objects.get(pk=old_result.pk)
            save_ai_verdict(now, 'tp', 'high', '确认', '', 'keep')
            return 1

        with patch('web.ai_pipeline._get_executor', return_value=queue), \
                patch('web.ai_pipeline._triage_project_inner', side_effect=analyze):
            enqueue_project_triage(project.pk)
            queue.invoke(0)
        row = AiTriageQueue.objects.get(project_id=project.pk)
        self.assertEqual((len(queue.jobs), len(calls), row.status,
                          row.attempts, row.processed), (2, 2, 'done', 1, 1))
