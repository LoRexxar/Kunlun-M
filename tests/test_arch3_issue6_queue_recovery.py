import json
from datetime import timedelta
from types import SimpleNamespace
from unittest.mock import patch

from django.test import TestCase
from django.utils import timezone
from django.core.management import call_command
from io import StringIO

from web import ai_pipeline as ap
from web.index.models import (AiTriageQueue, ResultAiTriage, ScanResultTask, ScanTask,
                              check_update_or_new_scanresult, save_ai_verdict)


class Submit:
    def __init__(self, fail=False):
        self.fail = fail
        self.jobs = []

    def submit(self, fn, *args, **kwargs):
        if self.fail:
            raise RuntimeError('模拟执行器未能接收')
        self.jobs.append(lambda: fn(*args, **kwargs))


class QueueRecoveryTests(TestCase):
    def make(self, name):
        task = ScanTask.objects.create(
            task_name=name, target_path=name, parameter_config='[]',
            options_json=json.dumps(dict(language='php')), is_finished=1)
        result = check_update_or_new_scanresult(
            task.pk, '9000', 'php', 'book.txt:1', '书名', '原始')
        return task, result

    def compact(self, row):
        row.refresh_from_db()
        return dict(state=row.status, attempts=row.attempts, processed=row.processed,
                    remaining=ap._pending_triage_rows(row.project_id).count())

    def recover(self, name, mode):
        task, result = self.make(name)
        q = Submit(fail=(mode == '提交失败'))
        with patch.object(ap, '_get_executor', return_value=q), \
                patch('web.utils_ai.chat_json', return_value=dict(verdict='fp')):
            try:
                ap.enqueue_project_triage(task.project_id)
            except Exception:
                pass
            row = AiTriageQueue.objects.get(project_id=task.project_id)
            if mode == '启动后进程消失':
                with patch.object(ap, '_triage_project_inner', side_effect=SystemExit()):
                    try:
                        q.jobs[0]()
                    except SystemExit:
                        pass
            if mode == '正常':
                q.jobs[0]()
            AiTriageQueue.objects.filter(pk=row.pk).update(
                updated_at=timezone.now() - timedelta(days=1))
            q2 = Submit()
            with patch.object(ap, '_get_executor', return_value=q2):
                ap.enqueue_project_triage(task.project_id)
                if q2.jobs:
                    q2.jobs[0]()
        return len(q.jobs), len(q2.jobs), self.compact(row)

    def test_interrupted_and_failed_submissions_recover(self):
        for mode in ('提交失败', '启动前进程消失', '启动后进程消失'):
            with self.subTest(mode=mode):
                before, resubmits, state = self.recover(mode, mode)
                self.assertEqual(resubmits, 1)
                self.assertEqual((state['state'], state['processed'],
                                  state['remaining']), ('done', 1, 0))
                self.assertGreaterEqual(state['attempts'], 1)
        before, resubmits, state = self.recover('正常', '正常')
        self.assertEqual((before, resubmits, state['state'], state['attempts']),
                         (1, 0, 'done', 1))

    def test_reentrant_delivery_only_runs_once(self):
        task, result = self.make('在途重入')
        q = Submit()
        calls = []

        def double(pid):
            calls.append(pid)
            if len(calls) == 1:
                q.jobs[0]()
            save_ai_verdict(result, 'fp', 'high', '模拟回执', '', 'keep')
            return 1

        with patch.object(ap, '_get_executor', return_value=q), \
                patch.object(ap, '_triage_project_inner', side_effect=double):
            row = ap.enqueue_project_triage(task.project_id)
            q.jobs[0]()
        self.assertEqual((len(q.jobs), len(calls)), (1, 1))
        state = self.compact(row)
        self.assertEqual((state['state'], state['attempts'], state['processed'],
                          state['remaining']), ('done', 1, 1, 0))

    def test_submit_and_delivery_retries_are_bounded(self):
        clock = [timezone.now()]

        def advance(seconds):
            clock[0] += timedelta(seconds=seconds)

        for mode in ('始终拒收', '始终丢失'):
            with self.subTest(mode=mode):
                task, result = self.make(mode)
                pool = Submit(fail=(mode == '始终拒收'))
                with patch('web.utils_ai.chat_json', return_value={'verdict': 'tp'}), \
                        patch.object(timezone, 'now', side_effect=lambda: clock[0]), \
                        patch.object(ap, '_get_executor', return_value=pool):
                    for _ in range(7):
                        try:
                            ap.enqueue_project_triage(task.project_id)
                        except RuntimeError:
                            pass
                        advance(86400)
                row = AiTriageQueue.objects.get(project_id=task.project_id)
                self.assertEqual((row.status, row.attempts), ('error', 3))
                self.assertEqual(len(pool.jobs), 3 if mode == '始终丢失' else 0)

    def test_active_lease_not_resubmitted_and_expired_callback_cannot_overwrite(self):
        clock = [timezone.now()]
        advance = lambda seconds: clock.__setitem__(0, clock[0] + timedelta(seconds=seconds))
        task, result = self.make('租约时序')
        pool = Submit()
        marks = {}

        def answer_old(*args, **kwargs):
            advance(75)
            ap.enqueue_project_triage(task.project_id)
            marks['lease_submits'] = len(pool.jobs)
            return {'verdict': 'fp', 'reasoning': '旧持有者'}

        with patch.object(timezone, 'now', side_effect=lambda: clock[0]), \
                patch.object(ap, '_get_executor', return_value=pool), \
                patch('web.utils_ai.chat_json', side_effect=answer_old):
            ap.enqueue_project_triage(task.project_id)
            pool.jobs[0]()
        row = AiTriageQueue.objects.get(project_id=task.project_id)
        result.refresh_from_db()
        self.assertEqual(marks['lease_submits'], 1)
        self.assertEqual((row.status, row.attempts, row.processed, result.ai_verdict),
                         ('done', 1, 1, 'fp'))

        task2, result2 = self.make('新持有者')
        pool2 = Submit()
        marks = {}

        def answer_takeover(*args, **kwargs):
            advance(86400)
            ap.enqueue_project_triage(task2.project_id)
            marks['submits'] = len(pool2.jobs)
            if pool2.jobs:
                with patch('web.utils_ai.chat_json',
                           return_value={'verdict': 'tp', 'reasoning': '新持有者'}):
                    pool2.jobs.pop()()
            return {'verdict': 'fp', 'reasoning': '旧持有者'}

        with patch.object(timezone, 'now', side_effect=lambda: clock[0]), \
                patch.object(ap, '_get_executor', return_value=pool2), \
                patch('web.utils_ai.chat_json', side_effect=answer_takeover):
            ap.enqueue_project_triage(task2.project_id)
            pool2.jobs[0]()
        row2 = AiTriageQueue.objects.get(project_id=task2.project_id)
        result2.refresh_from_db()
        self.assertEqual(marks['submits'], 2)
        self.assertEqual((row2.status, row2.attempts, row2.processed,
                          result2.ai_verdict), ('done', 2, 1, 'tp'))
        self.assertEqual(list(ResultAiTriage.objects.filter(
            result_id=result2.pk).values_list('ai_verdict', flat=True)), ['tp'])

    def test_recover_triage_jobs_entry_recovers_stale_project(self):
        task, result = self.make('恢复入口')
        pool = Submit(fail=True)
        with patch.object(ap, '_get_executor', return_value=pool):
            with self.assertRaises(RuntimeError):
                ap.enqueue_project_triage(task.project_id)
        row = AiTriageQueue.objects.get(project_id=task.project_id)
        AiTriageQueue.objects.filter(pk=row.pk).update(
            updated_at=timezone.now() - timedelta(days=1))
        pool2 = Submit()
        with patch.object(ap, '_get_executor', return_value=pool2), \
                patch('web.utils_ai.chat_json', return_value={'verdict': 'fp'}):
            recovered = ap.recover_triage_jobs()
            self.assertIn(task.project_id, recovered)
            if pool2.jobs:
                pool2.jobs[0]()
        row.refresh_from_db()
        self.assertEqual((row.status, row.processed), ('done', 1))

    def test_recover_entry_reports_only_real_submissions_and_command_works(self):
        task, result = self.make('恢复计数')
        jobs = []

        class Pool:
            def submit(self, fn, *args, **kwargs):
                jobs.append(fn)

        with patch.object(ap, '_get_executor', return_value=Pool()):
            row = ap.enqueue_project_triage(task.project_id)
            jobs.clear()
            self.assertEqual(ap.recover_triage_jobs(), [])
            self.assertEqual(len(jobs), 0)
            future = timezone.now() + timedelta(days=1)
            with patch.object(timezone, 'now', return_value=future):
                self.assertEqual(ap.recover_triage_jobs(), [task.project_id])
                self.assertEqual(len(jobs), 1)
                jobs.clear()
                self.assertEqual(ap.recover_triage_jobs(), [])
                self.assertEqual(len(jobs), 0)
            AiTriageQueue.objects.filter(pk=row.pk).update(
                status='error', attempts=3, updated_at=timezone.now() - timedelta(days=1))
            self.assertEqual(ap.recover_triage_jobs(), [])
            # 显式管理命令。
            AiTriageQueue.objects.filter(pk=row.pk).update(
                status='pending', attempts=0, updated_at=timezone.now() - timedelta(days=1))
            jobs.clear()
            out = StringIO()
            with patch.object(ap, '_get_executor', return_value=Pool()):
                call_command('recover_triage_jobs', stdout=out)
            self.assertEqual(len(jobs), 1)
            self.assertIn(str(task.project_id), out.getvalue())
