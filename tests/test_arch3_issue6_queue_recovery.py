import json
from datetime import timedelta
from unittest.mock import patch

from django.test import TestCase
from django.utils import timezone

from web import ai_pipeline as ap
from web.index.models import (AiTriageQueue, ScanResultTask, ScanTask,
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
