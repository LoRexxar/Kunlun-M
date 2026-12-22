import io
import json
import os
import re
import sys
from contextlib import ExitStack, redirect_stdout
from types import SimpleNamespace
from unittest.mock import Mock, patch

from django.test import TestCase
from django.utils import timezone

from Kunlun_M.const import VulnerabilityResult
from core import cli
from web import ai_pipeline as ap
from web.index import scan_dispatcher as sd
from web.index.models import (ScanResultTask, ScanSlot, ScanTask,
                              TaskResultStage, clear_execution_attempt,
                              publish_task_results, set_execution_attempt)
from web.result_chains import ChainWriter
from web.result_occurrences import persist_results


class ExecutionLifecycleTests(TestCase):
    def task(self, name):
        return ScanTask.objects.create(
            task_name=name, target_path=name, parameter_config='[]',
            options_json=json.dumps(dict(language='php')), is_finished=3)

    def write(self, task, line, title):
        obj = VulnerabilityResult.from_match(('book.txt', line, 'book-%s' % line), '9000', 'php')
        obj.analysis = title
        obj.chain = []
        persist_results(task.pk, 'demo', [obj], ChainWriter(task.pk, None))

    def invoke(self, task, handler):
        output = io.StringIO()
        with ExitStack() as stack:
            for p in [
                    patch('web.index.scan_dispatcher.try_dispatch', return_value=0),
                    patch.object(__import__('core'), 'RuleCheck'),
                    patch.object(__import__('core'), 'TamperCheck'),
                    patch.object(__import__('core'), 'log_add'),
                    patch.object(__import__('core'), 'log_rm'),
                    patch.object(__import__('core'), 'IS_OPEN_REMOTE_SERVER', False),
                    patch.object(__import__('core'), 'upload_log', create=True),
                    patch.object(cli, 'display_result'),
                    patch.object(ap, 'enqueue_project_triage'),
                    patch.object(__import__('core'), 'Running'),
                    patch.object(sys, 'argv', ['kunlun.py', 'scan', '-t', 'input',
                                               '--task-id', str(task.pk), '--api']),
                    redirect_stdout(output)]:
                stack.enter_context(p)
            fake = stack.enter_context(patch.object(cli, 'start', side_effect=handler))
            try:
                returned = __import__('core').main()
            except SystemExit as exc:
                returned = exc.code
            passed = fake.call_args.args[4] if fake.call_args else None
        task.refresh_from_db()
        return dict(returned=returned, passed=passed,
                    displayed=re.findall(r'TaskID: (\d+)', output.getvalue()))

    def test_duplicate_run_is_rejected_and_stages_do_not_mix(self):
        one = self.task('重入')
        seen = {}

        def outer(*args, **kwargs):
            self.write(one, 1, '甲的半成品')
            seen['before'] = list(ScanResultTask.objects.filter(
                scan_task_id=one.pk).values_list('result_type', flat=True))
            seen['inner'] = self.invoke(one, lambda *a, **k: self.write(one, 2, '乙的成品'))
            seen['after_inner'] = list(TaskResultStage.objects.filter(
                task_id=one.pk).values_list('published', flat=True))
            raise RuntimeError('模拟甲失败')

        inserted = self.invoke(one, outer)
        self.assertEqual(seen['before'], [])
        self.assertEqual(seen['inner']['returned'], 1)
        self.assertIsNone(seen['inner']['passed'])
        self.assertEqual(inserted['returned'], 1)
        self.assertEqual(inserted['passed'], str(one.pk))
        self.assertEqual(list(ScanResultTask.objects.filter(
            scan_task_id=one.pk).values_list('result_type', flat=True)), [])
        self.assertEqual(list(TaskResultStage.objects.filter(
            task_id=one.pk).values_list('published', flat=True)), [False])

        two = self.task('单次')
        control = self.invoke(two, lambda *a, **k: self.write(two, 2, '乙的成品'))
        self.assertIsNone(control['returned'])
        self.assertEqual(list(ScanResultTask.objects.filter(
            scan_task_id=two.pk).values_list('result_type', flat=True)), ['乙的成品'])
        self.assertEqual(list(TaskResultStage.objects.filter(
            task_id=two.pk).values_list('published', flat=True)), [True])

    def test_rejected_claimed_run_does_not_release_slot(self):
        task = self.task('带占位')
        sd._ensure_slots(1)
        self.assertTrue(sd._claim_candidate(task, timezone.now(), dict(language='php'), 1))
        ScanTask.objects.filter(pk=task.pk).update(pid=os.getpid() + 100)
        fake = Mock()
        before = list(ScanSlot.objects.values_list('task_id', flat=True))
        result = self.invoke(task, fake)
        self.assertEqual(result['returned'], 1)
        self.assertEqual(fake.call_count, 0)
        self.assertEqual(list(ScanSlot.objects.values_list('task_id', flat=True)), before)
        self.assertEqual(before, [task.pk])

    def test_stale_attempt_cannot_settle_stage_or_publish_other_attempt(self):
        task = self.task('旧执行')
        self.addCleanup(clear_execution_attempt, task.pk)
        ScanTask.objects.filter(pk=task.pk).update(
            is_finished=2, execution_attempt='first', started_at=timezone.now())
        task.refresh_from_db()
        set_execution_attempt(task.pk, 'first')
        self.write(task, 1, '甲的半成品')
        ScanTask.objects.filter(pk=task.pk).update(
            execution_attempt='second', started_at=timezone.now())
        set_execution_attempt(task.pk, 'second')
        self.write(task, 2, '乙的成品')
        # 旧对象尝试以旧令牌结算被拒绝，不发布任何执行暂存。
        set_execution_attempt(task.pk, 'first')
        task.is_finished = 1
        task.save(update_fields=['is_finished'])
        task.refresh_from_db()
        self.assertEqual(task.is_finished, 2)
        self.assertEqual(list(ScanResultTask.objects.filter(
            scan_task_id=task.pk).values_list('result_type', flat=True)), [])
        self.assertEqual(list(TaskResultStage.objects.filter(
            task_id=task.pk).values_list('published', flat=True)), [False, False])
        # 旧持有人迟写被拒绝，不新增暂存。
        with self.assertRaises(RuntimeError):
            self.write(task, 3, '旧持有人迟到')
        self.assertEqual(TaskResultStage.objects.filter(
            task_id=task.pk).count(), 2)
        # 新持有人合法结算后，无参重复发布不能发出旧执行半成品。
        set_execution_attempt(task.pk, 'second')
        ScanTask.objects.filter(pk=task.pk).update(
            is_finished=1, execution_attempt='')
        self.assertEqual(publish_task_results(task.pk, execution_attempt='second'), 1)
        clear_execution_attempt(task.pk)
        self.assertEqual(publish_task_results(task.pk), 0)
        self.assertEqual(list(ScanResultTask.objects.filter(
            scan_task_id=task.pk).values_list('result_type', flat=True)), ['乙的成品'])
        self.assertEqual(list(TaskResultStage.objects.filter(
            task_id=task.pk).order_by('sequence').values_list('published', flat=True)),
            [False, True])

    def test_zero_result_success_settles_attempt_without_publishing_old_stage(self):
        for old_attempt in ('earlier', ''):
            with self.subTest(old_attempt=old_attempt):
                task = self.task('零结果')
                ScanTask.objects.filter(pk=task.pk).update(
                    is_finished=2, execution_attempt=old_attempt,
                    started_at=timezone.now())
                task.refresh_from_db()
                if old_attempt:
                    set_execution_attempt(task.pk, old_attempt)
                self.write(task, 1, '更早的半成品')
                clear_execution_attempt(task.pk)
                ScanTask.objects.filter(pk=task.pk).update(
                    execution_attempt='', started_at=None, is_finished=3)
                result = self.invoke(task, lambda *a, **k: None)
                self.assertIsNone(result['returned'])
                self.assertEqual(result['passed'], str(task.pk))
                self.assertEqual(list(ScanResultTask.objects.filter(
                    scan_task_id=task.pk).values_list('result_type', flat=True)), [])
                if old_attempt:
                    late = publish_task_results(task.pk, execution_attempt=old_attempt)
                else:
                    late = publish_task_results(task.pk)
                self.assertEqual(late, 0)
                self.assertEqual(list(ScanResultTask.objects.filter(
                    scan_task_id=task.pk).values_list('result_type', flat=True)), [])
                self.assertEqual(list(TaskResultStage.objects.filter(
                    task_id=task.pk).values_list('published', flat=True)), [False])

    def test_dispatched_positive_run_still_publishes(self):
        task = self.task('调度正例')
        sd._ensure_slots(1)
        self.assertTrue(sd._claim_candidate(task, timezone.now(), dict(language='php'), 1))
        ScanTask.objects.filter(pk=task.pk).update(pid=os.getpid())
        result = self.invoke(task, lambda *a, **k: self.write(task, 1, '当前成品'))
        self.assertIsNone(result['returned'])
        self.assertEqual(list(ScanResultTask.objects.filter(
            scan_task_id=task.pk).values_list('result_type', flat=True)), ['当前成品'])
        self.assertEqual(list(TaskResultStage.objects.filter(
            task_id=task.pk).values_list('published', flat=True)), [True])
