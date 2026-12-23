import io
import json
import os
import re
import sys
from contextlib import ExitStack, redirect_stdout
from unittest.mock import patch

from django.test import TestCase
from django.utils import timezone

from Kunlun_M.const import VulnerabilityResult
from core import cli
from web import ai_pipeline as ap
from web.index import scan_dispatcher as sd
from web.index.models import (ScanResultTask, ScanSlot, ScanTask,
                              TaskResultStage)
from web.result_chains import ChainWriter
from web.result_occurrences import persist_results
from web.task_results import task_rows


class CrossEntryReceiptTests(TestCase):
    def task(self, name, state=3):
        return ScanTask.objects.create(
            task_name=name, target_path='input', parameter_config='[]',
            options_json=json.dumps({'language': 'php'}), is_finished=state)

    def row(self, text, line=1, chain=False):
        item = VulnerabilityResult.from_match(
            ('book.txt', line, '书名'), '9000', 'php')
        item.analysis = text
        item.chain = [('note', '标题', 'book.txt', 1)] if chain else []
        return item

    def invoke(self, mode, task, handler):
        output = io.StringIO()
        argv = ['kunlun.py', 'scan', '-t', 'input', '--api']
        if mode != '直接创建':
            argv += ['--task-id', str(task.pk)]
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
                    patch.object(sys, 'argv', argv),
                    redirect_stdout(output)]:
                stack.enter_context(p)
            if mode == '直接创建':
                stack.enter_context(patch.object(
                    cli, 'check_scantask', return_value=task))
            stack.enter_context(patch.object(cli, 'start', side_effect=handler))
            try:
                returned = __import__('core').main()
            except SystemExit as exc:
                returned = exc.code
        task.refresh_from_db()
        return returned, task, output.getvalue()

    def run_case(self, mode, case):
        def write_and_settle(target, rows):
            def handler(*args, **kwargs):
                assigned = ScanTask.objects.get(pk=int(args[4]))
                if rows:
                    persist_results(assigned.pk, 'demo', rows,
                                    ChainWriter(assigned.pk, None))
            return handler

        name = mode + '-' + case
        if case == '同项目复用':
            first = self.task(name)
            if mode == '调度认领':
                self.assertTrue(sd._claim_candidate(
                    first, timezone.now(), {'language': 'php'}, 1))
                ScanTask.objects.filter(pk=first.pk).update(pid=os.getpid())
            self.invoke(mode, first, write_and_settle(
                first, [self.row('旧说明')]))
            task = self.task(name)
            if mode == '调度认领':
                self.assertTrue(sd._claim_candidate(
                    task, timezone.now(), {'language': 'php'}, 1))
                ScanTask.objects.filter(pk=task.pk).update(pid=os.getpid())
            rows = [self.row('新说明')]
        else:
            task = self.task(name)
            if mode == '调度认领':
                self.assertTrue(sd._claim_candidate(
                    task, timezone.now(), {'language': 'php'}, 1))
                ScanTask.objects.filter(pk=task.pk).update(pid=os.getpid())
            rows = [] if case == '空结果' else {
                '首次单条': [self.row('新说明')],
                '首次带关联': [self.row('新说明', chain=True)],
                '混合批次': [self.row('新说明', 1),
                             self.row('第二条', 2, chain=True)],
                '长说明': [self.row('书' * 101)],
            }[case]
        returned, task, _ = self.invoke(
            mode, task, write_and_settle(task, rows))
        self.assertIn(returned, (None, 0), name)
        self.assertEqual(task.is_finished, 1, name)
        self.assertEqual(TaskResultStage.objects.filter(
            task_id=task.pk, published=False).count(), 0, name)
        self.assertEqual(ScanSlot.objects.filter(task_id=task.pk).count(), 0, name)
        if rows:
            texts = [row['result_type'] for row in task_rows(task)]
            self.assertIn(rows[-1].analysis, texts, name)
        if case == '同项目复用':
            self.assertEqual(len(task_rows(task)), 1, name)
            self.assertEqual([row['result_type'] for row in task_rows(task)],
                             ['新说明'], name)

    def test_three_entries_by_six_receipts(self):
        for mode in ('直接创建', '已有任务', '调度认领'):
            for case in ('空结果', '首次单条', '同项目复用',
                         '首次带关联', '混合批次', '长说明'):
                with self.subTest(mode=mode, case=case):
                    self.run_case(mode, case)
