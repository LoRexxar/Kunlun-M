"""第二批问题3：任务级关联材料、证据版本、晚到回复归属与继承原子性。"""
import json
from unittest.mock import patch

from django.test import TestCase

from Kunlun_M.const import VulnerabilityResult
from web.ai_pipeline import _triage_project_inner, analyze_vul_object
from web.dashboard.controller.ai import _chain_summary
from web.index import models as index_models
from web.index.models import (Project, ResultAiTriage, ScanResultTask, ScanTask,
                              TaintChain, check_update_or_new_scanresult,
                              result_ai_evidence_version, save_ai_verdict,
                              save_inherited_ai_verdict)
from web.result_chains import ChainWriter, chain_map
from web.result_occurrences import persist_results


def make_row(analysis, chain_title, code='普通文案', line=7):
    row = VulnerabilityResult()
    row.id, row.language = '12', 'text'
    row.file_path, row.line_number = '普通.txt', line
    row.code_content, row.analysis, row.is_unconfirm = code, analysis, False
    row.chain = [('sink', chain_title, '普通.txt', line, 1)]
    return row


class TaskAiIsolationTests(TestCase):
    def setUp(self):
        self.project = Project.objects.create(project_name='任务隔离')

    def test_page_and_ai_read_same_task_chain_and_chain_changes_evidence(self):
        first = ScanTask.objects.create(
            project_id=self.project.pk, task_name='第一轮', target_path='target',
            is_finished=1)
        result = check_update_or_new_scanresult(
            first.pk, '12', 'text', '普通.txt:7', '普通文案', '说明')
        TaintChain.objects.create(
            scan_task=first.pk, vul_result=result.pk, chain_index=0, step_order=0,
            node_label='sink', node_name='历史标题', file_path='普通.txt', lineno=7,
            source_code='历史来源')
        save_ai_verdict(result, 'fp', 'high', '历史理由', '', 'keep')
        result.refresh_from_db()
        old_version = result.ai_evidence_version

        second = ScanTask.objects.create(
            project_id=self.project.pk, task_name='第二轮', target_path='target',
            is_finished=2)
        persist_results(second.pk, '', [make_row('说明', '当前标题')],
                        ChainWriter(second.pk, None))
        second.is_finished = 1
        second.save(update_fields=['is_finished'])
        current = ScanResultTask.objects.get(pk=result.pk)
        self.assertEqual(current.scan_task_id, second.pk)
        self.assertEqual(
            [n['content'] for n in chain_map([current]).get((second.pk, current.pk), [])],
            ['当前标题'])
        self.assertEqual(_chain_summary(current.pk, second.pk).count('当前标题'), 1)
        self.assertNotIn('历史标题', _chain_summary(current.pk, second.pk))
        current.refresh_from_db()
        self.assertNotEqual(current.ai_evidence_version, old_version)
        self.assertTrue(current.ai_needs_review)
        self.assertFalse(current.ai_inherited)
        self.assertEqual(current.ai_verdict, '')

        captured = []

        def fake_chat(messages, **kwargs):
            captured.append(messages[1]['content'])
            return {'verdict': 'tp', 'confidence': 'high', 'reasoning': '当前判断',
                    'fix': '', 'severity_adjust': 'keep'}

        with patch('web.utils_ai.chat_json', side_effect=fake_chat):
            _triage_project_inner(self.project.pk)
        self.assertEqual(len(captured), 1)
        self.assertIn('当前标题', captured[0])
        self.assertNotIn('历史标题', captured[0])

    def test_late_reply_stays_on_old_task_and_new_task_stays_consistent(self):
        first = ScanTask.objects.create(
            project_id=self.project.pk, task_name='旧任务', target_path='target',
            is_finished=1)
        stale = check_update_or_new_scanresult(
            first.pk, '12', 'text', '普通.txt:7', '普通文案', '第一轮')
        stale = ScanResultTask.objects.get(pk=stale.pk)
        second = ScanTask.objects.create(
            project_id=self.project.pk, task_name='新任务', target_path='target',
            is_finished=1)
        result = check_update_or_new_scanresult(
            second.pk, '12', 'text', '普通.txt:7', '普通文案', '第二轮')
        save_ai_verdict(result, 'tp', 'high', '新任务判断', '', 'keep')
        before = ScanResultTask.objects.filter(pk=result.pk).values().get()
        reply = {'verdict': 'fp', 'confidence': 'high', 'reasoning': '旧任务回复',
                 'fix': '', 'severity_adjust': 'keep'}
        with patch('web.utils_ai.chat_json', return_value=reply):
            for _ in range(2):
                analyze_vul_object(stale, '第一轮链', '')
        after = ScanResultTask.objects.filter(pk=result.pk).values().get()
        self.assertEqual((after['scan_task_id'], after['result_type'],
                          after['ai_verdict'], after['ai_source_task_id'],
                          after['ai_inherited'], after['ai_needs_review']),
                         (second.pk, '第二轮', 'tp', second.pk, False, False))
        self.assertEqual((after['ai_verdict'], after['ai_source_task_id']),
                         (before['ai_verdict'], before['ai_source_task_id']))
        history_b = ResultAiTriage.objects.get(result=result, task_id=second.pk)
        self.assertEqual((history_b.ai_verdict, history_b.source_task_id), ('tp', second.pk))
        history_a = ResultAiTriage.objects.filter(result=result, task_id=first.pk)
        self.assertEqual(history_a.count(), 1)
        self.assertEqual((history_a.get().ai_verdict, history_a.get().source_task_id),
                         ('fp', first.pk))

    def test_inherited_verdict_fixed_and_atomic(self):
        first = ScanTask.objects.create(
            project_id=self.project.pk, task_name='来源', target_path='target',
            is_finished=1)
        result = check_update_or_new_scanresult(
            first.pk, '12', 'text', '普通.txt:7', '普通文案', '说明')
        save_ai_verdict(result, 'fp', 'high', '来源理由', '', 'keep')
        second = ScanTask.objects.create(
            project_id=self.project.pk, task_name='目标', target_path='target',
            is_finished=1)
        target = check_update_or_new_scanresult(
            second.pk, '12', 'text', '普通.txt:7', '普通文案', '说明')
        result.refresh_from_db()
        save_inherited_ai_verdict(target, result, inherited=True)
        target.refresh_from_db()
        self.assertEqual((target.ai_verdict, target.ai_source_task_id,
                          target.ai_inherited), ('fp', first.pk, True))
        record = ResultAiTriage.objects.get(result=target, task_id=second.pk)
        self.assertEqual((record.ai_verdict, record.source_task_id), ('fp', first.pk))

        before = ResultAiTriage.objects.filter(result=target, task_id=second.pk).values().get()
        with patch.object(index_models.ScanResultTask, 'save',
                          side_effect=RuntimeError('主表写入中断')):
            with self.assertRaises(RuntimeError):
                save_inherited_ai_verdict(target, result, inherited=True)
        after = ResultAiTriage.objects.filter(result=target, task_id=second.pk).values().get()
        self.assertEqual(after, before)

    def test_same_task_old_reply_does_not_overwrite_new_evidence_verdict(self):
        task = ScanTask.objects.create(
            project_id=self.project.pk, task_name='同任务迟到', target_path='target',
            is_finished=1)
        result = check_update_or_new_scanresult(
            task.pk, '12', 'text', '普通.txt:7', '普通文案', '说明')
        TaintChain.objects.create(
            scan_task=task.pk, vul_result=result.pk, chain_index=0, step_order=0,
            node_label='note', node_name='旧内容', file_path='book.txt', lineno=1,
            source_code='旧内容')

        def late(*args, **kwargs):
            TaintChain.objects.create(
                scan_task=task.pk, vul_result=result.pk, chain_index=0, step_order=1,
                node_label='note', node_name='新内容', file_path='book.txt', lineno=1,
                source_code='新内容')
            current = ScanResultTask.objects.get(pk=result.pk)
            save_ai_verdict(current, 'tp', 'high', '新判定', '', 'keep')
            return {'verdict': 'fp', 'reasoning': '过期结果'}

        with patch('web.utils_ai.chat_json', side_effect=late):
            analyze_vul_object(result, '旧内容', '')
        result.refresh_from_db()
        self.assertEqual(result.ai_verdict, 'tp')
        history = list(ResultAiTriage.objects.filter(
            result_id=result.pk, task_id=task.pk).values_list('ai_verdict', flat=True))
        self.assertEqual(history, ['tp'])
