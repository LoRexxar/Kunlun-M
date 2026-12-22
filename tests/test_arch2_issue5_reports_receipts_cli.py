"""第二批问题5：报告全量统计与内容缓存、回执口径分离、显式任务编号。"""
import copy
from unittest.mock import patch

from django.test import SimpleTestCase, TestCase

from core.scan_receipts import aggregate_receipts
from tools.fp_compare import execution
from utils.status import get_scan_id, set_scan_id
from web.ai_pipeline import build_project_report
from web.dashboard.controller.ai import _build_project_user_msg
from web.index.models import Project, ProjectAiReport, ScanResultTask, ScanTask


class ReportStatsCacheTests(TestCase):
    def test_full_aggregation_language_and_content_cache(self):
        project = Project.objects.create(project_name='计数核验')
        task = ScanTask.objects.create(
            project_id=project.pk, task_name='任务', target_path='target',
            is_finished=1)
        ScanResultTask.objects.bulk_create([
            ScanResultTask(
                scan_project_id=project.pk, scan_task_id=task.pk,
                cvi_id='1000', language='python',
                vulfile_path='f%d.py:1' % i, source_code='code%d' % i,
                result_type='说明', vul_hash='h%031d' % i)
            for i in range(151)])
        msg = _build_project_user_msg(project.pk)
        self.assertIn('语言: python', msg)
        self.assertIn('活跃漏洞: 151 条', msg)
        self.assertIn('漏洞清单示例: 前 80 条（共 151 条）', msg)
        self.assertNotIn('语言: PHP', msg)

        outputs = iter([{'edition': 1}, {'edition': 2}, {'edition': 3}])
        calls = []

        def fake_chat(messages, **kwargs):
            calls.append(messages[1]['content'])
            return next(outputs)

        with patch('web.utils_ai.chat_json', side_effect=fake_chat):
            first, hit = build_project_report(project.pk)
            self.assertEqual((first, hit, len(calls)), ({'edition': 1}, False, 1))
            again, hit = build_project_report(project.pk)
            self.assertEqual((again, hit, len(calls)), ({'edition': 1}, True, 1))
            ScanResultTask.objects.filter(scan_task_id=task.pk).first()
            row = ScanResultTask.objects.get(scan_task_id=task.pk, vulfile_path='f0.py:1')
            row.verification_status = 'fp'
            row.save(update_fields=['verification_status'])
            changed, hit = build_project_report(project.pk)
            self.assertEqual((changed, hit, len(calls)), ({'edition': 2}, False, 2))
            self.assertIn('人工FP 1', calls[-1])
            row.result_type = '任务说明变更'
            row.language = 'python'
            row.save(update_fields=['result_type', 'language'])
            third, hit = build_project_report(project.pk)
            self.assertEqual((third, hit, len(calls)), ({'edition': 3}, False, 3))


class ReceiptQualityTests(SimpleTestCase):
    def run_case(self, payload):
        task = aggregate_receipts([('php', payload, None)], 0, 0, '示例')
        task['status'] = 'success'
        task['expected_shards'] = ['php']
        return task

    def test_missing_coverage_is_unknown_not_complete(self):
        task = self.run_case({'code': 1001, 'result': {'vulnerabilities': []}})
        self.assertEqual(task['code'], 1001)
        self.assertFalse(task['result']['coverage']['complete'])
        self.assertEqual(task['result']['coverage']['coverage_state'], 'unknown')
        self.assertTrue(task['result']['coverage']['execution_complete'])
        complete, accepted = execution(task)
        self.assertFalse(complete)
        self.assertEqual(accepted, set())

    def test_explicit_complete_receipt_is_accepted(self):
        task = self.run_case({'code': 1001, 'result': {
            'vulnerabilities': [], 'coverage': {'complete': True}}})
        self.assertEqual(task['code'], 1001)
        self.assertTrue(task['result']['coverage']['complete'])
        self.assertEqual(task['result']['coverage']['coverage_state'], 'complete')
        complete, accepted = execution(task)
        self.assertTrue(complete)
        self.assertEqual(accepted, {'php'})

    def test_explicit_incomplete_returns_1002(self):
        task = self.run_case({'code': 1001, 'result': {
            'vulnerabilities': [], 'coverage': {'complete': False}}})
        self.assertEqual(task['code'], 1002)
        self.assertFalse(task['result']['coverage']['complete'])
        self.assertEqual(task['result']['coverage']['coverage_state'], 'incomplete')
        complete, accepted = execution(task)
        self.assertFalse(complete)

    def test_complete_conflicts_with_limited_is_marked_not_complete(self):
        task = self.run_case({'code': 1001, 'result': {
            'vulnerabilities': [],
            'coverage': {'complete': True, 'pb_budget_tripped': True}}})
        self.assertEqual(task['code'], 1001)
        self.assertFalse(task['result']['coverage']['complete'])
        self.assertEqual(task['result']['coverage']['coverage_state'], 'conflict')
        complete, accepted = execution(task)
        self.assertFalse(complete)
        self.assertEqual(accepted, set())

    def test_repeated_aggregate_does_not_mutate_input(self):
        cases = [
            ('冲突', {'complete': True, 'analysis_state': 'limited'}, 1001),
            ('空字典', {}, 1001),
            ('明确不完整', {'complete': False}, 1002),
            ('明确完整', {'complete': True}, 1001),
        ]
        for label, cov, expected in cases:
            with self.subTest(label=label):
                args = [('php', {'code': 1001, 'result': {
                    'vulnerabilities': [], 'push_rules': 1, 'coverage': cov}}, None)]
                original = copy.deepcopy(args)
                first = aggregate_receipts(args, 1, 1, '普通')
                second = aggregate_receipts(args, 1, 1, '普通')
                self.assertEqual((first['code'], second['code']), (expected, expected))
                self.assertEqual(first, second)
                self.assertEqual(args, original)


class CliTaskIdTests(SimpleTestCase):
    def test_explicit_scan_id_not_inferred_from_latest(self):
        set_scan_id(3)
        self.assertEqual(get_scan_id(), 3)
        set_scan_id(1)
        self.assertEqual(get_scan_id(), 1)
