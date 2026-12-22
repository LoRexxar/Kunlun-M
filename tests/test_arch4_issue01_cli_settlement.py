import json
from unittest.mock import patch

from django.test import TestCase

from web.index.models import (ResultAnalysis, ScanResultTask, ScanTask,
                              TaskResultStage, check_update_or_new_scanresult,
                              clear_execution_attempt, current_execution_attempt,
                              publish_task_results, set_execution_attempt)


class CliSettlementTests(TestCase):
    def test_existing_chained_and_long_results_publish_under_settled_attempt(self):
        for index, (result_type, chain) in enumerate([
                ('已存在身份', []), ('带关联身份', [{'node_label': 'note'}]),
                ('长' * 200, [])]):
            with self.subTest(index=index):
                task = ScanTask.objects.create(
                    task_name='结算', target_path='结算', parameter_config='[]',
                    options_json='{}', is_finished=2,
                    execution_attempt='attempt-%d' % index)
                set_execution_attempt(task.pk, 'attempt-%d' % index)
                from web.result_occurrences import persist_results
                from web.result_chains import ChainWriter
                from Kunlun_M.const import VulnerabilityResult
                row = VulnerabilityResult.from_match(
                    ('book.txt', index + 1, '书名'), '9000', 'php')
                row.analysis = result_type
                row.chain = chain
                persist_results(task.pk, 'demo', [row], ChainWriter(task.pk, None))
                # 结算时活动编号已清空，但上下文仍保留本次尝试。
                ScanTask.objects.filter(pk=task.pk).update(
                    is_finished=1, execution_attempt='',
                    settled_execution_attempt='attempt-%d' % index)
                with patch('web.index.models.current_execution_attempt',
                           return_value='attempt-%d' % index):
                    published = publish_task_results(
                        task.pk, execution_attempt='attempt-%d' % index)
                clear_execution_attempt(task.pk)
                self.assertEqual(published, 1)
                self.assertEqual(TaskResultStage.objects.filter(
                    task_id=task.pk, published=True).count(), 1)
                self.assertEqual(ScanResultTask.objects.filter(
                    scan_task_id=task.pk).count(), 1)
                self.assertEqual(current_execution_attempt(task.pk), '')
