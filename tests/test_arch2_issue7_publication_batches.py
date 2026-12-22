"""第二批问题7：批量暂存与发布降低往返，保留历史/回滚/重试。"""
from unittest.mock import patch

from django.db import connection
from django.test import TestCase
from django.test.utils import CaptureQueriesContext

from Kunlun_M.const import VulnerabilityResult
from web.index.models import (Project, ResultAnalysis, ScanResultTask, ScanTask,
                              TaskResultStage, check_update_or_new_scanresult)
from web.result_chains import ChainWriter
from web.result_occurrences import persist_results


def make_rows(size):
    rows = []
    for i in range(size):
        row = VulnerabilityResult()
        row.id, row.language = '1000', 'php'
        row.file_path, row.line_number = 'f%d.php' % i, i + 1
        row.code_content, row.analysis, row.is_unconfirm = 'content%d' % i, '说明%d' % i, False
        rows.append(row)
    return rows


class PublicationBatchTests(TestCase):
    def setUp(self):
        self.project = Project.objects.create(project_name='批量发布')

    def task(self, state=2):
        return ScanTask.objects.create(
            project_id=self.project.pk, task_name='任务', target_path='target',
            is_finished=state)

    def test_batched_sql_lower_and_stages_retained(self):
        task = self.task()
        rows = make_rows(100)
        with CaptureQueriesContext(connection) as staging:
            persist_results(task.pk, '', rows, ChainWriter(task.pk, None))
        task.refresh_from_db()
        with CaptureQueriesContext(connection) as settlement:
            task.is_finished = 1
            task.save(update_fields=['is_finished'])
        self.assertLess(len(staging.captured_queries), 20)
        self.assertLess(len(settlement.captured_queries), 40)
        self.assertEqual(ScanResultTask.objects.filter(scan_task_id=task.pk).count(), 100)
        self.assertEqual(TaskResultStage.objects.filter(
            task_id=task.pk, published=True).count(), 100)
        from web.index.models import publish_task_results
        self.assertEqual(publish_task_results(task.pk), 0)
        self.assertEqual(ScanResultTask.objects.filter(scan_task_id=task.pk).count(), 100)

    def test_fast_publish_rollback_retry_and_analysis_history(self):
        task = self.task()
        rows = make_rows(2)
        rows[0].file_path = rows[1].file_path = 'same.php'
        rows[0].line_number = rows[1].line_number = 7
        rows[0].code_content = rows[1].code_content = 'same'
        rows[0].analysis, rows[1].analysis = '甲', '乙'
        persist_results(task.pk, '', rows, ChainWriter(task.pk, None))
        task.refresh_from_db()
        with patch('web.index.models.TaskResultStage.objects.bulk_update',
                   side_effect=RuntimeError('批量更新失败')):
            task.is_finished = 1
            with self.assertRaises(RuntimeError):
                task.save(update_fields=['is_finished'])
        task.refresh_from_db()
        self.assertEqual(task.is_finished, 2)
        self.assertEqual(ScanResultTask.objects.filter(scan_task_id=task.pk).count(), 0)
        self.assertEqual(TaskResultStage.objects.filter(
            task_id=task.pk, published=False).count(), 2)
        task.is_finished = 1
        task.save(update_fields=['is_finished'])
        task.refresh_from_db()
        self.assertEqual(task.is_finished, 1)
        result = ScanResultTask.objects.get(scan_task_id=task.pk)
        self.assertEqual(result.result_type, '多条说明（并列）')
        self.assertEqual(list(ResultAnalysis.objects.filter(
            result=result, task_id=task.pk).order_by('id')
            .values_list('analysis', flat=True)), ['甲', '乙'])
        self.assertEqual(TaskResultStage.objects.filter(
            task_id=task.pk, published=True).count(), 2)

    def test_corrupted_chain_json_rolls_back_and_repair_retries(self):
        for broken in ('{broken', '{"node": 1}', '"text"', '123', '[1]'):
            with self.subTest(broken=broken):
                task = self.task()
                persist_results(task.pk, '', [make_rows(1)[0]],
                                ChainWriter(task.pk, None))
                stage = TaskResultStage.objects.get(task_id=task.pk)
                TaskResultStage.objects.filter(pk=stage.pk).update(chain_json=broken)
                task.is_finished = 1
                with self.assertRaises(ValueError):
                    task.save(update_fields=['is_finished'])
                task.refresh_from_db()
                stage.refresh_from_db()
                self.assertEqual((task.is_finished, stage.published,
                                  ScanResultTask.objects.filter(
                                      scan_task_id=task.pk).count()), (2, False, 0))
                TaskResultStage.objects.filter(pk=stage.pk).update(chain_json='[]')
                task.is_finished = 1
                task.save(update_fields=['is_finished'])
                task.refresh_from_db()
                stage.refresh_from_db()
                self.assertEqual((task.is_finished, stage.published,
                                  ScanResultTask.objects.filter(
                                      scan_task_id=task.pk).count()), (1, True, 1))

    def test_single_row_batch_fields_match_normal_path(self):
        row = make_rows(1)[0]
        row.code_content = '第一行\n第二行'
        task = self.task()
        persist_results(task.pk, '', [row], ChainWriter(task.pk, None))
        stage = TaskResultStage.objects.get(task_id=task.pk)
        TaskResultStage.objects.filter(pk=stage.pk).update(chain_json='[]')
        task.is_finished = 1
        task.save(update_fields=['is_finished'])
        fast = ScanResultTask.objects.get(scan_task_id=task.pk)
        normal_task = self.task(1)
        normal = check_update_or_new_scanresult(
            normal_task.pk, '1000', 'php', 'f0.php:1', '第一行\n第二行', '说明0')
        fields = ('scan_project_id', 'cvi_id', 'language', 'vulfile_path',
                  'source_code', 'result_type', 'vul_hash', 'is_unconfirm', 'is_active')
        self.assertEqual({f: getattr(fast, f) for f in fields},
                         {f: getattr(normal, f) for f in fields})
