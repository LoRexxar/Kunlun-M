"""第二批问题1：暂存结构检查不绕过、真实暂存故障回滚与重试、空任务/无任务兼容。"""
from unittest.mock import Mock, patch
from django.db.utils import OperationalError

from django.db import connection
from django.test import TestCase

from Kunlun_M.const import VulnerabilityResult
from web.index.models import (Project, ScanResultTask, ScanTask,
                              TaskResultStage, check_update_or_new_scanresult)
from web.result_chains import ChainWriter
from web.result_occurrences import persist_results


def make_row(analysis='原始说明', line=7, code='普通文案'):
    row = VulnerabilityResult()
    row.id, row.language = '12', 'text'
    row.file_path, row.line_number = '普通.txt', line
    row.code_content, row.analysis, row.is_unconfirm = code, analysis, False
    return row


class PublicationIsolationTests(TestCase):
    def setUp(self):
        self.project = Project.objects.create(project_name='发布隔离')
        self.owner = ScanTask.objects.create(
            project_id=self.project.pk, task_name='成功', target_path='target',
            is_finished=1)
        self.original = check_update_or_new_scanresult(
            self.owner.pk, '12', 'text', '普通.txt:7', '普通文案', '原始说明')

    def snapshot(self):
        return list(ScanResultTask.objects.order_by('pk').values())

    def test_metadata_check_exception_does_not_bypass_staging(self):
        running = ScanTask.objects.create(
            project_id=self.project.pk, task_name='运行', target_path='target',
            is_finished=2)
        before = self.snapshot()
        with patch.object(connection.introspection, 'table_names',
                          side_effect=RuntimeError('元数据查询失败')):
            stage = check_update_or_new_scanresult(
                running.pk, '1000', 'php', '普通.php:7', '普通文案', '新摘要')
        self.assertIsInstance(stage, TaskResultStage)
        self.assertEqual(self.snapshot(), before)
        running.refresh_from_db()
        running.is_finished = 0
        running.exit_code = -1
        running.error_message = '失败'
        running.save(update_fields=['is_finished', 'exit_code', 'error_message'])
        self.assertEqual(self.snapshot(), before)

    def test_metadata_check_exception_on_settlement_still_publishes_empty_or_rows(self):
        running = ScanTask.objects.create(
            project_id=self.project.pk, task_name='结算', target_path='target',
            is_finished=2)
        persist_results(running.pk, '', [make_row('新摘要')], ChainWriter(running.pk, None))
        running.refresh_from_db()
        with patch.object(connection.introspection, 'table_names',
                          side_effect=RuntimeError('元数据查询失败')):
            running.is_finished = 1
            running.save(update_fields=['is_finished'])
        running.refresh_from_db()
        self.assertEqual(running.is_finished, 1)
        self.assertEqual(TaskResultStage.objects.filter(
            task_id=running.pk, published=True).count(), 1)
        master = ScanResultTask.objects.get(pk=self.original.pk)
        self.assertEqual((master.scan_task_id, master.result_type),
                         (running.pk, '新摘要'))

        empty = ScanTask.objects.create(
            project_id=self.project.pk, task_name='空任务', target_path='target',
            is_finished=2)
        with patch.object(connection.introspection, 'table_names',
                          side_effect=RuntimeError('元数据查询失败')):
            empty.is_finished = 1
            empty.save(update_fields=['is_finished'])
        empty.refresh_from_db()
        self.assertEqual((empty.is_finished, TaskResultStage.objects.filter(
            task_id=empty.pk).count()), (1, 0))

    def test_real_staging_write_error_rolls_back_and_retry(self):
        running = ScanTask.objects.create(
            project_id=self.project.pk, task_name='写入异常', target_path='target',
            is_finished=2)
        before = self.snapshot()
        original_create = TaskResultStage.save

        def broken_save(obj, *args, **kwargs):
            raise RuntimeError('真实暂存写入失败')

        with patch.object(TaskResultStage, 'save', broken_save):
            with self.assertRaises(RuntimeError):
                check_update_or_new_scanresult(
                    running.pk, '1000', 'php', '普通.php:7', '普通文案', '新摘要')
        self.assertEqual(TaskResultStage.objects.filter(task_id=running.pk).count(), 0)
        self.assertEqual(self.snapshot(), before)
        stage = check_update_or_new_scanresult(
            running.pk, '1000', 'php', '普通.php:7', '普通文案', '新摘要')
        self.assertTrue(TaskResultStage.objects.filter(pk=stage.pk).exists())

    def test_real_stage_publish_error_rolls_back_state_and_retries_once(self):
        running = ScanTask.objects.create(
            project_id=self.project.pk, task_name='结算异常', target_path='target',
            is_finished=2)
        persist_results(running.pk, '', [make_row('新摘要')], ChainWriter(running.pk, None))
        stage = TaskResultStage.objects.get(task_id=running.pk)
        before = self.snapshot()
        with patch.object(TaskResultStage, 'save',
                          side_effect=RuntimeError('真实暂存标记失败')):
            running.is_finished = 1
            with self.assertRaises(RuntimeError):
                running.save(update_fields=['is_finished'])
        running.refresh_from_db()
        stage.refresh_from_db()
        self.assertEqual((running.is_finished, stage.published), (2, False))
        self.assertEqual(self.snapshot(), before)
        running.is_finished = 1
        running.save(update_fields=['is_finished'])
        running.refresh_from_db()
        stage.refresh_from_db()
        self.assertEqual((running.is_finished, stage.published), (1, True))
        self.assertEqual(ScanResultTask.objects.filter(scan_task_id=running.pk).count(), 1)
        count = TaskResultStage.objects.filter(task_id=running.pk, published=True).count()
        running.save(update_fields=['is_finished'])
        self.assertEqual(TaskResultStage.objects.filter(
            task_id=running.pk, published=True).count(), count)

    def test_stage_table_read_error_with_installed_schema_is_not_swallowed(self):
        running = ScanTask.objects.create(
            project_id=self.project.pk, task_name='读表异常', target_path='target',
            is_finished=2)
        persist_results(running.pk, '', [make_row('新摘要')], ChainWriter(running.pk, None))
        stage = TaskResultStage.objects.get(task_id=running.pk)
        before = self.snapshot()
        running.is_finished = 1
        with patch.object(TaskResultStage.objects, 'select_for_update',
                          side_effect=OperationalError(
                              'no such table: index_taskresultstage'),
                          create=True):
            with self.assertRaises(OperationalError):
                running.save(update_fields=['is_finished'])
        running.refresh_from_db()
        stage.refresh_from_db()
        self.assertEqual((running.is_finished, stage.published), (2, False))
        self.assertEqual(self.snapshot(), before)

    def test_taskless_persist_keeps_direct_callback_entry(self):
        calls = []

        class Writer:
            def append(self, result_id, chain):
                calls.append(('chain', result_id, chain))

        def save_result(**kwargs):
            calls.append(('save', kwargs['scan_task_id'], kwargs['result_type']))
            return Mock(id=77)

        row = make_row('无任务文案')
        row.chain = [('source', '来源', '普通.txt', 1, 1)]
        persist_results(None, '', [row], Writer(), save_result=save_result)
        self.assertEqual(calls[0][0], 'save')
        self.assertEqual(calls[0][1:], (None, '无任务文案'))
        self.assertEqual(calls[1][:2], ('chain', 77))
