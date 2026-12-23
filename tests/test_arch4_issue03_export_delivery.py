import json
import os
from tempfile import TemporaryDirectory
from unittest.mock import patch

from django.test import TestCase

from utils import export
from web.index.models import ScanTask
from web.index.models import set_active_execution_task, reset_active_execution_task


class ExportDeliveryTests(TestCase):
    def test_stage_deliver_and_retry_preserve_previous_file(self):
        with TemporaryDirectory() as td:
            run_dir = os.path.join(td, 'run')
            os.makedirs(run_dir)
            data_path = os.path.join(run_dir, 'sid_data')
            with open(data_path, 'w', encoding='utf8') as fh:
                json.dump({'code': 1001, 'result': {'vulnerabilities': [], 'coverage': {}}}, fh)
            final = os.path.join(td, 'out.csv')
            with open(final, 'w', encoding='utf8') as fh:
                fh.write('old,header\n1,old\n')
            task = ScanTask.objects.create(
                task_name='导出', target_path='导出', parameter_config='[]',
                is_finished=2, execution_attempt='a1')
            with patch.object(export, 'RUNNING_PATH', run_dir):
                self.assertTrue(export.stage_task_export(
                    'target', 'sid', 'csv', final, None, task.pk, 'a1'))
            task.refresh_from_db()
            self.assertEqual(task.export_status, 'pending')
            self.assertEqual(open(final, encoding='utf8').read(), 'old,header\n1,old\n')
            ScanTask.objects.filter(pk=task.pk).update(
                is_finished=1, execution_attempt='', settled_execution_attempt='a1')
            with patch.object(export.os, 'replace', side_effect=OSError('disk down')):
                self.assertFalse(export.deliver_task_export(task.pk, 'a1'))
            task.refresh_from_db()
            self.assertEqual(task.export_status, 'failed')
            self.assertEqual(open(final, encoding='utf8').read(), 'old,header\n1,old\n')
            self.assertTrue(export.retry_task_export(task.pk))
            task.refresh_from_db()
            self.assertEqual(task.export_status, 'delivered')
            content = open(final, encoding='utf8').read()
            self.assertIn('target,analysis', content)
            self.assertNotIn('old,header', content)

    def test_cancelled_execution_cannot_stage_or_replace_file(self):
        with TemporaryDirectory() as td:
            run_dir = os.path.join(td, 'run')
            os.makedirs(run_dir)
            with open(os.path.join(run_dir, 'sid_data'), 'w', encoding='utf8') as fh:
                json.dump({'code': 1001, 'result': {
                    'vulnerabilities': [], 'coverage': {}}}, fh)
            final = os.path.join(td, 'out.csv')
            with open(final, 'w', encoding='utf8') as fh:
                fh.write('old,header\n')
            task = ScanTask.objects.create(
                task_name='取消', target_path='取消', parameter_config='[]',
                is_finished=-1, execution_attempt='')
            with patch.object(export, 'RUNNING_PATH', run_dir):
                with self.assertRaises(RuntimeError):
                    export.stage_task_export(
                        'target', 'sid', 'csv', final, None, task.pk, 'old')
            self.assertEqual(open(final, encoding='utf8').read(), 'old,header\n')
            self.assertFalse(os.path.exists(final + '.pending-old'))

    def test_confirmation_write_failure_recovers_delivered_without_rewrite(self):
        from django.db import connection, transaction
        with TemporaryDirectory() as td:
            with open(os.path.join(td, 'sid_data'), 'w', encoding='utf8') as fh:
                json.dump({'code': 1001, 'result': {
                    'vulnerabilities': [], 'coverage': {}}}, fh)
            dest = os.path.join(td, 'out.csv')
            task = ScanTask.objects.create(
                task_name='确认中断', target_path='确认中断',
                parameter_config='[]', is_finished=2, execution_attempt='run-1')
            with patch.object(export, 'RUNNING_PATH', td):
                self.assertTrue(export.stage_task_export(
                    'target', 'sid', 'csv', dest, None, task.pk, 'run-1'))
            ScanTask.objects.filter(pk=task.pk).update(
                is_finished=1, execution_attempt='',
                settled_execution_attempt='run-1')

            def interrupt(execute, sql, params, many, context):
                if (os.path.exists(dest) and sql.lstrip().upper().startswith('UPDATE')
                        and 'export_status' in sql and 'delivered' in str(params)):
                    raise RuntimeError('模拟替换成功后写库中断')
                return execute(sql, params, many, context)

            with connection.execute_wrapper(interrupt):
                try:
                    with transaction.atomic():
                        export.deliver_task_export(task.pk, 'run-1')
                except RuntimeError:
                    pass
                else:
                    self.fail('expected interruption')
            self.assertTrue(export.retry_task_export(task.pk))
            task.refresh_from_db()
            self.assertEqual((task.export_status, task.export_error),
                             ('delivered', ''))
