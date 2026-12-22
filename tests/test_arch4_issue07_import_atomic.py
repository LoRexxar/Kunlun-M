import os
from tempfile import TemporaryDirectory
from unittest.mock import patch

from django.test import TestCase

from core import import_export as ie
from web.index.models import (Project, ResultAnalysis, ScanResultTask, ScanTask,
                              TaintChain)
from web.result_occurrences import persist_results
from web.result_chains import ChainWriter
from Kunlun_M.const import VulnerabilityResult


class ImportAtomicTests(TestCase):
    def test_exception_rolls_back_project_and_retry_is_single_complete(self):
        with TemporaryDirectory() as td:
            ws = os.path.join(td, 'ws')
            os.makedirs(ws)
            project = Project.objects.create(project_name='原子', project_hash='atomic')
            task = ScanTask.objects.create(
                project_id=project.pk, task_name='原子', target_path='target',
                is_finished=1)
            row = VulnerabilityResult.from_match(('book.txt', 1, '书名'), '9000', 'php')
            row.analysis = '说明'
            row.chain = [('note', '名', 'book.txt', 1),
                         ('note', '名2', 'book.txt', 2)]
            persist_results(task.pk, 'demo', [row], ChainWriter(task.pk, None))
            task.is_finished = 1
            task.save(update_fields=['is_finished'])
            before = (Project.objects.count(), ScanTask.objects.count(),
                      ScanResultTask.objects.count(), TaintChain.objects.count())
            with patch.object(ie, 'WORKSPACE_ROOT', ws):
                archive = ie.export_project(project.pk, output_dir=td)
                original = TaintChain.save
                calls = []

                def fail_second(self, *args, **kwargs):
                    calls.append(1)
                    if len(calls) == 2:
                        raise RuntimeError('模拟关联失败')
                    return original(self, *args, **kwargs)

                with patch.object(TaintChain, 'save', fail_second):
                    with self.assertRaises(RuntimeError):
                        ie.import_project(archive)
                self.assertEqual((Project.objects.count(), ScanTask.objects.count(),
                                  ScanResultTask.objects.count(),
                                  TaintChain.objects.count()), before)
                report = ie.import_project(archive)
            self.assertTrue(report['complete'])
            self.assertEqual(Project.objects.count(), before[0] + 1)
            self.assertEqual(ScanTask.objects.filter(
                project_id=report['new_project_id']).count(), 1)

    def test_final_batch_credential_write_failure_rolls_back_everything(self):
        from django.db import connection
        from web.index.models import ImportBatch
        with TemporaryDirectory() as td:
            ws = os.path.join(td, 'ws')
            os.makedirs(ws)
            project = Project.objects.create(project_name='终检', project_hash='final')
            task = ScanTask.objects.create(
                project_id=project.pk, task_name='终检', target_path='终检',
                is_finished=1)
            row = VulnerabilityResult.from_match(('book.txt', 1, '书名'), '9000', 'php')
            row.analysis = '旧文案'
            row.chain = [('note', '名', 'book.txt', 1)]
            persist_results(task.pk, 'demo', [row], ChainWriter(task.pk, None))
            task.is_finished = 1
            task.save(update_fields=['is_finished'])
            with patch.object(ie, 'WORKSPACE_ROOT', ws):
                archive = ie.export_project(project.pk, output_dir=td)
                before = (Project.objects.count(), ScanTask.objects.count(),
                          ScanResultTask.objects.count(), TaintChain.objects.count(),
                          ImportBatch.objects.count())

                def reject(execute, sql, params, many, context):
                    if ('importbatch' in sql.lower()
                            and sql.split()[0].upper() in ('UPDATE', 'INSERT')
                            and 'new_project_id' in str(params)):
                        raise RuntimeError('模拟最终回执写入失败')
                    return execute(sql, params, many, context)

                with connection.execute_wrapper(reject):
                    with self.assertRaises(RuntimeError):
                        ie.import_project(archive)
                self.assertEqual((Project.objects.count(), ScanTask.objects.count(),
                                  ScanResultTask.objects.count(),
                                  TaintChain.objects.count(),
                                  ImportBatch.objects.count()), before)
                report = ie.import_project(archive)
            self.assertTrue(report['complete'])
            self.assertEqual(Project.objects.count(), before[0] + 1)
