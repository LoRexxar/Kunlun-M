import os
from tempfile import TemporaryDirectory
from unittest.mock import patch

from django.test import TestCase

from core import import_export as ie
from web.index.models import Project, ResultAiTriage, ScanResultTask, ScanTask
from web.result_occurrences import persist_results
from web.result_chains import ChainWriter
from Kunlun_M.const import VulnerabilityResult


class ForceReplayTests(TestCase):
    def test_force_replay_same_archive_reuses_identity_and_history(self):
        with TemporaryDirectory() as td:
            ws = os.path.join(td, 'ws')
            os.makedirs(ws)
            project = Project.objects.create(project_name='复用', project_hash='reuse')
            task = ScanTask.objects.create(
                project_id=project.pk, task_name='复用', target_path='target',
                is_finished=1)
            row = VulnerabilityResult.from_match(('book.txt', 1, '书名'), '9000', 'php')
            row.analysis = '说明'
            row.chain = []
            persist_results(task.pk, 'demo', [row], ChainWriter(task.pk, None))
            task.is_finished = 1
            task.save(update_fields=['is_finished'])
            result = ScanResultTask.objects.get(scan_task_id=task.pk)
            from web.verdict_ledger import record_event
            record_event(result.pk, '', 'fp', 'human', actor='甲', vul=result)
            with patch.object(ie, 'WORKSPACE_ROOT', ws):
                archive = ie.export_project(project.pk, output_dir=td)
                first = ie.import_project(archive, force=True)
                second = ie.import_project(archive, force=True)
            self.assertTrue(first['complete'])
            self.assertTrue(second['complete'])
            rows = ScanResultTask.objects.filter(scan_project_id=project.pk)
            self.assertEqual(rows.count(), 1)
            self.assertEqual(rows.values('vul_hash').distinct().count(), 1)
            self.assertEqual(ScanTask.objects.filter(project_id=project.pk).count(), 1)

    def test_duplicate_identity_and_colliding_task_ids_are_conservative(self):
        with TemporaryDirectory() as td:
            ws = os.path.join(td, 'ws')
            os.makedirs(ws)
            project = Project.objects.create(project_name='歧义', project_hash='ambig')
            task = ScanTask.objects.create(
                project_id=project.pk, task_name='歧义', target_path='歧义',
                is_finished=1)
            row = VulnerabilityResult.from_match(('book.txt', 1, '书名'), '9000', 'php')
            row.analysis = '旧文案'
            row.chain = []
            persist_results(task.pk, 'demo', [row], ChainWriter(task.pk, None))
            result = ScanResultTask.objects.get(scan_task_id=task.pk)
            result.pk = None
            result.verification_status = 'tp'
            result.save(force_insert=True)
            ids = list(ScanResultTask.objects.filter(
                scan_project_id=project.pk).order_by('pk').values_list('pk', flat=True))
            with patch.object(ie, 'WORKSPACE_ROOT', ws):
                archive = ie.export_project(project.pk, output_dir=td)
                report = ie.import_project(archive, force=True)
            self.assertFalse(report['complete'])
            self.assertEqual(list(ScanResultTask.objects.filter(
                scan_project_id=project.pk).order_by('pk').values_list('pk', flat=True)),
                ids)
