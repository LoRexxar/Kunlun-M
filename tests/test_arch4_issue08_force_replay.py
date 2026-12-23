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

    def test_same_config_but_different_run_identity_not_reused(self):
        from datetime import timedelta
        from django.utils import timezone
        with TemporaryDirectory() as td:
            ws = os.path.join(td, 'ws')
            os.makedirs(ws)
            project = Project.objects.create(project_name='同参', project_hash='samecfg')
            task = ScanTask.objects.create(
                project_id=project.pk, task_name='同参', target_path='同参',
                parameter_config='[]', is_finished=1)
            row = VulnerabilityResult.from_match(('book.txt', 1, '书名'), '9000', 'php')
            row.analysis = '旧文案'
            row.chain = []
            persist_results(task.pk, 'demo', [row], ChainWriter(task.pk, None))
            with patch.object(ie, 'WORKSPACE_ROOT', ws):
                archive = ie.export_project(project.pk, output_dir=td)
            ScanTask.objects.filter(pk=task.pk).update(
                created_at=timezone.now() + timedelta(days=1),
                visit_token='local-run-token',
                source_run_id='local-different-run')
            ScanResultTask.objects.filter(scan_task_id=task.pk).update(
                vulfile_path='book.txt:2', vul_hash='local-different-hash')
            with patch.object(ie, 'WORKSPACE_ROOT', ws):
                report = ie.import_project(archive, force=True)
            rows = list(ScanResultTask.objects.filter(
                scan_project_id=project.pk).values_list('scan_task_id', flat=True))
            self.assertTrue(not report['complete'] or len(rows) == 2)
            self.assertTrue(len(set(rows)) == len(rows))
