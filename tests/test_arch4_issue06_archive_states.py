import os
from tempfile import TemporaryDirectory
from unittest.mock import patch

from django.test import TestCase

from core import import_export as ie
from web.index.models import Project, ScanTask
from web.index import scan_dispatcher as sd


class ArchiveStateTests(TestCase):
    def test_nonterminal_archive_tasks_are_not_schedulable(self):
        with TemporaryDirectory() as td:
            ws = os.path.join(td, 'ws')
            os.makedirs(ws)
            project = Project.objects.create(project_name='归档', project_hash='arch-state')
            queued = ScanTask.objects.create(
                project_id=project.pk, task_name='排队', target_path='target',
                is_finished=3, options_json='{"language":"php"}')
            running = ScanTask.objects.create(
                project_id=project.pk, task_name='运行', target_path='target',
                is_finished=2, pid=1234, execution_attempt='old',
                started_at=None, options_json='{"language":"php"}')
            with patch.object(ie, 'WORKSPACE_ROOT', ws):
                archive = ie.export_project(project.pk, output_dir=td)
                report = ie.import_project(archive)
            copied = ScanTask.objects.filter(project_id=report['new_project_id'])
            self.assertEqual(copied.count(), 2)
            self.assertEqual(set(copied.values_list('is_finished', flat=True)), {0})
            self.assertEqual(set(copied.values_list('pid', flat=True)), {None})
            self.assertEqual(set(copied.values_list('execution_attempt', flat=True)), {''})
            self.assertTrue(report['unfinished_tasks'])
            self.assertTrue(report['warnings'])
            ScanTask.objects.filter(project_id=project.pk).update(
                is_finished=0, pid=None, execution_attempt='')
            with patch.object(sd, '_check_target_too_large', return_value=None), \
                    patch.object(sd, '_reap_dead_processes'), \
                    patch.object(sd.subprocess, 'Popen') as popen:
                self.assertEqual(sd.try_dispatch(), 0)
                popen.assert_not_called()
