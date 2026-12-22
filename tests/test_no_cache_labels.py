"""绕过图缓存不应影响任何项目的复核记录。"""
from types import SimpleNamespace
from unittest.mock import Mock, patch

from django.test import TestCase

from core import scanner
from core.graph import graph_pipeline
from web.index.models import Project, ScanTask, ScanResultTask


class NoCacheTests(TestCase):
    def test_labels_untouched(self):
        for target in ('same_prod', 'same'):
            project = Project.objects.create(project_name=target)
            old = ScanTask.objects.create(project_id=project.pk, task_name=target, target_path=target)
            for status in ('fp', 'confirmed', 'tp', 'verified', ''):
                ScanResultTask.objects.create(scan_task_id=old.pk, verification_status=status,
                                              source_code='记录' + status)
        task = ScanTask.objects.create(project_id=project.pk, task_name='新任务', target_path='same')
        labels = ScanResultTask.objects.order_by('pk').values_list('pk', 'verification_status')
        expected = list(labels)
        rule = SimpleNamespace(status=True, language='php', svid=1)
        rules = {'Sample': SimpleNamespace(Sample=lambda: rule)}
        empty = graph_pipeline.build_ast_graph(files=[], language=['php'])
        with patch.object(scanner, 'Rule', return_value=Mock(rules=Mock(return_value=rules))), \
                patch('rules.tamper._loader.detect_frameworks', return_value=[]), \
                patch.object(scanner, 'ChainWriter'), \
                patch.object(graph_pipeline, 'build_ast_graph', side_effect=[ValueError('中断'), empty]):
            for ok in (False, True):
                self.assertIs(scanner.scan('same', a_sid=task.pk, files=[], language=['php'],
                                           no_cache=True, input_digest='test'), ok)
                self.assertEqual(list(labels.all()), expected)
