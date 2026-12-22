"""项目归档往返保留并列说明、人工复核和图分片索引，缺件报告不完整。"""
import json
import os
import tarfile
import tempfile
from unittest.mock import patch

from django.test import TestCase
from django.utils import timezone

from core import import_export
from core.graph import graph_pipeline, workspace
from core.graph.graph_io import AstGraphIO
from web.index.models import (Project, ScanTask, ScanResultTask, ResultAnalysis,
                              TaintChain, md5)


class ProjectArchiveTests(TestCase):
    def build_project(self, workspace_root, project_name='归档项目', seed=1):
        project = Project.objects.create(
            project_name=project_name, project_hash=md5('source:' + project_name),
            project_identity='path:source/' + project_name, identity_status='verified')
        task = ScanTask.objects.create(
            project_id=project.id, task_name=project_name, target_path='target',
            source_type='path', is_finished=1, exit_code=0)
        result = ScanResultTask.objects.create(
            scan_project_id=project.id, scan_task_id=task.id,
            cvi_id='1000', language='php', vulfile_path='普通.php:7',
            source_code='echo $x;', result_type='多条说明（并列）',
            is_unconfirm=True, is_active=True, verification_status='fp',
            verified_by='人工', verified_at=timezone.now(), verification_notes='人工确认',
            ai_verdict='tp', ai_reasoning='既有判断', linked_cve='CVE-2026-1')
        ResultAnalysis.objects.create(result=result, task_id=task.id,
                                      analysis='乙说明', is_unconfirm=True)
        ResultAnalysis.objects.create(result=result, task_id=task.id,
                                      analysis='甲说明', is_unconfirm=False)
        TaintChain.objects.create(scan_task=task.id, vul_result=result.id,
                                  chain_index=0, step_order=0, node_label='source',
                                  node_name='输入', file_path='普通.php', lineno=1)
        TaintChain.objects.create(scan_task=task.id, vul_result=result.id,
                                  chain_index=0, step_order=1, node_label='sink',
                                  node_name='输出', file_path='普通.php', lineno=7)
        sample = os.path.join(workspace_root, 'sample.php')
        os.makedirs(os.path.dirname(sample), exist_ok=True)
        with open(sample, 'w', encoding='utf-8') as stream:
            stream.write('<?php echo $x;')
        files = [('.php', {'list': [sample]})]
        digest = graph_pipeline.scan_input_digest(os.path.dirname(sample), files)
        with patch.object(workspace, 'WORKSPACE_ROOT', workspace_root):
            graph = graph_pipeline.build_ast_graph(files=files, language=['php'])
            graph_pipeline.save_scan_graph(graph, task.id, os.path.dirname(sample),
                                           ['php'], digest, 1)
        return project, task, result

    def test_roundtrip_restores_analyses_labels_and_graph(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as root:
            src_workspace = os.path.join(root, 'src_workspace')
            dst_workspace = os.path.join(root, 'dst_workspace')
            os.makedirs(src_workspace)
            os.makedirs(dst_workspace)
            project, task, result = self.build_project(src_workspace)
            with patch.object(import_export, 'WORKSPACE_ROOT', src_workspace):
                archive = import_export.export_project(project.id, output_dir=root)
            with tarfile.open(archive, 'r:gz') as tar:
                names = tar.getnames()
            self.assertIn('db/analyses.json', names)
            scan_names = sorted(n for n in names if n.startswith('workspace/{}/'.format(task.id)))
            self.assertIn('workspace/{}/graphs.sqlite3'.format(task.id), scan_names)
            self.assertTrue(any('/graph.pkz' in n for n in scan_names))
            self.assertTrue(any('/meta.json' in n for n in scan_names))

            with patch.object(import_export, 'WORKSPACE_ROOT', dst_workspace):
                report = import_export.import_project(archive)
            self.assertTrue(report['complete'], report)
            self.assertFalse(report['incomplete'])
            self.assertEqual(report['results_imported'], 1)
            self.assertEqual(report['analyses_imported'], 2)
            new_id = report['new_project_id']
            self.assertNotEqual(new_id, project.id)
            moved = ScanResultTask.objects.get(scan_project_id=new_id)
            self.assertEqual((moved.result_type, moved.verification_status,
                              moved.verified_by, moved.verification_notes,
                              moved.ai_verdict, moved.ai_reasoning, moved.linked_cve,
                              moved.is_unconfirm),
                             ('多条说明（并列）', 'fp', '人工', '人工确认',
                              'tp', '既有判断', 'CVE-2026-1', True))
            analyses = list(ResultAnalysis.objects.filter(result=moved).order_by('id')
                            .values_list('analysis', 'is_unconfirm'))
            self.assertEqual(analyses, [('乙说明', True), ('甲说明', False)])
            self.assertEqual(TaintChain.objects.filter(vul_result=moved.id).count(), 2)
            new_task = ScanTask.objects.get(project_id=new_id)
            new_scan_dir = os.path.join(dst_workspace, str(new_task.id))
            copied = []
            for dirpath, _dirs, files in os.walk(new_scan_dir):
                for name in files:
                    copied.append(os.path.relpath(os.path.join(dirpath, name),
                                                  new_scan_dir).replace(os.sep, '/'))
            self.assertIn('graphs.sqlite3', copied)
            self.assertTrue(any(name.startswith('part-') and name.endswith('/graph.pkz')
                                for name in copied))
            self.assertIsNotNone(AstGraphIO(new_scan_dir).load())
            self.assertTrue(report['graph_readable'][str(new_task.id)])
            self.assertEqual(Project.objects.get(pk=new_id).project_identity,
                             'path:source/归档项目')

    def test_missing_part_file_reports_incomplete(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as root:
            src_workspace = os.path.join(root, 'src_workspace')
            dst_workspace = os.path.join(root, 'dst_workspace')
            os.makedirs(src_workspace)
            os.makedirs(dst_workspace)
            project, task, result = self.build_project(src_workspace, '缺件项目', 2)
            with patch.object(import_export, 'WORKSPACE_ROOT', src_workspace):
                archive = import_export.export_project(project.id, output_dir=root)
            broken = os.path.join(root, 'broken.tar.gz')
            with tarfile.open(archive, 'r:gz') as src, tarfile.open(broken, 'w:gz') as dst:
                for member in src.getmembers():
                    if member.name.endswith('/graph.pkz'):
                        continue
                    dst.addfile(member, src.extractfile(member))
            with patch.object(import_export, 'WORKSPACE_ROOT', dst_workspace):
                report = import_export.import_project(broken)
            self.assertFalse(report['complete'], report)
            self.assertTrue(report['incomplete'])
            self.assertTrue(report['missing_files'])
            self.assertTrue(report['graph_unreadable'])
            self.assertFalse(report['graph_readable'][str(ScanTask.objects.get(
                project_id=report['new_project_id']).id)])
