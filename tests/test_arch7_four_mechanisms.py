import io
import json
import os
import shutil
import tarfile
from tempfile import TemporaryDirectory
from unittest.mock import patch

from django.db import connection
from django.test import RequestFactory, TestCase
from django.test.utils import CaptureQueriesContext

from Kunlun_M.const import VulnerabilityResult
from core import import_export as ie
from web.dashboard.controller.tasks import TaskListView
from web.index import models as m
from web.index import task_lifecycle as life
from web.index.models import (Project, ProjectVendors, ScanResultTask,
                              ScanTask, TaskVendorSnapshot,
                              set_execution_attempt, clear_execution_attempt,
                              set_active_execution_task,
                              reset_active_execution_task,
                              update_and_new_project_vendor)
from web.result_chains import ChainWriter
from web.result_occurrences import persist_results
from web.task_results import task_rows


class FourMechanismTests(TestCase):
    def make_task(self, name, state=2, project=None):
        return ScanTask.objects.create(
            project_id=(project.pk if project else 0), task_name=name,
            target_path=name, parameter_config='[]', is_finished=state)

    def test_historical_missing_project_list_queries_and_export_scope(self):
        with m.transaction.atomic():
            first_task = ScanTask.objects.create(
                task_name='归属', target_path='归属', parameter_config='[]',
                is_finished=1)
            project = Project.objects.get(pk=first_task.project_id)
            tasks = [first_task]
            for i in range(49):
                task = ScanTask.objects.create(
                    project_id=project.pk, task_name='归属',
                    target_path='归属', parameter_config='[]', is_finished=1)
                tasks.append(task)
            ScanTask.objects.filter(
                pk__in=[t.pk for t in tasks]).update(project_id=0)
            with CaptureQueriesContext(connection) as queries:
                rows = TaskListView.as_view()(
                    RequestFactory().get('/')).context_data['tasks']
                self.assertEqual(len(rows), 50)
            self.assertLessEqual(len(queries.captured_queries), 15)
            self.assertLessEqual(sum(
                'FROM "index_project"' in q['sql']
                for q in queries.captured_queries), 2)
            m.transaction.set_rollback(True)
        ScopedTask = ScanTask.objects.create(
            task_name='范围', target_path='范围',
            parameter_config='[]', is_finished=2, execution_attempt='src')
        scope_project_id = ScopedTask.project_id
        row = VulnerabilityResult.from_match(
            ('book.txt', 1, '书名'), '9000', 'php')
        row.analysis = '范围说明'
        row.chain = [('note', '标题', 'book.txt', 1)]
        set_execution_attempt(ScopedTask.pk, 'src')
        persist_results(ScopedTask.pk, 'demo', [row],
                        ChainWriter(ScopedTask.pk, None))
        clear_execution_attempt(ScopedTask.pk, 'src')
        self.assertTrue(life.settle_success(ScopedTask.pk, 'src').ok)
        ScanTask.objects.filter(pk=ScopedTask.pk).update(project_id=0)
        self.assertEqual(len(task_rows(ScopedTask)), 1)
        with TemporaryDirectory() as td:
            ws = os.path.join(td, 'ws')
            os.makedirs(ws)
            with patch.object(ie, 'WORKSPACE_ROOT', ws):
                with CaptureQueriesContext(connection) as export_queries:
                    archive = ie.export_project(
                        scope_project_id, output_dir=td)
                export_sql = [q['sql'] for q in export_queries.captured_queries]
                self.assertFalse(any('journal_mode' in sql.lower()
                                     for sql in export_sql))
                self.assertFalse(any(
                    sql.lstrip().upper().startswith(('UPDATE', 'INSERT', 'DELETE'))
                    for sql in export_sql))
                with tarfile.open(archive, 'r:gz') as tar:
                    manifest = json.load(tar.extractfile('manifest.json'))
                    self.assertEqual(
                        (manifest['scan_count'], manifest['result_count'],
                         manifest['taint_chain_rows']), (1, 1, 1))
                report = ie.import_project(archive, force=False)
                self.assertTrue(report['complete'])
                self.assertEqual(ScanResultTask.objects.filter(
                    scan_project_id=report['new_project_id']).count(), 1)

    def test_source_state_roundtrip_and_partial_vendor_snapshot_expected(self):
        with TemporaryDirectory() as td:
            ws = os.path.join(td, 'ws')
            os.makedirs(ws)
            with patch.object(ie, 'WORKSPACE_ROOT', ws):
                with m.transaction.atomic():
                    project = Project.objects.create(
                        project_name='中转', project_hash='transfer')
                    task = ScanTask.objects.create(
                        project_id=project.pk, task_name='中转',
                        target_path='transfer', parameter_config='[]',
                        is_finished=2, archived_state=2, error_message='未完成')
                    provision = ie.export_project(project.pk, output_dir=td)
                    with tarfile.open(provision, 'r:gz') as tar:
                        tasks_data = json.load(
                            tar.extractfile('db/scantasks.json'))
                        self.assertEqual(tasks_data[0]['is_finished'], 2)
                    m.transaction.set_rollback(True)
                with m.transaction.atomic():
                    p2 = Project.objects.create(
                        project_name='组件', project_hash='vendor-expected')
                    t2 = ScanTask.objects.create(
                        project_id=p2.pk, task_name='组件',
                        target_path='vendor-expected', parameter_config='[]',
                        is_finished=2)
                    token = 'src'
                    ScanTask.objects.filter(pk=t2.pk).update(
                        execution_attempt=token)
                    set_execution_attempt(t2.pk, token)
                    ctx = set_active_execution_task(t2.pk)
                    try:
                        update_and_new_project_vendor(
                            p2.pk, '书库', '1', 'txt', '目录')
                        update_and_new_project_vendor(
                            p2.pk, '封面', '1', 'txt', '目录')
                    finally:
                        reset_active_execution_task(ctx)
                        clear_execution_attempt(t2.pk, token)
                    self.assertTrue(life.settle_success(t2.pk, token).ok)
                    full = ie.export_project(p2.pk, output_dir=td)
                    copy = os.path.join(td, 'full.tar.gz')
                    shutil.copyfile(full, copy)
                    m.transaction.set_rollback(True)
                short = os.path.join(td, 'short.tar.gz')
                with tarfile.open(copy, 'r:gz') as src, \
                        tarfile.open(short, 'w:gz') as dst:
                    for entry in src:
                        if entry.name != 'db/task_vendor_snapshots.json':
                            dst.addfile(entry, src.extractfile(entry)
                                        if entry.isfile() else None)
                            continue
                        rows = json.load(src.extractfile(entry))[:1]
                        raw = json.dumps(rows).encode('utf8')
                        entry.size = len(raw)
                        dst.addfile(entry, io.BytesIO(raw))
                report = ie.import_project(short, force=False)
                self.assertFalse(report['complete'])
                imported = ScanTask.objects.get(
                    project_id=report['new_project_id'])
                self.assertEqual(imported.vendor_snapshot_expected, 2)
                self.assertIsNot(imported.vendor_snapshot_valid, True)
                repack = ie.export_project(
                    imported.project_id, output_dir=td)
                with tarfile.open(repack, 'r:gz') as tar:
                    manifest = json.load(tar.extractfile('manifest.json'))
                    self.assertEqual(
                        list(manifest['vendor_snapshot_counts'].values()), [2])

    def test_partial_save_does_not_settle_or_publish_or_drop_metadata(self):
        project = Project.objects.create(project_name='保存', project_hash='save')
        task = ScanTask.objects.create(
            project_id=project.pk, task_name='保存', target_path='book.txt',
            parameter_config='[]', is_finished=2, execution_attempt='exec')
        set_execution_attempt(task.pk, 'exec')
        row = VulnerabilityResult.from_match(
            ('book.txt', 1, '书名'), '9000', 'php')
        row.analysis = '保存说明'
        row.chain = []
        persist_results(task.pk, 'demo', [row], ChainWriter(task.pk, None))
        clear_execution_attempt(task.pk, 'exec')
        task.task_name = '改名'
        task.is_finished = 1
        task.save(update_fields=['task_name'])
        task.refresh_from_db()
        self.assertEqual((task.is_finished, task.task_name), (2, '改名'))
        self.assertEqual(ScanResultTask.objects.filter(
            scan_task_id=task.pk).count(), 0)
        task.task_name = '不应写入'
        task.save(update_fields=[])
        task.refresh_from_db()
        self.assertEqual(task.task_name, '改名')
        task.task_name = '改名'
        task.is_finished = 1
        task.save(update_fields=['is_finished'])
        task.refresh_from_db()
        self.assertEqual((task.is_finished, task.task_name), (1, '改名'))
        self.assertEqual(ScanResultTask.objects.filter(
            scan_task_id=task.pk).count(), 1)
