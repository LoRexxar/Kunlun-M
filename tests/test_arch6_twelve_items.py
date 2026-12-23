import json
import os
import shutil
import tarfile
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

from django.db import connection, transaction
from django.db.migrations.executor import MigrationExecutor
from django.test import RequestFactory, TestCase, TransactionTestCase
from django.test.utils import CaptureQueriesContext
from django.utils import timezone

from Kunlun_M.const import VulnerabilityResult
from core import import_export as ie
from web.api.views import TaskResultApiView, TaskVendorsApiView
from web.dashboard.controller.tasks import TaskListView
from web.index import models as m
from web.index import task_lifecycle as life
from web.index.models import (ImportTaskMap, Project, ProjectVendors,
                              ScanResultTask, ScanSlot, ScanTask,
                              TaskVendorSnapshot,
                              check_update_or_new_scanresult,
                              set_active_execution_task,
                              reset_active_execution_task,
                              set_execution_attempt, clear_execution_attempt,
                              update_and_new_project_vendor)
from web.result_chains import ChainWriter
from web.result_occurrences import persist_results
from web.task_results import task_rows
from utils import export


class ReadOnlyAndQueryTests(TestCase):
    def test_read_paths_have_no_writes_and_list_queries_are_bounded(self):
        from tests.test_result_analysis import TaskAnalysisTests
        helper = TaskAnalysisTests()
        helper.factory = RequestFactory()
        task = ScanTask.objects.create(
            task_name='历史同名', target_path='历史同名', parameter_config='[]',
            is_finished=1)
        result = check_update_or_new_scanresult(
            task.pk, '9000', 'php', 'book.txt:1', '正文', '原有说明')
        ScanTask.objects.filter(pk=task.pk).update(project_id=0, target_path='')
        task.refresh_from_db()
        Project.objects.create(
            project_name='历史同名', project_hash=m.md5('name:历史同名'),
            project_identity='name:历史同名', identity_status='verified')
        self.assertEqual(m.get_scantask_project_id_readonly(task), 0)
        self.assertEqual(m.get_scantask_project_id_readonly(task.pk), 0)
        before = (Project.objects.count(), ScanTask.objects.get(pk=task.pk).project_id,
                  len(task_rows(task)))
        for reader in (
                lambda: TaskListView.as_view()(
                    RequestFactory().get('/')).context_data['tasks'],
                lambda: helper.page(task),
                lambda: helper.api(task, TaskVendorsApiView),
                lambda: helper.api(task)):
            with CaptureQueriesContext(connection) as queries:
                reader()
            writes = [q['sql'] for q in queries.captured_queries
                      if q['sql'].split() and q['sql'].split()[0] in (
                          'UPDATE', 'DELETE', 'INSERT')]
            self.assertEqual(writes, [])
        after = (Project.objects.count(), ScanTask.objects.get(pk=task.pk).project_id,
                 len(task_rows(task)))
        self.assertEqual(before, after)
        self.assertTrue(result.is_active)

        project = Project.objects.create(project_name='批量项目',
                                         project_hash='bulk' * 8)
        tasks = [ScanTask.objects.create(
            project_id=project.pk, task_name='批量%d' % i,
            target_path='bulk', parameter_config='[]', is_finished=1)
            for i in range(50)]
        counts = {}
        for size in (1, 10, 50):
            with CaptureQueriesContext(connection) as queries:
                listing = TaskListView.as_view()(
                    RequestFactory().get('/')).context_data['tasks']
                self.assertTrue(listing)
            counts[size] = (len(queries.captured_queries), sum(
                'FROM "index_project"' in q['sql']
                for q in queries.captured_queries))
        self.assertLessEqual(counts[50][0], 15)
        self.assertEqual(counts[50][1], 1)


class ArchiveAndHistoryTests(TestCase):
    def make_source(self, root, version='1'):
        project = Project.objects.create(
            project_name='归档测试', project_hash='archive-rule')
        task = ScanTask.objects.create(
            project_id=project.pk, task_name='源', target_path='book.txt',
            parameter_config='[]', is_finished=2, execution_attempt='src')
        token = 'src'
        row = VulnerabilityResult.from_match(
            ('book.txt', 1, '书名'), '9000', 'php')
        row.analysis = '源说明'
        row.chain = [('note', '标题', 'book.txt', 1)]
        m.set_execution_attempt(task.pk, token)
        persist_results(task.pk, 'demo', [row], ChainWriter(task.pk, None))
        m.clear_execution_attempt(task.pk, token)
        self.assertTrue(life.settle_success(task.pk, token).ok)
        update_and_new_project_vendor(
            project.pk, 'book', version, 'txt', 'lib')
        return project, task

    def test_export_snapshot_reads_inside_atomic_and_missing_sections_fail(self):
        with TemporaryDirectory() as td:
            ws = os.path.join(td, 'ws')
            os.makedirs(ws)
            with patch.object(ie, 'WORKSPACE_ROOT', ws):
                project, task = self.make_source(td)
                observed = []

                def watch(execute, sql, params, many, context):
                    if ('index_resultanalysis' in sql.lower()
                            and sql.lstrip().upper().startswith('SELECT')):
                        observed.append(connection.in_atomic_block)
                    return execute(sql, params, many, context)

                with connection.execute_wrapper(watch):
                    archive = ie.export_project(project.pk, output_dir=td)
                self.assertTrue(observed and all(observed))
                for member, section in (
                        ('db/vendors.json', 'vendors'),
                        ('db/taint_chains.json', 'taint_chains')):
                    broken = os.path.join(td, section + '.tar.gz')
                    with tarfile.open(archive, 'r:gz') as src, \
                            tarfile.open(broken, 'w:gz') as dst:
                        for entry in src:
                            if entry.name == member:
                                continue
                            dst.addfile(entry, src.extractfile(entry)
                                        if entry.isfile() else None)
                    report = ie.import_project(broken, force=False)
                    self.assertFalse(report['complete'], section)
                    self.assertIn(section, report['missing_sections'])

    def test_historical_vendor_snapshot_and_old_identity_preserved(self):
        project = Project.objects.create(project_name='组件历史',
                                         project_hash='vendor-history')
        versions = []
        ids = []
        for version in ('1', '2'):
            task = ScanTask.objects.create(
                project_id=project.pk, task_name='任务' + version,
                target_path='vendor', parameter_config='[]',
                is_finished=2)
            token = 'exec-' + version
            ScanTask.objects.filter(pk=task.pk).update(execution_attempt=token)
            set_execution_attempt(task.pk, token)
            ctx = set_active_execution_task(task.pk)
            try:
                update_and_new_project_vendor(
                    project.pk, 'book', version, 'txt', 'lib')
            finally:
                reset_active_execution_task(ctx)
                clear_execution_attempt(task.pk, token)
            self.assertTrue(life.settle_success(task.pk, token).ok)
            ids.append(task.pk)
            req = RequestFactory().get('/?apitoken=local-test')
            req.user = SimpleNamespace(is_authenticated=True)
            with patch('web.index.controller.API_TOKEN', 'local-test'):
                payload = TaskVendorsApiView.get(req, task.pk)
            versions.append([(x['version'], x['published_task_id'])
                             for x in json.loads(payload.content)['message']])
        self.assertEqual(versions, [[('1', ids[0])], [('2', ids[1])]])
        req = RequestFactory().get('/?apitoken=local-test')
        req.user = SimpleNamespace(is_authenticated=True)
        with patch('web.index.controller.API_TOKEN', 'local-test'):
            old_payload = json.loads(
                TaskVendorsApiView.get(req, ids[0]).content)
        self.assertEqual([(x['version'], x['published_task_id'])
                          for x in old_payload['message']],
                         [('1', ids[0])])
        self.assertEqual(ProjectVendors.objects.get(project_id=project.pk).version, '2')
        ScanTask.objects.filter(pk=ids[0]).update(source_run_id='')
        legacy = ScanTask.objects.get(pk=ids[0])
        legacy.task_name = '改名'
        legacy.save()
        legacy.save(update_fields=['task_name'])
        legacy.refresh_from_db()
        self.assertEqual(legacy.source_run_id, '')

    def test_claim_time_object_and_failure_cleanup(self):
        task = ScanTask.objects.create(
            task_name='标记', target_path='标记', parameter_config='[]',
            options_json=json.dumps({'language': 'php'}), is_finished=3)
        grant = life.claim_task(task.pk, max_concurrency=1)
        self.assertTrue(grant.ok)
        task.refresh_from_db()
        result = life.settle_failure(
            task.pk, '', claim=task.started_at, error_message='未开工')
        self.assertTrue(result.ok)
        self.assertEqual(ScanSlot.objects.filter(task_id=task.pk).count(), 0)
        self.assertEqual(ScanTask.objects.get(pk=task.pk).is_finished, 0)

    def test_vendor_snapshot_missing_or_duplicate_rows_are_incomplete(self):
        with TemporaryDirectory() as td:
            ws = os.path.join(td, 'ws')
            os.makedirs(ws)
            with patch.object(ie, 'WORKSPACE_ROOT', ws):
                with transaction.atomic():
                    project = Project.objects.create(
                        project_name='组件缺证', project_hash='vendor-gap')
                    for version in ('1', '2'):
                        task = ScanTask.objects.create(
                            project_id=project.pk, task_name='组件' + version,
                            target_path='vendor-gap', parameter_config='[]',
                            is_finished=2)
                        token = 'exec-' + version
                        ScanTask.objects.filter(pk=task.pk).update(
                            execution_attempt=token)
                        set_execution_attempt(task.pk, token)
                        ctx = set_active_execution_task(task.pk)
                        try:
                            update_and_new_project_vendor(
                                project.pk, 'book', version, 'txt', 'lib')
                        finally:
                            reset_active_execution_task(ctx)
                            clear_execution_attempt(task.pk, token)
                        self.assertTrue(life.settle_success(task.pk, token).ok)
                    source = ie.export_project(project.pk, output_dir=td)
                    transaction.set_rollback(True)
                missing = os.path.join(td, 'missing.tar.gz')
                with tarfile.open(source, 'r:gz') as src, \
                        tarfile.open(missing, 'w:gz') as dst:
                    for entry in src:
                        if entry.name == 'db/task_vendor_snapshots.json':
                            continue
                        dst.addfile(entry, src.extractfile(entry)
                                    if entry.isfile() else None)
                report = ie.import_project(missing, force=False)
                self.assertFalse(report['complete'])
                tasks = list(ScanTask.objects.filter(
                    project_id=report['new_project_id']))
                self.assertEqual(len(tasks), 2)
                for task in tasks:
                    request = RequestFactory().get('/?apitoken=local-test')
                    request.user = SimpleNamespace(is_authenticated=True)
                    with patch('web.index.controller.API_TOKEN', 'local-test'):
                        payload = json.loads(TaskVendorsApiView.get(
                            request, task.pk).content)
                    self.assertNotEqual(payload['history_status'], 'empty')
                duplicate = os.path.join(td, 'duplicate.tar.gz')
                with tarfile.open(source, 'r:gz') as src, \
                        tarfile.open(duplicate, 'w:gz') as dst:
                    for entry in src:
                        if entry.name == 'db/task_vendor_snapshots.json':
                            rows = json.load(src.extractfile(entry))
                            rows[1] = rows[0].copy()
                            raw = json.dumps(rows).encode('utf8')
                            entry.size = len(raw)
                            import io
                            dst.addfile(entry, io.BytesIO(raw))
                            continue
                        dst.addfile(entry, src.extractfile(entry)
                                    if entry.isfile() else None)
                report = ie.import_project(duplicate, force=False)
                self.assertFalse(report['complete'])


class UpgradeRegressionTests(TransactionTestCase):
    def test_0035_upgrade_keeps_old_rows_and_new_tables(self):
        old = [('index', '0035_archive_import_integrity')]
        executor = MigrationExecutor(connection)
        latest = executor.loader.graph.leaf_nodes()
        executor.migrate(old)
        try:
            apps = executor.loader.project_state(old).apps
            project = apps.get_model('index', 'Project').objects.create(
                project_name='旧库', project_hash='legacy' * 4)
            task = apps.get_model('index', 'ScanTask').objects.create(
                project_id=project.pk, task_name='旧任务',
                target_path='旧', parameter_config='[]', is_finished=1)
        finally:
            MigrationExecutor(connection).migrate(latest)
        task_row = ScanTask.objects.get(pk=task.pk)
        self.assertEqual((task_row.task_name, task_row.source_run_id), ('旧任务', ''))
        self.assertTrue(ImportTaskMap._meta.db_table in connection.introspection.table_names())
        self.assertTrue(TaskVendorSnapshot._meta.db_table in connection.introspection.table_names())
        self.assertEqual(MigrationExecutor(connection).migration_plan(latest), [])
