from datetime import datetime, timedelta, timezone as utc_zone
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
        self._check_vendor(same=False)

    def test_same_time_vendor(self):
        self._check_vendor(same=True)

    def _check_vendor(self, same):
        start = datetime(2026, 1, 10, tzinfo=utc_zone.utc)
        clock = patch.object(ScanTask._meta.get_field('created_at'), 'get_default', return_value=start)
        clock.start()
        self.addCleanup(clock.stop)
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
        if same:
            current = ProjectVendors.objects.get(project_id=project.pk)
            self.assertEqual((current.version, current.published_task_id), ('1', ids[0]))
            return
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

    def test_terminal_conflict_keeps_local_state_and_skips_source_results(self):
        with TemporaryDirectory() as td:
            ws = os.path.join(td, 'ws')
            os.makedirs(ws)
            with patch.object(ie, 'WORKSPACE_ROOT', ws):
                with transaction.atomic():
                    project = Project.objects.create(
                        project_name='终态冲突', project_hash='terminal-gap')
                    task = ScanTask.objects.create(
                        project_id=project.pk, task_name='同源',
                        target_path='book.txt', parameter_config='[]',
                        is_finished=2)
                    with transaction.atomic():
                        ScanTask.objects.filter(pk=task.pk).update(
                            execution_attempt='fail-run')
                        self.assertTrue(life.settle_failure(
                            task.pk, 'fail-run', state=0, exit_code=12,
                            error_message='F').ok)
                        failure_raw = ie.export_project(
                            project.pk, output_dir=td)
                        failure_archive = os.path.join(td, 'failure.tar.gz')
                        shutil.copyfile(failure_raw, failure_archive)
                        transaction.set_rollback(True)
                    with transaction.atomic():
                        token = 'success-run'
                        ScanTask.objects.filter(pk=task.pk).update(
                            execution_attempt=token)
                        row = VulnerabilityResult.from_match(
                            ('book.txt', 1, '书名'), '9000', 'php')
                        row.analysis = '成功结果'
                        row.chain = []
                        set_execution_attempt(task.pk, token)
                        persist_results(
                            task.pk, 'demo', [row], ChainWriter(task.pk, None))
                        clear_execution_attempt(task.pk, token)
                        self.assertTrue(life.settle_success(
                            task.pk, token).ok)
                        success_raw = ie.export_project(
                            project.pk, output_dir=td)
                        success_archive = os.path.join(td, 'success.tar.gz')
                        shutil.copyfile(success_raw, success_archive)
                        transaction.set_rollback(True)
                    transaction.set_rollback(True)
                report = ie.import_project(failure_archive, force=True)
                pid = report['new_project_id']
                report2 = ie.import_project(success_archive, force=True)
                self.assertEqual(report2['new_project_id'], pid)
                self.assertFalse(report2['complete'])
                local = ScanTask.objects.get(project_id=pid)
                self.assertEqual((local.is_finished, local.archived_state,
                                  local.exit_code, local.error_message),
                                 (0, 0, 12, 'F'))
                self.assertEqual(task_rows(local), [])
                self.assertTrue(report2['missing_evidence'])

    def test_archive_explicit_undo_does_not_enter_local_effective_stream(self):
        with TemporaryDirectory() as td:
            ws = os.path.join(td, 'ws')
            os.makedirs(ws)
            with patch.object(ie, 'WORKSPACE_ROOT', ws):
                with transaction.atomic():
                    source_project = Project.objects.create(
                        project_name='撤销', project_hash='undo-local')
                    source_task = ScanTask.objects.create(
                        project_id=source_project.pk, task_name='源',
                        target_path='book.txt', parameter_config='[]',
                        is_finished=2, execution_attempt='src')
                    row = VulnerabilityResult.from_match(
                        ('book.txt', 1, '书名'), '9000', 'php')
                    row.analysis = '源文'
                    row.chain = []
                    set_execution_attempt(source_task.pk, 'src')
                    persist_results(source_task.pk, 'demo', [row],
                                    ChainWriter(source_task.pk, None))
                    clear_execution_attempt(source_task.pk, 'src')
                    self.assertTrue(life.settle_success(
                        source_task.pk, 'src').ok)
                    source_result = ScanResultTask.objects.get(
                        scan_task_id=source_task.pk)
                    m.VerdictEvent.objects.create(
                        vul_id=source_result.pk, old_status='',
                        new_status='tp', source='human', actor='甲')
                    m.VerdictEvent.objects.create(
                        vul_id=source_result.pk, old_status='tp',
                        new_status='', source='undo', actor='甲')
                    archive = ie.export_project(source_project.pk, output_dir=td)
                    transaction.set_rollback(True)
                local_project = Project.objects.create(
                    project_name='撤销', project_hash='undo-local')
                local_task = ScanTask.objects.create(
                    project_id=local_project.pk, task_name='本地',
                    target_path='book.txt', parameter_config='[]',
                    is_finished=2, execution_attempt='loc')
                row = VulnerabilityResult.from_match(
                    ('book.txt', 1, '书名'), '9000', 'php')
                row.analysis = '源文'
                row.chain = []
                set_execution_attempt(local_task.pk, 'loc')
                persist_results(local_task.pk, 'demo', [row],
                                ChainWriter(local_task.pk, None))
                clear_execution_attempt(local_task.pk, 'loc')
                self.assertTrue(life.settle_success(local_task.pk, 'loc').ok)
                local_result = ScanResultTask.objects.get(
                    scan_task_id=local_task.pk)
                ScanResultTask.objects.filter(pk=local_result.pk).update(
                    verification_status='tp', verified_by='乙')
                m.VerdictEvent.objects.create(
                    vul_id=local_result.pk, old_status='',
                    new_status='tp', source='human', actor='乙')
                report = ie.import_project(archive, force=True)
                self.assertFalse(report['complete'])
                self.assertTrue(report['missing_evidence'])
                local_result.refresh_from_db()
                self.assertEqual(local_result.verification_status, 'tp')
                self.assertEqual(list(m.VerdictEvent.objects.filter(
                    vul_id=local_result.pk).order_by('pk')
                    .values_list('new_status', flat=True)), ['tp'])
                ie.import_project(archive, force=True)
                self.assertEqual(list(m.VerdictEvent.objects.filter(
                    vul_id=local_result.pk).values_list('new_status',
                                                        flat=True)), ['tp'])

    def test_duplicate_primary_keys_in_vendor_and_chain_sections_are_incomplete(self):
        with TemporaryDirectory() as td:
            ws = os.path.join(td, 'ws')
            os.makedirs(ws)
            with patch.object(ie, 'WORKSPACE_ROOT', ws):
                with transaction.atomic():
                    project = Project.objects.create(
                        project_name='重复主键', project_hash='dup-pk')
                    task = ScanTask.objects.create(
                        project_id=project.pk, task_name='重复主键',
                        target_path='book.txt', parameter_config='[]',
                        is_finished=2, execution_attempt='src')
                    rows = []
                    for line in (1, 2):
                        item = VulnerabilityResult.from_match(
                            ('book.txt', line, '书名'), '9000', 'php')
                        item.analysis = '说明%d' % line
                        item.chain = [('note', '标题', 'book.txt', line)]
                        rows.append(item)
                    set_execution_attempt(task.pk, 'src')
                    persist_results(task.pk, 'demo', rows,
                                    ChainWriter(task.pk, None))
                    clear_execution_attempt(task.pk, 'src')
                    self.assertTrue(life.settle_success(task.pk, 'src').ok)
                    update_and_new_project_vendor(
                        project.pk, '甲', '1', 'txt', '出版')
                    update_and_new_project_vendor(
                        project.pk, '乙', '1', 'txt', '出版')
                    archive = ie.export_project(project.pk, output_dir=td)
                    transaction.set_rollback(True)
                for section in ('vendors', 'taint_chains'):
                    member = 'db/%s.json' % section
                    broken = os.path.join(td, section + '.tar.gz')
                    with tarfile.open(archive, 'r:gz') as src, \
                            tarfile.open(broken, 'w:gz') as dst:
                        for entry in src:
                            if entry.name != member:
                                dst.addfile(entry, src.extractfile(entry)
                                            if entry.isfile() else None)
                                continue
                            data = json.load(src.extractfile(entry))
                            data[-1] = data[0].copy()
                            raw = json.dumps(data).encode('utf8')
                            entry.size = len(raw)
                            import io
                            dst.addfile(entry, io.BytesIO(raw))
                    report = ie.import_project(broken, force=False)
                    self.assertFalse(report['complete'], section)
                    self.assertTrue(report['missing_evidence'], section)

    def test_single_task_two_vendors_snapshot_unique_and_partial_api(self):
        with TemporaryDirectory() as td:
            ws = os.path.join(td, 'ws')
            os.makedirs(ws)

            def build(project_hash):
                with patch.object(ie, 'WORKSPACE_ROOT', ws):
                    with transaction.atomic():
                        project = Project.objects.create(
                            project_name='多组件', project_hash=project_hash)
                        task = ScanTask.objects.create(
                            project_id=project.pk, task_name='多组件任务',
                            target_path='multi-vendor', parameter_config='[]',
                            is_finished=2)
                        token = 'exec-multi'
                        ScanTask.objects.filter(pk=task.pk).update(
                            execution_attempt=token)
                        set_execution_attempt(task.pk, token)
                        ctx = set_active_execution_task(task.pk)
                        try:
                            update_and_new_project_vendor(
                                project.pk, '书库', '1', 'txt', '目录')
                            update_and_new_project_vendor(
                                project.pk, '封面', '1', 'txt', '目录')
                        finally:
                            reset_active_execution_task(ctx)
                            clear_execution_attempt(task.pk, token)
                        self.assertTrue(life.settle_success(task.pk, token).ok)
                        raw = ie.export_project(project.pk, output_dir=td)
                        copy_path = os.path.join(td, project_hash + '.tar.gz')
                        shutil.copyfile(raw, copy_path)
                        transaction.set_rollback(True)
                return copy_path

            def tamper(archive, mode, name):
                out = os.path.join(td, name + '.tar.gz')
                member = 'db/task_vendor_snapshots.json'
                with tarfile.open(archive, 'r:gz') as src, \
                        tarfile.open(out, 'w:gz') as dst:
                    for entry in src:
                        if entry.name != member:
                            dst.addfile(entry, src.extractfile(entry)
                                        if entry.isfile() else None)
                            continue
                        rows = json.load(src.extractfile(entry))
                        if mode == 'duplicate':
                            rows[1] = rows[0].copy()
                        else:
                            rows = rows[:1]
                        data = json.dumps(rows).encode('utf8')
                        entry.size = len(data)
                        import io
                        dst.addfile(entry, io.BytesIO(data))
                return out

            def api_state(task):
                request = RequestFactory().get('/?apitoken=local-test')
                request.user = SimpleNamespace(is_authenticated=True)
                with patch('web.index.controller.API_TOKEN', 'local-test'):
                    payload = json.loads(TaskVendorsApiView.get(
                        request, task.pk).content)
                return payload['history_status'], len(payload['message'])

            for mode, hash_name in (
                    ('duplicate', 'multi-dup'), ('short', 'multi-short')):
                archive = build(hash_name)
                broken = tamper(archive, mode, hash_name + '-broken')
                report = ie.import_project(broken, force=False)
                self.assertFalse(report['complete'], mode)
                task = ScanTask.objects.get(project_id=report['new_project_id'])
                self.assertIsNot(task.vendor_snapshot_valid, True)
                status, count = api_state(task)
                self.assertEqual((status, count), ('partial', 1), mode)

            full = build('multi-full')
            short = tamper(full, 'short', 'multi-full-short')
            report = ie.import_project(full, force=True)
            pid = report['new_project_id']
            self.assertTrue(report['complete'])
            task = ScanTask.objects.get(project_id=pid)
            self.assertEqual(api_state(task), ('available', 2))
            report2 = ie.import_project(short, force=True)
            self.assertEqual(report2['new_project_id'], pid)
            self.assertFalse(report2['complete'])
            task.refresh_from_db()
            self.assertIs(task.vendor_snapshot_valid, True)
            self.assertEqual(api_state(task), ('available', 2))
            self.assertEqual(TaskVendorSnapshot.objects.filter(
                task_id=task.pk).count(), 2)

    def test_analysis_primary_key_and_missing_task_mapping(self):
        with TemporaryDirectory() as td:
            ws = os.path.join(td, 'ws')
            os.makedirs(ws)
            with patch.object(ie, 'WORKSPACE_ROOT', ws):
                with transaction.atomic():
                    project = Project.objects.create(
                        project_name='说明复核', project_hash='analysis-rows')
                    task = ScanTask.objects.create(
                        project_id=project.pk, task_name='说明复核',
                        target_path='book.txt', parameter_config='[]',
                        is_finished=2, execution_attempt='src')
                    rows = []
                    for title in ('甲', '乙'):
                        item = VulnerabilityResult.from_match(
                            ('book.txt', 1, '书名'), '9000', 'php')
                        item.analysis = title
                        item.chain = []
                        rows.append(item)
                    set_execution_attempt(task.pk, 'src')
                    persist_results(task.pk, 'demo', rows,
                                    ChainWriter(task.pk, None))
                    clear_execution_attempt(task.pk, 'src')
                    self.assertTrue(life.settle_success(task.pk, 'src').ok)
                    archive = ie.export_project(project.pk, output_dir=td)
                    transaction.set_rollback(True)
                for mode, expect_complete in (
                        ('normal', True), ('duplicate', False),
                        ('different', False), ('unmapped', False),
                        ('same-text', True)):
                    out = os.path.join(td, mode + '.tar.gz')
                    member = 'db/analyses.json'
                    with tarfile.open(archive, 'r:gz') as src, \
                            tarfile.open(out, 'w:gz') as dst:
                        for entry in src:
                            if entry.name != member:
                                dst.addfile(entry, src.extractfile(entry)
                                            if entry.isfile() else None)
                                continue
                            data = json.load(src.extractfile(entry))
                            if mode == 'duplicate':
                                data[1] = data[0].copy()
                            elif mode == 'different':
                                data[1]['id'] = data[0]['id']
                            elif mode == 'unmapped':
                                data[1]['task_id'] = 999999
                            elif mode == 'same-text':
                                data[1]['analysis'] = data[0]['analysis']
                            raw = json.dumps(data).encode('utf8')
                            entry.size = len(raw)
                            import io
                            dst.addfile(entry, io.BytesIO(raw))
                    if mode == 'unmapped':
                        before = (Project.objects.count(), ScanTask.objects.count(), m.ResultAnalysis.objects.count())
                        for action in (ie.preview_import_project, ie.import_project):
                            with self.assertRaisesRegex(ValueError, '归档引用越界'):
                                action(out, force=False)
                            self.assertEqual(before, (Project.objects.count(), ScanTask.objects.count(),
                                                      m.ResultAnalysis.objects.count()))
                        continue
                    report = ie.import_project(out, force=False)
                    self.assertEqual(report['complete'], expect_complete, mode)
                    mapped = ScanTask.objects.get(
                        project_id=report['new_project_id'])
                    result_ids = list(ScanResultTask.objects.filter(
                        scan_project_id=report['new_project_id']).values_list(
                        'pk', flat=True))
                    values = list(m.ResultAnalysis.objects.filter(
                        result_id__in=result_ids).order_by('pk').values_list(
                        'task_id', flat=True))
                    self.assertTrue(all(tid == mapped.pk for tid in values),
                                    (mode, values))
                    self.assertEqual(len(values), 2 if expect_complete else 1,
                                     mode)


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
