import io
import json
import os
import shutil
import tarfile
from types import SimpleNamespace
from tempfile import TemporaryDirectory
from unittest.mock import patch

from django.db import connection, transaction
from django.test import RequestFactory, TestCase, TransactionTestCase
from django.test.utils import CaptureQueriesContext
from django.utils import timezone

from Kunlun_M.const import VulnerabilityResult
from core import import_export as ie
from web.dashboard.controller.tasks import TaskListView
from web.index import models as m
from web.index import task_lifecycle as life
from web.index.models import (Project, ProjectVendors, ScanResultTask,
                              ScanTask, TaskVendorSnapshot, ImportBatch,
                              ImportTaskMap,
                              set_execution_attempt, clear_execution_attempt,
                              set_active_execution_task,
                              reset_active_execution_task,
                              update_and_new_project_vendor)
from web.result_chains import ChainWriter
from web.result_occurrences import persist_results
from web.task_results import task_rows
from utils import export


class FourMechanismTests(TransactionTestCase):
    def make_task(self, name, state=2, project=None):
        return ScanTask.objects.create(
            project_id=(project.pk if project else 0), task_name=name,
            target_path=name, parameter_config='[]', is_finished=state)

    def _rewrite_legacy_tar(self, raw_path, out_path, source_state=2):
        provisional = (
            '归档历史任务原状态为{}，已标记为未完成，需在本机人工重跑'.format(
                '运行中' if source_state == 2 else '排队中'))
        with tarfile.open(raw_path, 'r:gz') as src, \
                tarfile.open(out_path, 'w:gz') as dst:
            for entry in src:
                if entry.name != 'db/scantasks.json':
                    dst.addfile(entry, src.extractfile(entry)
                                if entry.isfile() else None)
                    continue
                rows = json.load(src.extractfile(entry))
                for row in rows:
                    row['is_finished'] = 0
                    row['archived_state'] = source_state
                    source_run = row.get('source_run_id') or ''
                    if source_run and not source_run.startswith(
                            ('run:', 'legacy:')):
                        row['source_run_id'] = 'run:' + source_run
                    row['exit_code'] = -1
                    row['finished_at'] = timezone.now().isoformat()
                    row['error_message'] = provisional
                    row['pid'] = None
                    row['execution_attempt'] = ''
                    row['dispatch_attempt'] = ''
                    row['claim_expires_at'] = None
                    row['started_at'] = None
                    row['archived_pid'] = None
                    row['archived_execution_attempt'] = ''
                    row['archived_started_at'] = None
                raw = json.dumps(rows, ensure_ascii=False).encode('utf8')
                entry.size = len(raw)
                dst.addfile(entry, io.BytesIO(raw))

    def _export_source_variant(self, td, ws, variant, source_run_id,
                               target_path, source_state=2):
        archive = os.path.join(td, 'raw-{}-{}.tar.gz'.format(
            variant, source_run_id))
        with patch.object(ie, 'WORKSPACE_ROOT', ws):
            with transaction.atomic():
                task = ScanTask.objects.create(
                    task_name=target_path, target_path=target_path,
                    parameter_config='[]', is_finished=2,
                    source_run_id=source_run_id)
                project_id = task.project_id
                if variant == 'success':
                    token = 'ok-' + source_run_id
                    ScanTask.objects.filter(pk=task.pk).update(
                        execution_attempt=token)
                    set_execution_attempt(task.pk, token)
                    row = VulnerabilityResult.from_match(
                        ('book.txt', 1, '书名'), '9000', 'php')
                    row.analysis = '旧中转' + source_run_id
                    row.chain = []
                    persist_results(task.pk, 'demo', [row],
                                    ChainWriter(task.pk, None))
                    clear_execution_attempt(task.pk, token)
                    self.assertTrue(life.settle_success(task.pk, token).ok)
                elif variant in ('failure', 'cancel'):
                    token = variant + '-' + source_run_id
                    ScanTask.objects.filter(pk=task.pk).update(
                        execution_attempt=token)
                    self.assertTrue(life.settle_failure(
                        task.pk, token,
                        state=0 if variant == 'failure' else -1,
                        exit_code=12 if variant == 'failure' else -1,
                        error_message='F' if variant == 'failure' else 'C').ok)
                raw = ie.export_project(project_id, output_dir=td)
                shutil.move(raw, archive)
                transaction.set_rollback(True)
        if variant == 'running':
            relay = os.path.join(
                td, 'relay-{}-{}.tar.gz'.format(
                    source_state, source_run_id))
            self._rewrite_legacy_tar(archive, relay, source_state)
            return relay
        return archive

    def _make_legacy_fixture(self, td, tag='a', source_state=2,
                             batch=True):
        ws = os.path.join(td, 'ws')
        os.makedirs(ws, exist_ok=True)
        source_run_id = 'legacy-run-' + tag
        target_path = '旧中转-' + tag
        relay = self._export_source_variant(
            td, ws, 'running', source_run_id, target_path, source_state)
        later = self._export_source_variant(
            td, ws, 'success', source_run_id, target_path)
        failure = self._export_source_variant(
            td, ws, 'failure', source_run_id, target_path)
        cancel = self._export_source_variant(
            td, ws, 'cancel', source_run_id, target_path)
        with tarfile.open(relay, 'r:gz') as tar:
            manifest = json.load(tar.extractfile('manifest.json'))
            st_data = json.load(
                tar.extractfile('db/scantasks.json'))[0]
        fields = ie._dict_to_model_fields(st_data)
        old_sid = fields.pop('id')
        old_project_id = manifest['project_id']
        old_project_hash = manifest['project_hash']
        origin_key = ie._origin_task_key(
            dict(fields, id=old_sid), manifest)
        target = Project.objects.create(
            project_name='旧库-' + tag, project_hash=old_project_hash)
        fields['project_id'] = target.id
        fields['source_run_id'] = origin_key
        fields['is_finished'] = 0
        fields['archived_state'] = 0
        fields['pid'] = None
        fields['execution_attempt'] = ''
        fields['dispatch_attempt'] = ''
        fields['claim_expires_at'] = None
        fields['started_at'] = None
        fields['settled_execution_attempt'] = ''
        fields['export_status'] = ''
        fields['export_path'] = ''
        fields['export_pending_path'] = ''
        fields['export_digest'] = ''
        fields['export_error'] = ''
        fields['export_attempt'] = ''
        fields['export_delivered_at'] = None
        fields['export_target_key'] = ''
        fields['archived_pid'] = None
        fields['archived_execution_attempt'] = ''
        fields['archived_started_at'] = None
        local_task = ScanTask.objects.create(**fields)
        mapping = ImportTaskMap.objects.create(
            project_id=target.id, source_run_key=origin_key,
            task_id=local_task.id, old_project_id=old_project_id,
            old_task_id=old_sid)
        digest = ie._file_digest(relay)
        report = {
            'project_name': manifest.get('project_name'),
            'old_project_id': old_project_id,
            'new_project_id': target.id,
            'scans_imported': 1,
            'results_expected': 0,
            'results_imported': 0,
            'complete': True,
            'incomplete': False,
            'validation_version': 2,
        }
        batch_obj = None
        if batch:
            batch_obj = ImportBatch.objects.create(
                archive_digest=digest,
                old_project_hash=old_project_hash,
                target_project_id=target.id,
                report_json=json.dumps(report, ensure_ascii=False))
        return {
            'project': target, 'task': local_task, 'mapping': mapping,
            'relay': relay, 'later': later, 'failure': failure,
            'cancel': cancel, 'origin_key': origin_key,
            'old_sid': old_sid, 'old_project_id': old_project_id,
            'old_project_hash': old_project_hash,
            'batch': batch_obj, 'release': report,
        }

    def _export_mixed_conflict_legal(self, td, ws, target_path,
                                     legacy_source_run):
        archive = os.path.join(td, 'mixed-{}.tar.gz'.format(
            legacy_source_run))
        with patch.object(ie, 'WORKSPACE_ROOT', ws):
            with transaction.atomic():
                first = ScanTask.objects.create(
                    task_name=target_path, target_path=target_path,
                    parameter_config='[]', is_finished=2,
                    source_run_id=legacy_source_run)
                project_id = first.project_id
                second = ScanTask.objects.create(
                    project_id=project_id, task_name=target_path,
                    target_path=target_path, parameter_config='[]',
                    is_finished=2, source_run_id='legal-run-' + legacy_source_run)
                for task, caption in ((first, '冲突'), (second, '合法')):
                    token = 'mix-' + str(task.pk)
                    ScanTask.objects.filter(pk=task.pk).update(
                        execution_attempt=token)
                    set_execution_attempt(task.pk, token)
                    row = VulnerabilityResult.from_match(
                        ('book.txt', 1, '书名'), str(9000 + task.pk), 'php')
                    row.analysis = caption
                    row.chain = []
                    persist_results(task.pk, 'demo', [row],
                                    ChainWriter(task.pk, None))
                    clear_execution_attempt(task.pk, token)
                    self.assertTrue(life.settle_success(task.pk, token).ok)
                raw = ie.export_project(project_id, output_dir=td)
                shutil.move(raw, archive)
                transaction.set_rollback(True)
        return archive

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

    def test_delivery_retry_interrupt_and_multi_successor_cleanup(self):
        with TemporaryDirectory() as td:
            def pending(name, text, path=None):
                path = path or os.path.join(td, name + '.csv')
                task = ScanTask.objects.create(
                    task_name=name, target_path=name,
                    parameter_config='[]', is_finished=2,
                    execution_attempt='e' + name)
                token = task.execution_attempt
                self.assertTrue(export.stage_task_export(
                    '书', 'sid', 'csv', path, None, task.pk, token,
                    writer=lambda **kw: open(
                        kw['filename'], 'w', encoding='utf8').write(text)))
                task.refresh_from_db()
                return task, token, path

            task, token, path = pending('单件', '甲')
            native_replace = os.replace
            calls = []

            def confirm_interrupt(execute, sql, params, many, context):
                if (os.path.exists(path)
                        and sql.lstrip().upper().startswith('UPDATE')
                        and 'export_status' in sql and 'delivered' in str(params)):
                    raise RuntimeError('确认中断')
                return execute(sql, params, many, context)

            with connection.execute_wrapper(confirm_interrupt):
                try:
                    life.settle_success(task.pk, token)
                except RuntimeError:
                    pass
                else:
                    self.fail('expected confirmation interruption')
            task.refresh_from_db()
            self.assertNotEqual(task.export_status, 'delivered')
            self.assertTrue(export.retry_task_export(task.pk))
            task.refresh_from_db()
            self.assertEqual(task.export_status, 'delivered')
            os.remove(path)
            self.assertFalse(export.retry_task_export(task.pk))
            task.refresh_from_db()
            self.assertNotEqual(task.export_status, 'delivered')

            first, first_token, shared = pending('同锁甲', '一')
            second, second_token, _ = pending('同锁乙', '二', shared)
            third, third_token, _ = pending('同锁丙', '三', shared)
            calls = []

            def hook(src_path, dst_path):
                if not calls:
                    calls.append('spawn')
                    self.assertTrue(life.settle_success(
                        second.pk, second_token).ok)
                    self.assertTrue(life.settle_success(
                        third.pk, third_token).ok)
                return native_replace(src_path, dst_path)

            with patch.object(export, 'os', SimpleNamespace(
                    path=os.path, makedirs=os.makedirs, replace=hook)):
                self.assertTrue(life.settle_success(
                    first.pk, first_token).ok)
            states = []
            for item in (first, second, third):
                item.refresh_from_db()
                states.append((item.export_status,
                               item.export_digest == export._file_sha256(shared)))
            self.assertEqual(states, [
                ('failed', False), ('failed', False), ('delivered', True)])
            self.assertEqual(open(shared, encoding='utf8').read(), '三')

    def test_conflict_task_does_not_write_vendor_or_snapshot(self):
        with TemporaryDirectory() as td:
            ws = os.path.join(td, 'ws')
            os.makedirs(ws)
            with patch.object(ie, 'WORKSPACE_ROOT', ws):
                with transaction.atomic():
                    project = Project.objects.create(
                        project_name='冲突组件', project_hash='conflict-vendor')
                    task = ScanTask.objects.create(
                        project_id=project.pk, task_name='同源',
                        target_path='conflict-vendor',
                        parameter_config='[]', is_finished=2)
                    with transaction.atomic():
                        ScanTask.objects.filter(pk=task.pk).update(
                            execution_attempt='fail')
                        self.assertTrue(life.settle_failure(
                            task.pk, 'fail', state=0, exit_code=12,
                            error_message='F').ok)
                        raw = ie.export_project(project.pk, output_dir=td)
                        failure = os.path.join(td, 'failure.tar.gz')
                        shutil.copyfile(raw, failure)
                        transaction.set_rollback(True)
                    with transaction.atomic():
                        token = 'success'
                        ScanTask.objects.filter(pk=task.pk).update(
                            execution_attempt=token)
                        set_execution_attempt(task.pk, token)
                        ctx = set_active_execution_task(task.pk)
                        try:
                            update_and_new_project_vendor(
                                project.pk, '书库', '1', 'txt', '目录')
                            update_and_new_project_vendor(
                                project.pk, '图例', '1', 'txt', '目录')
                        finally:
                            reset_active_execution_task(ctx)
                            clear_execution_attempt(task.pk, token)
                        self.assertTrue(life.settle_success(task.pk, token).ok)
                        raw = ie.export_project(project.pk, output_dir=td)
                        success = os.path.join(td, 'success.tar.gz')
                        shutil.copyfile(raw, success)
                        transaction.set_rollback(True)
                    transaction.set_rollback(True)
                report = ie.import_project(failure, force=True)
                pid = report['new_project_id']
                report2 = ie.import_project(success, force=True)
                self.assertFalse(report2['complete'])
                local = ScanTask.objects.get(project_id=pid)
                self.assertEqual((local.is_finished, local.exit_code,
                                  local.error_message), (0, 12, 'F'))
                self.assertIsNot(local.vendor_snapshot_valid, True)
                self.assertEqual(ProjectVendors.objects.filter(
                    project_id=pid).count(), 0)
                self.assertEqual(TaskVendorSnapshot.objects.filter(
                    project_id=pid).count(), 0)

    def test_cross_version_preview_correction_and_terminal_completion(self):
        for tag, source_state in (('a', 2), ('b', 3)):
            with TemporaryDirectory() as td:
                fx = self._make_legacy_fixture(
                    td, tag=tag, source_state=source_state)
                preview_sql = []
                with CaptureQueriesContext(connection) as queries:
                    preview = ie.preview_import_project(
                        fx['relay'], force=True)
                preview_sql = [
                    q['sql'].lstrip().upper()
                    for q in queries.captured_queries]
                self.assertFalse(any(
                    sql.startswith(('INSERT', 'UPDATE', 'DELETE'))
                    for sql in preview_sql))
                self.assertEqual(preview['business_writes'], 0)
                self.assertEqual(preview['tasks'][0]['action'],
                                 'legacy_correct')
                self.assertEqual(
                    preview['tasks'][0]['old_archived_state'], 0)
                self.assertEqual(
                    preview['tasks'][0]['new_archived_state'], source_state)
                fx['task'].refresh_from_db()
                self.assertEqual(fx['task'].archived_state, 0)
                report = ie.import_project(fx['relay'], force=True)
                self.assertEqual(preview['tasks'], report['task_decisions'])
                self.assertFalse(report['complete'])
                self.assertEqual(len(report['legacy_corrections']), 1)
                local = fx['task']
                local.refresh_from_db()
                self.assertEqual(
                    (local.is_finished, local.archived_state),
                    (0, source_state))
                self.assertEqual(local.pid, None)
                self.assertEqual(local.execution_attempt, '')
                self.assertEqual(local.slots if hasattr(local, 'slots') else 0, 0)
                self.assertEqual(
                    m.ScanSlot.objects.filter(
                        task_id=local.pk).count(), 0)
                history = json.loads(local.snapshot_history)
                self.assertEqual(
                    history[-1]['type'], 'legacy_source_state_correction')
                self.assertEqual(
                    history[-1]['old_archived_state'], 0)
                self.assertEqual(
                    history[-1]['new_archived_state'], source_state)
                self.assertEqual(
                    history[-1]['archive_digest'],
                    ie._file_digest(fx['relay']))
                # 同一旧包再重放：不追加校正历史，不改变本地停用。
                report2 = ie.import_project(fx['relay'], force=True)
                self.assertEqual(report2.get('legacy_corrections'), [])
                local.refresh_from_db()
                self.assertEqual(len(json.loads(local.snapshot_history)), 1)
                self.assertEqual(
                    (local.is_finished, local.archived_state),
                    (0, source_state))
                # 同来源成功包补齐，重复成功包幂等，旧包迟到不回退。
                done = ie.import_project(fx['later'], force=True)
                self.assertTrue(done['complete'])
                local.refresh_from_db()
                self.assertEqual(
                    (local.is_finished, local.archived_state), (1, 1))
                self.assertEqual(len(task_rows(local)), 1)
                history_count = len(json.loads(local.snapshot_history))
                count_before = ScanResultTask.objects.filter(
                    scan_task_id=local.pk).count()
                done_again = ie.import_project(fx['later'], force=True)
                self.assertTrue(done_again['complete'])
                self.assertEqual(ScanResultTask.objects.filter(
                    scan_task_id=local.pk).count(), count_before)
                replay = ie.import_project(fx['relay'], force=True)
                self.assertFalse(replay['complete'])
                local.refresh_from_db()
                self.assertEqual(
                    (local.is_finished, local.archived_state), (1, 1))
                self.assertEqual(len(task_rows(local)), 1)
                self.assertEqual(
                    len(json.loads(local.snapshot_history)), history_count)
                self.assertEqual(ImportTaskMap.objects.filter(
                    project_id=fx['project'].id).count(), 1)

    def test_cross_version_success_first_failure_cancel_and_retry(self):
        # D：升级库先收成功包（冲突缓存），再补原中转包，再重放同一成功包。
        with TemporaryDirectory() as td:
            fx = self._make_legacy_fixture(td, tag='d')
            first = ie.import_project(fx['later'], force=True)
            self.assertFalse(first['complete'])
            local = fx['task']
            local.refresh_from_db()
            self.assertEqual(
                (local.is_finished, local.archived_state), (0, 0))
            self.assertEqual(len(task_rows(local)), 0)
            self.assertTrue(any(
                '冲突' in str(item.get('reason', ''))
                for item in first['missing_evidence']))
            corrected = ie.import_project(fx['relay'], force=True)
            self.assertEqual(len(corrected['legacy_corrections']), 1)
            local.refresh_from_db()
            self.assertEqual(local.archived_state, 2)
            second = ie.import_project(fx['later'], force=True)
            self.assertTrue(second['complete'])
            local.refresh_from_db()
            self.assertEqual(
                (local.is_finished, local.archived_state), (1, 1))
            self.assertEqual(len(task_rows(local)), 1)
        # C：真实失败/取消后，矛盾成功包不得覆盖，也不得新增结果。
        for tag, variant, expected_state in (
                ('fail', 'failure', 0), ('cancel', 'cancel', -1)):
            with TemporaryDirectory() as td:
                fx = self._make_legacy_fixture(td, tag=tag)
                ie.import_project(fx['relay'], force=True)
                real = ie.import_project(fx[variant], force=True)
                self.assertTrue(real['complete'])
                local = fx['task']
                local.refresh_from_db()
                self.assertEqual(local.is_finished, expected_state)
                self.assertEqual(local.archived_state, expected_state)
                old_error = local.error_message
                old_exit = local.exit_code
                conflict = ie.import_project(fx['later'], force=True)
                self.assertFalse(conflict['complete'])
                self.assertTrue(any(
                    '冲突' in str(item.get('reason', ''))
                    for item in conflict['missing_evidence']))
                local.refresh_from_db()
                self.assertEqual(local.is_finished, expected_state)
                self.assertEqual(local.archived_state, expected_state)
                self.assertEqual(local.error_message, old_error)
                self.assertEqual(local.exit_code, old_exit)
                self.assertEqual(len(task_rows(local)), 0)

    def test_cross_version_refusals_mixed_rollback_and_preview(self):
        with TemporaryDirectory() as td:
            fx = self._make_legacy_fixture(td, tag='e')
            # 缺旧批次
            fx['batch'].delete()
            preview = ie.preview_import_project(fx['relay'], force=True)
            self.assertEqual(preview['tasks'][0]['action'], 'legacy_refuse')
            self.assertIn('旧批次', preview['tasks'][0]['reason'])
            refused = ie.import_project(fx['relay'], force=True)
            self.assertFalse(refused['complete'])
            self.assertEqual(preview['tasks'], refused['task_decisions'])
            fx['task'].refresh_from_db()
            self.assertEqual(
                (fx['task'].is_finished, fx['task'].archived_state), (0, 0))
            self.assertEqual(fx['task'].snapshot_history, '')
            self.assertEqual(ImportTaskMap.objects.get(
                pk=fx['mapping'].pk).task_id, fx['task'].pk)
            # 恢复旧批次后映射指向同项目另一运行，也必须拒绝。
            batch, _ = ImportBatch.objects.update_or_create(
                archive_digest=ie._file_digest(fx['relay']),
                target_project_id=fx['project'].id,
                defaults={
                    'old_project_hash': fx['old_project_hash'],
                    'report_json': json.dumps(
                        fx['release'], ensure_ascii=False)})
            other = ScanTask.objects.create(
                project_id=fx['project'].id, task_name='另一运行',
                target_path='另一运行', parameter_config='[]',
                is_finished=0, archived_state=0,
                source_run_id='run:other-run')
            ImportTaskMap.objects.filter(pk=fx['mapping'].pk).update(
                task_id=other.pk)
            preview = ie.preview_import_project(fx['relay'], force=True)
            self.assertEqual(preview['tasks'][0]['action'], 'mapping_conflict')
            refused = ie.import_project(fx['relay'], force=True)
            self.assertFalse(refused['complete'])
            self.assertEqual(
                preview['tasks'], refused['task_decisions'])
            self.assertEqual(ImportTaskMap.objects.get(
                pk=fx['mapping'].pk).task_id, other.pk)
            other.refresh_from_db()
            self.assertEqual(other.archived_state, 0)
            ImportTaskMap.objects.filter(pk=fx['mapping'].pk).update(
                task_id=fx['task'].pk)
            # 目标真实终态仅错误文案相同，也不得误改。
            ScanTask.objects.filter(pk=fx['task'].pk).update(
                exit_code=12, error_message='归档历史任务原状态为运行中，'
                '已标记为未完成，需在本机人工重跑')
            preview = ie.preview_import_project(fx['relay'], force=True)
            self.assertEqual(preview['tasks'][0]['action'], 'legacy_refuse')
            refused = ie.import_project(fx['relay'], force=True)
            self.assertFalse(refused['complete'])
            fx['task'].refresh_from_db()
            self.assertEqual(fx['task'].archived_state, 0)
            self.assertEqual(fx['task'].exit_code, 12)
            # 校正写入后保存报告前抛错：全部回滚，重试可完成。
            ScanTask.objects.filter(pk=fx['task'].pk).update(
                exit_code=-1)
            ImportBatch.objects.filter(pk=batch.pk).update(
                old_project_hash=fx['old_project_hash'],
                report_json=json.dumps(
                    fx['release'], ensure_ascii=False))
            original_report = ImportBatch.objects.get(pk=batch.pk).report_json
            should_fail = [True]

            def fail_batch_save(execute, sql, params, many, context):
                upper = sql.lstrip().upper()
                if (should_fail[0] and 'index_importbatch' in sql
                        and upper.startswith(('UPDATE', 'INSERT'))):
                    should_fail[0] = False
                    raise RuntimeError('模拟报告保存前失败')
                return execute(sql, params, many, context)

            with connection.execute_wrapper(fail_batch_save):
                with self.assertRaises(RuntimeError):
                    ie.import_project(fx['relay'], force=True)
            fx['task'].refresh_from_db()
            self.assertEqual(fx['task'].archived_state, 0)
            self.assertEqual(fx['task'].snapshot_history, '')
            self.assertEqual(ImportBatch.objects.get(
                pk=batch.pk).report_json, original_report)
            retry = ie.import_project(fx['relay'], force=True)
            self.assertEqual(len(retry['legacy_corrections']), 1)
            fx['task'].refresh_from_db()
            self.assertEqual(fx['task'].archived_state, 2)

    def test_cross_version_missing_or_wrong_mapping_and_preview_parity(self):
        with TemporaryDirectory() as td:
            fx = self._make_legacy_fixture(td, tag='map')
            # 模拟旧包编号 1、中转编号 2、本地编号 3 的映射不会在冲突时被改写。
            ImportTaskMap.objects.filter(pk=fx['mapping'].pk).update(
                old_task_id=2)
            preview_conflict = ie.preview_import_project(
                fx['later'], force=True)
            conflict = ie.import_project(fx['later'], force=True)
            self.assertEqual(preview_conflict['tasks'][0]['action'], 'conflict')
            self.assertEqual(
                preview_conflict['tasks'], conflict['task_decisions'])
            mapping = ImportTaskMap.objects.get(pk=fx['mapping'].pk)
            self.assertEqual(mapping.old_task_id, 2)
            self.assertEqual(mapping.task_id, fx['task'].pk)
            fx['task'].refresh_from_db()
            self.assertEqual(
                (fx['task'].is_finished, fx['task'].archived_state), (0, 0))
            # 校正和后续补齐也不把旧映射编号改回包内编号。
            preview_relay = ie.preview_import_project(
                fx['relay'], force=True)
            corrected = ie.import_project(fx['relay'], force=True)
            self.assertEqual(
                preview_relay['tasks'], corrected['task_decisions'])
            self.assertEqual(len(corrected['legacy_corrections']), 1)
            fx['task'].refresh_from_db()
            self.assertEqual(fx['task'].archived_state, 2)
            self.assertEqual(ImportTaskMap.objects.get(
                pk=fx['mapping'].pk).old_task_id, 2)
            preview_later = ie.preview_import_project(
                fx['later'], force=True)
            self.assertEqual(
                preview_later['tasks'][0]['action'], 'complete_terminal',
                preview_later)
            completed = ie.import_project(fx['later'], force=True)
            self.assertEqual(
                preview_later['tasks'], completed['task_decisions'])
            self.assertEqual(ImportTaskMap.objects.get(
                pk=fx['mapping'].pk).old_task_id, 2)
            fx['task'].refresh_from_db()
            self.assertEqual(
                (fx['task'].is_finished, fx['task'].archived_state), (1, 1))
        # 缺映射：不改旧任务、不重建映射，预览与执行一致。
        with TemporaryDirectory() as td:
            fx = self._make_legacy_fixture(td, tag='nomap')
            fx['mapping'].delete()
            preview = ie.preview_import_project(fx['relay'], force=True)
            self.assertEqual(preview['tasks'][0]['action'], 'legacy_refuse')
            refused = ie.import_project(fx['relay'], force=True)
            self.assertFalse(refused['complete'])
            self.assertEqual(preview['tasks'], refused['task_decisions'])
            self.assertEqual(ImportTaskMap.objects.filter(
                project_id=fx['project'].id).count(), 0)
            fx['task'].refresh_from_db()
            self.assertEqual(
                (fx['task'].is_finished, fx['task'].archived_state), (0, 0))
            self.assertEqual(fx['task'].snapshot_history, '')
        # 两个成功态：预览和执行走同一同态判断，且不改业务行。
        with TemporaryDirectory() as td:
            fx = self._make_legacy_fixture(td, tag='samesucc')
            ie.import_project(fx['relay'], force=True)
            ie.import_project(fx['later'], force=True)
            ImportBatch.objects.filter(
                target_project_id=fx['project'].id).exclude(
                archive_digest=ie._file_digest(fx['relay'])).update(
                report_json='{bad')
            preview = ie.preview_import_project(fx['later'], force=True)
            self.assertEqual(
                preview['tasks'][0]['action'], 'same_terminal')
            before = ScanResultTask.objects.filter(
                scan_project_id=fx['project'].id).count()
            report = ie.import_project(fx['later'], force=True)
            self.assertEqual(preview['tasks'], report['task_decisions'])
            self.assertEqual(ScanResultTask.objects.filter(
                scan_project_id=fx['project'].id).count(), before)

    def test_cross_version_report_cache_validation_and_mixed_package(self):
        with TemporaryDirectory() as td:
            ws = os.path.join(td, 'ws')
            os.makedirs(ws, exist_ok=True)
            archive = self._export_source_variant(
                td, ws, 'success', 'cache-run', '缓存包')
            first = ie.import_project(archive, force=True)
            self.assertTrue(first['complete'])
            pid = first['new_project_id']
            batch = ImportBatch.objects.get(target_project_id=pid)
            task_count = ScanTask.objects.filter(project_id=pid).count()
            result_count = ScanResultTask.objects.filter(
                scan_project_id=pid).count()
            self.assertEqual((task_count, result_count), (1, 1))
            # 损坏、缺失、未来版本报告都不能当作当前成功证明。
            for bad in ('{bad', json.dumps({'complete': True}),
                        json.dumps({'complete': True,
                                    'validation_version': 999})):
                ImportBatch.objects.filter(pk=batch.pk).update(
                    report_json=bad)
                report = ie.import_project(archive, force=True)
                self.assertTrue(report['complete'])
                batch.refresh_from_db()
                saved = json.loads(batch.report_json)
                self.assertEqual(saved['validation_version'], 3)
                self.assertEqual(ScanTask.objects.filter(
                    project_id=pid).count(), task_count)
                self.assertEqual(ScanResultTask.objects.filter(
                    scan_project_id=pid).count(), result_count)
            # 正确当前版本完整报告重复导入走缓存且无业务写入。
            with CaptureQueriesContext(connection) as queries:
                cached = ie.import_project(archive, force=True)
            writes = sum(
                q['sql'].lstrip().upper().startswith(
                    ('INSERT', 'UPDATE', 'DELETE'))
                for q in queries.captured_queries)
            self.assertEqual(writes, 0)
            self.assertTrue(cached['complete'])
            self.assertEqual(cached['validation_version'], 3)

    def test_cross_version_mixed_package_conflict_isolated_from_legal(self):
        with TemporaryDirectory() as td:
            fx = self._make_legacy_fixture(td, tag='mixc')
            # 先把旧库任务校正并落成真实失败。
            ie.import_project(fx['relay'], force=True)
            real = ie.import_project(fx['failure'], force=True)
            self.assertTrue(real['complete'])
            local = fx['task']
            local.refresh_from_db()
            self.assertEqual(
                (local.is_finished, local.exit_code, local.error_message),
                (0, 12, 'F'))
            mixed = self._export_mixed_conflict_legal(
                td, os.path.join(td, 'ws'), '旧中转-mixc',
                'legacy-run-mixc')
            report = ie.import_project(mixed, force=True)
            self.assertFalse(report['complete'])
            local.refresh_from_db()
            self.assertEqual(
                (local.is_finished, local.exit_code, local.error_message),
                (0, 12, 'F'))
            self.assertEqual(len(task_rows(local)), 0)
            all_tasks = list(ScanTask.objects.filter(
                project_id=fx['project'].id))
            self.assertEqual(len(all_tasks), 2)
            legal = [item for item in all_tasks if item.pk != local.pk][0]
            self.assertEqual(
                (legal.is_finished, legal.archived_state), (1, 1))
            self.assertEqual(len(task_rows(legal)), 1)

    def test_cross_version_empty_source_key_cache_and_mapping_recheck(self):
        # E1：目标来源键为空时不能校正或补齐，依赖、任务、历史、映射不变。
        with TemporaryDirectory() as td:
            fx = self._make_legacy_fixture(td, tag='emptykey')
            ScanTask.objects.filter(pk=fx['task'].pk).update(
                source_run_id='')
            fx['task'].refresh_from_db()
            mapping_before = list(ImportTaskMap.objects.filter(
                task_id=fx['task'].pk).values_list(
                'source_run_key', 'task_id', 'old_task_id'))
            preview = ie.preview_import_project(fx['relay'], force=True)
            self.assertFalse(
                preview['tasks'][0]['allowed_dependencies'])
            self.assertTrue(preview['tasks'][0]['reason'])
            report = ie.import_project(fx['relay'], force=True)
            self.assertFalse(report['complete'])
            self.assertTrue(report['missing_evidence'])
            self.assertEqual(preview['tasks'], report['task_decisions'])
            fx['task'].refresh_from_db()
            self.assertEqual(
                (fx['task'].is_finished, fx['task'].archived_state,
                 fx['task'].snapshot_history), (0, 0, ''))
            self.assertEqual(list(ImportTaskMap.objects.filter(
                task_id=fx['task'].pk).values_list(
                'source_run_key', 'task_id', 'old_task_id')),
                mapping_before)
        # G1：完整缓存再次导入时仍按同一决策器重算当前相同终态，
        # 返回当前报告但保留旧报告原件且 SQL 零写入。
        with TemporaryDirectory() as td:
            fx = self._make_legacy_fixture(td, tag='g1')
            ie.import_project(fx['relay'], force=True)
            done = ie.import_project(fx['later'], force=True)
            self.assertTrue(done['complete'])
            later_digest = ie._file_digest(fx['later'])
            batch = ImportBatch.objects.get(
                target_project_id=fx['project'].id,
                archive_digest=later_digest)
            old_report_text = batch.report_json
            old_report = json.loads(old_report_text)
            self.assertEqual(
                old_report['task_decisions'][0]['action'],
                'complete_terminal')
            fx['task'].refresh_from_db()
            history_before = fx['task'].snapshot_history
            result_before = ScanResultTask.objects.filter(
                scan_project_id=fx['project'].id).count()
            preview = ie.preview_import_project(fx['later'], force=True)
            self.assertEqual(
                preview['tasks'][0]['action'], 'same_terminal')
            with CaptureQueriesContext(connection) as queries:
                repeated = ie.import_project(fx['later'], force=True)
            writes = sum(
                q['sql'].strip().upper().startswith(
                    ('INSERT', 'UPDATE', 'DELETE', 'REPLACE'))
                for q in queries.captured_queries)
            self.assertEqual(writes, 0)
            self.assertTrue(repeated['complete'])
            self.assertEqual(repeated['task_decisions'], preview['tasks'])
            self.assertEqual(
                repeated['task_decisions'][0]['action'], 'same_terminal')
            batch.refresh_from_db()
            self.assertEqual(batch.report_json, old_report_text)
            fx['task'].refresh_from_db()
            self.assertEqual(fx['task'].snapshot_history, history_before)
            self.assertEqual(ScanResultTask.objects.filter(
                scan_project_id=fx['project'].id).count(), result_before)
        # G2：完整缓存后映射改指其他项目任务，缓存不得掩盖当前冲突。
        with TemporaryDirectory() as td:
            fx = self._make_legacy_fixture(td, tag='g2')
            ie.import_project(fx['relay'], force=True)
            ie.import_project(fx['later'], force=True)
            other_project = Project.objects.create(
                project_name='另一项目', project_hash='other-project-g2')
            other_task = ScanTask.objects.create(
                project_id=other_project.id, task_name='另一任务',
                target_path='另一任务', parameter_config='[]',
                is_finished=1, source_run_id='run:other-g2')
            ImportTaskMap.objects.filter(pk=fx['mapping'].pk).update(
                task_id=other_task.pk)
            fx['task'].refresh_from_db()
            mapping_before = list(ImportTaskMap.objects.filter(
                pk=fx['mapping'].pk).values_list(
                'source_run_key', 'task_id', 'old_task_id'))
            history_before = fx['task'].snapshot_history
            before = (
                fx['task'].is_finished, fx['task'].archived_state,
                len(task_rows(fx['task'])),
                ScanResultTask.objects.filter(
                    scan_project_id=fx['project'].id).count())
            preview = ie.preview_import_project(fx['later'], force=True)
            self.assertFalse(
                preview['tasks'][0]['allowed_dependencies'])
            self.assertEqual(
                preview['tasks'][0]['action'], 'mapping_conflict')
            with CaptureQueriesContext(connection) as queries:
                conflict = ie.import_project(fx['later'], force=True)
            self.assertFalse(conflict['complete'])
            self.assertTrue(conflict['missing_evidence'])
            self.assertEqual(conflict['task_decisions'], preview['tasks'])
            protected_writes = [
                q['sql'] for q in queries.captured_queries
                if q['sql'].strip().upper().startswith(
                    ('INSERT', 'UPDATE', 'DELETE', 'REPLACE'))
                and any(name in q['sql'] for name in (
                    'index_scantask', 'index_importtaskmap',
                    'index_scanresulttask', 'index_taintchain'))]
            self.assertEqual(protected_writes, [])
            fx['task'].refresh_from_db()
            self.assertEqual(
                fx['task'].is_finished, before[0])
            self.assertEqual(
                fx['task'].archived_state, before[1])
            self.assertEqual(fx['task'].snapshot_history, history_before)
            self.assertEqual(len(task_rows(fx['task'])), before[2])
            self.assertEqual(ScanResultTask.objects.filter(
                scan_project_id=fx['project'].id).count(), before[3])
            self.assertEqual(list(ImportTaskMap.objects.filter(
                pk=fx['mapping'].pk).values_list(
                'source_run_key', 'task_id', 'old_task_id')),
                mapping_before)
            other_task.refresh_from_db()
            self.assertEqual(
                (other_task.is_finished, other_task.archived_state),
                (1, None))
