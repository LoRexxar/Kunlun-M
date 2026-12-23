import json
import os
import shutil
import tarfile
import threading
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

from django.db import connection, connections, transaction
from django.test import RequestFactory, TestCase, TransactionTestCase
from django.utils import timezone

from Kunlun_M.const import VulnerabilityResult
from web.index import models as m
from web.index import task_lifecycle as life
from web.index.models import (Project, ProjectVendors, ResultAnalysis,
                              ScanResultTask, ScanSlot, ScanTask,
                              check_update_or_new_scanresult, publish_task_results)
from web.index.scan_dispatcher import owns_claim
from web.result_chains import ChainWriter
from web.result_occurrences import persist_results
from web.task_results import task_result_counts, task_rows
from utils import export


def queued(name, **extra):
    return ScanTask.objects.create(
        task_name=name, target_path=name, parameter_config='[]',
        options_json=json.dumps({'language': 'php'}), is_finished=3, **extra)


def running_task(name, project_id, token):
    return ScanTask.objects.create(
        task_name=name, target_path='book.txt', parameter_config='[]',
        project_id=project_id, is_finished=2, execution_attempt=token)


class LifecycleBoundaryTests(TestCase):
    def test_two_slots_old_claim_and_unknown_success_rejected(self):
        one, two = queued('并排一'), queued('并排二')
        first = life.claim_task(one.pk, max_concurrency=2)
        second = life.claim_task(two.pk, max_concurrency=2)
        self.assertTrue(first.ok and second.ok)
        self.assertEqual(list(ScanSlot.objects.exclude(task_id=None)
                              .order_by('slot').values_list('task_id', flat=True)),
                         [one.pk, two.pk])
        third = queued('第三个')
        self.assertEqual(life.claim_task(third.pk, max_concurrency=2).outcome,
                         'no_slot')
        third.refresh_from_db()
        self.assertEqual(third.is_finished, 3)
        life.settle_failure(one.pk, '', claim=first.claim)
        life.settle_failure(two.pk, '', claim=second.claim)

        old_claim_task = queued('旧认领')
        claim = life.claim_task(old_claim_task.pk, max_concurrency=1)
        self.assertTrue(claim.ok)
        stale = life.settle_failure(
            old_claim_task.pk, '', claim=str(float(claim.claim) - 3),
            exit_code=-1)
        self.assertFalse(stale.ok)
        self.assertEqual(stale.outcome, 'stale_claim')
        old_claim_task.refresh_from_db()
        self.assertEqual(old_claim_task.is_finished, 2)
        self.assertEqual(ScanSlot.objects.filter(task_id=old_claim_task.pk).count(), 1)
        real = life.settle_failure(old_claim_task.pk, '', claim=claim.claim,
                                   exit_code=-1)
        self.assertTrue(real.ok)
        self.assertEqual(ScanSlot.objects.filter(task_id=old_claim_task.pk).count(), 0)

        anonymous = queued('未开工')
        self.assertTrue(life.claim_task(anonymous.pk, max_concurrency=1).ok)
        result = life.settle_success(anonymous.pk, '')
        self.assertFalse(result.ok)
        self.assertEqual(result.outcome, 'not_started')
        anonymous.refresh_from_db()
        self.assertEqual(anonymous.is_finished, 2)
        self.assertEqual(ScanSlot.objects.filter(task_id=anonymous.pk).count(), 1)

    def test_stale_instance_save_cannot_rewrite_success_lifecycle(self):
        task = ScanTask.objects.create(
            task_name='旧实例', target_path='旧实例', parameter_config='[]',
            is_finished=2, execution_attempt='')
        stale = ScanTask.objects.get(pk=task.pk)
        result = life.settle_success(task.pk, '')
        self.assertTrue(result.ok)
        task.refresh_from_db()
        stale.is_finished = 1
        stale.execution_attempt = 'old-token'
        stale.settled_execution_attempt = 'old-settled'
        stale.save()
        task.refresh_from_db()
        self.assertEqual((task.is_finished, task.execution_attempt,
                          task.settled_execution_attempt), (1, '', ''))
        stale.is_finished = 2
        stale.save()
        task.refresh_from_db()
        self.assertEqual(task.is_finished, 1)


class DeliveryCommitBoundaryTests(TransactionTestCase):
    def pending(self, label, path, content):
        task = ScanTask.objects.create(
            task_name=label, target_path=label, parameter_config='[]',
            is_finished=2, execution_attempt='a' + str(ScanTask.objects.count() + 1))
        token = task.execution_attempt
        self.assertTrue(export.stage_task_export(
            '书', 'sid', 'csv', str(path), None, task.pk, token,
            writer=lambda **kwargs: open(kwargs['filename'], 'wb').write(content)))
        task.refresh_from_db()
        return task, token

    def state(self, task):
        task.refresh_from_db()
        return (task.is_finished, task.export_status,
                bool(task.export_pending_path and os.path.isfile(task.export_pending_path)))

    def test_outer_transaction_rollback_defers_file_delivery(self):
        with TemporaryDirectory() as td:
            path = os.path.join(td, 'out.csv')
            with open(path, 'wb') as fh:
                fh.write(b'before')
            task, token = self.pending('回滚', path, b'after')
            with transaction.atomic():
                result = life.settle_success(task.pk, token)
                self.assertTrue(result.ok)
                transaction.set_rollback(True)
            self.assertEqual(self.state(task), (2, 'pending', True))
            with open(path, 'rb') as fh:
                self.assertEqual(fh.read(), b'before')

    def test_same_timestamp_retry_and_interrupted_new_owner_protected(self):
        with TemporaryDirectory() as td:
            path = os.path.join(td, 'same.csv')
            old, old_token = self.pending('前一份', path, b'first')
            new, new_token = self.pending('后一份', path, b'second')
            for item in (old, new):
                os.utime(item.export_pending_path, (1700000000, 1700000000))
            with patch.object(export.os, 'replace',
                              side_effect=PermissionError('交付时无法写入')):
                life.settle_success(old.pk, old_token)
            self.assertEqual(self.state(old), (1, 'failed', True))
            self.assertTrue(life.settle_success(new.pk, new_token).ok)
            with open(path, 'rb') as fh:
                self.assertEqual(fh.read(), b'second')
            self.assertFalse(export.retry_task_export(old.pk))
            with open(path, 'rb') as fh:
                self.assertEqual(fh.read(), b'second')

            path2 = os.path.join(td, 'interrupt.csv')
            older, older_token = self.pending('旧任务', path2, b'old')
            newer, newer_token = self.pending('新任务', path2, b'new')

            def interrupt(execute, sql, params, many, context):
                if (os.path.exists(path2) and sql.lstrip().upper().startswith('UPDATE')
                        and 'export_status' in sql and 'delivered' in str(params)):
                    raise RuntimeError('新成品确认中断')
                return execute(sql, params, many, context)

            with connection.execute_wrapper(interrupt):
                try:
                    life.settle_success(newer.pk, newer_token)
                except RuntimeError:
                    pass
                else:
                    self.fail('expected confirmation interruption')
            self.assertFalse(export.retry_task_export(older.pk))
            with open(path2, 'rb') as fh:
                self.assertEqual(fh.read(), b'new')

    def test_failed_successor_keeps_current_delivered_and_retries(self):
        with TemporaryDirectory() as td:
            path = os.path.join(td, 'handoff.csv')
            first, first_token = self.pending('甲', path, b'first')
            second, second_token = self.pending('乙', path, b'second')
            native_replace = os.replace
            calls = []

            def hook(a, b):
                if not calls:
                    calls.append('first')
                    self.assertTrue(life.settle_success(
                        second.pk, second_token).ok)
                elif len(calls) == 1:
                    calls.append('successor-fail')
                    raise PermissionError('模拟后继交付失败')
                else:
                    calls.append('successor-retry')
                    return native_replace(a, b)
                return native_replace(a, b)

            with patch.object(export.os, 'replace', side_effect=hook):
                self.assertTrue(life.settle_success(
                    first.pk, first_token).ok)
            first.refresh_from_db()
            second.refresh_from_db()
            self.assertEqual(first.export_status, 'delivered')
            self.assertEqual(first.export_digest, export._file_sha256(path))
            self.assertIn(second.export_status, ('failed', 'pending'))
            self.assertTrue(os.path.isfile(second.export_pending_path))
            self.assertTrue(export.retry_task_export(second.pk))
            second.refresh_from_db()
            first.refresh_from_db()
            self.assertEqual(second.export_status, 'delivered')
            self.assertEqual(second.export_digest, export._file_sha256(path))
            self.assertEqual(open(path, 'rb').read(), b'second')
            self.assertEqual(first.export_status, 'failed')


class HistoryAndListTests(TestCase):
    def test_task_list_counts_match_task_rows_and_active_filter(self):
        project = Project.objects.create(project_name='列表口径')
        a = ScanTask.objects.create(project_id=project.pk, task_name='甲',
                                     target_path='book.txt', is_finished=1)
        b = ScanTask.objects.create(project_id=project.pk, task_name='乙',
                                     target_path='book.txt', is_finished=1)
        first = check_update_or_new_scanresult(
            a.pk, '9000', 'php', 'book.txt:1', '正文', '前文')
        check_update_or_new_scanresult(
            b.pk, '9000', 'php', 'book.txt:1', '正文', '后文')
        self.assertEqual([row['result_type'] for row in task_rows(a)], ['前文'])
        self.assertEqual([row['result_type'] for row in task_rows(b)], ['后文'])
        counts = task_result_counts([a.pk, b.pk])
        self.assertEqual(counts, {a.pk: (1, 0), b.pk: (1, 0)})
        ScanResultTask.objects.filter(pk=first.pk).update(
            verification_status='tp', is_active=False)
        self.assertEqual(task_result_counts([a.pk, b.pk]),
                         {a.pk: (0, 0), b.pk: (0, 0)})
        self.assertEqual(task_rows(a), [])
        self.assertEqual(task_rows(b), [])

    def test_archive_import_preserves_duplicate_original_analyses(self):
        from core import import_export as ie
        with TemporaryDirectory() as td:
            ws = os.path.join(td, 'ws')
            os.makedirs(ws)
            with patch.object(ie, 'WORKSPACE_ROOT', ws):
                with transaction.atomic():
                    source = Project.objects.create(
                        project_name='重复出现', project_hash='dup-source')
                    st = running_task('来源', source.pk, 'src-a')
                    row = VulnerabilityResult.from_match(
                        ('book.txt', 1, '书名'), '9000', 'php')
                    row.analysis = '归档原文'
                    row.chain = []
                    m.set_execution_attempt(st.pk, 'src-a')
                    persist_results(st.pk, 'demo', [row], ChainWriter(st.pk, None))
                    m.clear_execution_attempt(st.pk, 'src-a')
                    self.assertTrue(life.settle_success(st.pk, 'src-a').ok)
                    result = ScanResultTask.objects.get(scan_task_id=st.pk)
                    for text in ('归档原文', '归档原文', '归档原文补'):
                        ResultAnalysis.objects.create(
                            result=result, task_id=st.pk, analysis=text)
                    archive = ie.export_project(source.pk, output_dir=td)
                    transaction.set_rollback(True)
                target = Project.objects.create(
                    project_name='重复出现', project_hash='dup-source')
                local_task = running_task('目的', target.pk, 'loc-a')
                row = VulnerabilityResult.from_match(
                    ('book.txt', 1, '书名'), '9000', 'php')
                row.analysis = '本地后文'
                row.chain = []
                m.set_execution_attempt(local_task.pk, 'loc-a')
                persist_results(local_task.pk, 'demo', [row],
                                ChainWriter(local_task.pk, None))
                m.clear_execution_attempt(local_task.pk, 'loc-a')
                self.assertTrue(life.settle_success(local_task.pk, 'loc-a').ok)
                report = ie.import_project(archive, force=True)
                self.assertTrue(report['complete'])
                source_task = ScanTask.objects.filter(
                    project_id=target.pk).exclude(pk=local_task.pk).get()
                raw = list(ResultAnalysis.objects.filter(
                    result_id=ScanResultTask.objects.get(
                        scan_task_id=local_task.pk).pk,
                    task_id=source_task.pk).order_by('pk')
                    .values_list('analysis', flat=True))
                self.assertEqual(raw, ['归档原文', '归档原文', '归档原文补'])
                self.assertTrue(ie.import_project(archive, force=True)['complete'])
                self.assertEqual(ResultAnalysis.objects.filter(
                    task_id=source_task.pk).count(), 3)

    def test_two_incremental_archives_reuse_source_task_mapping(self):
        from core import import_export as ie
        with TemporaryDirectory() as td:
            ws = os.path.join(td, 'ws')
            os.makedirs(ws)
            with patch.object(ie, 'WORKSPACE_ROOT', ws):
                with transaction.atomic():
                    source = Project.objects.create(
                        project_name='增量', project_hash='inc-source')
                    sa = running_task('来源甲', source.pk, 'src-a')
                    row = VulnerabilityResult.from_match(
                        ('book.txt', 1, '书名'), '9000', 'php')
                    row.analysis = '来源甲'
                    row.chain = []
                    m.set_execution_attempt(sa.pk, 'src-a')
                    persist_results(sa.pk, 'demo', [row], ChainWriter(sa.pk, None))
                    m.clear_execution_attempt(sa.pk, 'src-a')
                    self.assertTrue(life.settle_success(sa.pk, 'src-a').ok)
                    first_raw = ie.export_project(source.pk, output_dir=td)
                    first = os.path.join(td, 'first.tar.gz')
                    shutil.copyfile(first_raw, first)
                    sb = running_task('来源乙', source.pk, 'src-b')
                    row2 = VulnerabilityResult.from_match(
                        ('book.txt', 2, '书名'), '9000', 'php')
                    row2.analysis = '来源乙'
                    row2.chain = []
                    m.set_execution_attempt(sb.pk, 'src-b')
                    persist_results(sb.pk, 'demo', [row2], ChainWriter(sb.pk, None))
                    m.clear_execution_attempt(sb.pk, 'src-b')
                    self.assertTrue(life.settle_success(sb.pk, 'src-b').ok)
                    second = ie.export_project(source.pk, output_dir=td)
                    transaction.set_rollback(True)
                target = Project.objects.create(
                    project_name='增量', project_hash='inc-source')
                local_task = running_task('本地', target.pk, 'loc-a')
                row = VulnerabilityResult.from_match(
                    ('book.txt', 9, '书名'), '9000', 'php')
                row.analysis = '本地记录'
                row.chain = []
                m.set_execution_attempt(local_task.pk, 'loc-a')
                persist_results(local_task.pk, 'demo', [row],
                                ChainWriter(local_task.pk, None))
                m.clear_execution_attempt(local_task.pk, 'loc-a')
                self.assertTrue(life.settle_success(local_task.pk, 'loc-a').ok)
                counts = []
                for archive in (first, first, second, second):
                    report = ie.import_project(archive, force=True)
                    self.assertTrue(report['complete'])
                    counts.append(ScanTask.objects.filter(
                        project_id=target.pk).count())
                self.assertEqual(counts, [2, 2, 3, 3])
                self.assertTrue(ScanTask.objects.filter(
                    project_id=target.pk, pk=local_task.pk).exists())
                self.assertFalse(ScanTask.objects.filter(
                    project_id=target.pk, pk=local_task.pk)
                    .exclude(task_name='本地').exists())


class ConsoleAndConcurrencyTests(TestCase):
    def test_console_publishes_once(self):
        from core import console
        task = queued('控制台')
        obj = console.KunlunInterpreter.__new__(console.KunlunInterpreter)
        obj.current_mode = 'scan'
        obj.result_help = ''
        obj.scan_options = {
            'target': 'synthetic', 'format': 'json', 'output': '',
            'rule_id': None, 'language': 'php', 'tamper': None,
            'black_path': None, 'is_without_precom': 0, 'is_debug': False,
            'log_name': '',
        }
        obj.check_scan_options = lambda: True
        obj.get_sacn_parameters = lambda: []
        real_publish = m.publish_task_results
        publish = Mock(wraps=real_publish)
        with patch.object(console, 'get_mainstr_from_filename', return_value='控制台'), \
                patch.object(console.cli, 'check_scantask', return_value=task), \
                patch.object(console.cli, 'start'), \
                patch.object(console, 'Running'), \
                patch.object(console, 'publish_task_results', publish):
            obj.command_run()
        task.refresh_from_db()
        self.assertEqual(task.is_finished, 1)
        self.assertEqual(publish.call_count, 1)


class TwoDatabaseIdentityTests(TestCase):
    def create_task(self, name, version, project_id=0):
        task = ScanTask.objects.create(
            project_id=project_id, task_name=name, target_path='外库',
            parameter_config='[]', is_finished=2)
        token = '执行' + str(task.pk)
        ScanTask.objects.filter(pk=task.pk).update(execution_attempt=token)
        m.set_execution_attempt(task.pk, token)
        ctx = m.set_active_execution_task(task.pk)
        try:
            m.update_and_new_project_vendor(
                task.project_id, 'book', version, 'txt', 'lib')
        finally:
            m.reset_active_execution_task(ctx)
            m.clear_execution_attempt(task.pk, token)
        self.assertTrue(life.settle_success(task.pk, token).ok)
        task.refresh_from_db()
        return task

    def versions(self, pid):
        return [list(x) for x in ProjectVendors.objects.filter(
            project_id=pid).values_list('version', 'published_task_id')]

    def test_first_force_import_maps_source_runs_and_vendor_order(self):
        from core import import_export as ie
        with TemporaryDirectory() as td:
            ws = os.path.join(td, 'ws')
            os.makedirs(ws)
            with patch.object(ie, 'WORKSPACE_ROOT', ws):
                with transaction.atomic():
                    ScanTask.objects.create(
                        pk=98, task_name='填充', target_path='填充',
                        parameter_config='[]', is_finished=1)
                    a = self.create_task('外库', '7')
                    pack_raw = ie.export_project(a.project_id, output_dir=td)
                    pack = os.path.join(td, '甲.tar.gz')
                    shutil.copyfile(pack_raw, pack)
                    b = self.create_task('外库', '5', a.project_id)
                    allpkg_raw = ie.export_project(a.project_id, output_dir=td)
                    allpkg = os.path.join(td, '甲乙.tar.gz')
                    shutil.copyfile(allpkg_raw, allpkg)
                    transaction.set_rollback(True)
                report = ie.import_project(pack, force=True)
                pid = report['new_project_id']
                tasks = list(ScanTask.objects.filter(project_id=pid)
                             .values_list('pk', flat=True))
                self.assertEqual(len(tasks), 1)
                self.assertEqual(self.versions(pid), [['7', tasks[0]]])
                seq = []
                for archive in (pack, allpkg, allpkg):
                    result = ie.import_project(archive, force=True)
                    seq.append((result['new_project_id'],
                                ScanTask.objects.filter(
                                    project_id=result['new_project_id']).count()))
                self.assertEqual(seq, [(pid, 1), (pid, 2), (pid, 2)])
                imported_ids = sorted(ScanTask.objects.filter(
                    project_id=pid).values_list('pk', flat=True))
                self.assertEqual(self.versions(pid),
                                 [['5', imported_ids[1]]])
                local = self.create_task('外库', '2', pid)
                self.assertEqual(self.versions(pid), [['2', local.pk]])
                # 晚到旧包不得把目标库较新声明回退。
                from web.index.models import ImportBatch
                ImportBatch.objects.filter(
                    archive_digest=ie._file_digest(pack),
                    target_project_id=pid).delete()
                ie.import_project(pack, force=True)
                self.assertEqual(self.versions(pid), [['2', local.pk]])
                self.assertEqual(ScanTask.objects.filter(
                    project_id=pid).count(), 3)

    def test_late_foreign_archives_do_not_override_newer_local_task(self):
        from core import import_export as ie
        with TemporaryDirectory() as td:
            ws = os.path.join(td, 'ws')
            os.makedirs(ws)
            with patch.object(ie, 'WORKSPACE_ROOT', ws):
                with transaction.atomic():
                    ScanTask.objects.create(
                        pk=98, task_name='填充', target_path='填充',
                        parameter_config='[]', is_finished=1)
                    a = self.create_task('外库', '7')
                    pack_raw = ie.export_project(a.project_id, output_dir=td)
                    pack = os.path.join(td, '甲.tar.gz')
                    shutil.copyfile(pack_raw, pack)
                    self.create_task('外库', '5', a.project_id)
                    allpkg_raw = ie.export_project(a.project_id, output_dir=td)
                    allpkg = os.path.join(td, '甲乙.tar.gz')
                    shutil.copyfile(allpkg_raw, allpkg)
                    transaction.set_rollback(True)
                local = self.create_task('外库', '2')
                pid = local.project_id
                for archive in (pack, allpkg):
                    report = ie.import_project(archive, force=True)
                    self.assertEqual(report['new_project_id'], pid)
                    self.assertEqual(self.versions(pid), [['2', local.pk]])
                # 去掉任务时间证据的旧包不能凭导入时编号覆盖当前版本。
                extracted = os.path.join(td, 'extracted')
                os.makedirs(extracted)
                with tarfile.open(allpkg, 'r:gz') as tar:
                    tar.extractall(extracted)
                tasks_path = os.path.join(extracted, 'db', 'scantasks.json')
                with open(tasks_path, encoding='utf8') as fh:
                    tasks_data = json.load(fh)
                for item in tasks_data:
                    item.pop('created_at', None)
                    item.pop('finished_at', None)
                    item.pop('ordering_time_valid', None)
                with open(tasks_path, 'w', encoding='utf8') as fh:
                    json.dump(tasks_data, fh, ensure_ascii=False)
                from web.index.models import ImportTaskMap
                ImportTaskMap.objects.filter(project_id=pid).delete()
                tampered = os.path.join(td, 'no-time.tar.gz')
                with tarfile.open(tampered, 'w:gz') as tar:
                    for entry in os.listdir(extracted):
                        tar.add(os.path.join(extracted, entry), arcname=entry)
                ie.import_project(tampered, force=True)
                self.assertEqual(self.versions(pid), [['2', local.pk]])

    def test_vendor_without_source_task_mapping_is_reported_not_adopted(self):
        from core import import_export as ie
        with TemporaryDirectory() as td:
            ws = os.path.join(td, 'ws')
            os.makedirs(ws)
            with patch.object(ie, 'WORKSPACE_ROOT', ws):
                with transaction.atomic():
                    source = self.create_task('缺证外库', '3')
                    archive_raw = ie.export_project(
                        source.project_id, output_dir=td)
                    transaction.set_rollback(True)
                extracted = os.path.join(td, 'extracted')
                os.makedirs(extracted)
                with tarfile.open(archive_raw, 'r:gz') as tar:
                    tar.extractall(extracted)
                vendors_path = os.path.join(extracted, 'db', 'vendors.json')
                with open(vendors_path, encoding='utf8') as fh:
                    vendors_data = json.load(fh)
                vendors_data[0]['published_task_id'] = 99999
                with open(vendors_path, 'w', encoding='utf8') as fh:
                    json.dump(vendors_data, fh, ensure_ascii=False)
                tampered = os.path.join(td, 'tampered.tar.gz')
                with tarfile.open(tampered, 'w:gz') as tar:
                    for entry in os.listdir(extracted):
                        tar.add(os.path.join(extracted, entry), arcname=entry)
                before = (Project.objects.count(), ScanTask.objects.count(), ProjectVendors.objects.count())
                for action in (ie.preview_import_project, ie.import_project):
                    with self.assertRaisesRegex(ValueError, '归档引用越界'):
                        action(tampered, force=True)
                    self.assertEqual(before, (Project.objects.count(), ScanTask.objects.count(),
                                              ProjectVendors.objects.count()))


    def test_legacy_vendor_without_snapshot_keeps_missing_source_evidence(self):
        from core import import_export as ie
        with TemporaryDirectory() as td, patch.object(ie, 'WORKSPACE_ROOT', td):
            with transaction.atomic():
                source = ScanTask.objects.create(
                    pk=99999, task_name='旧包无快照', target_path='旧包无快照',
                    parameter_config='[]', is_finished=1)
                ProjectVendors.objects.create(
                    project_id=source.project_id, name='book', language='txt',
                    version='3', published_task_id=source.pk)
                archive = ie.export_project(source.project_id, output_dir=td)
                transaction.set_rollback(True)
            preview = ie.preview_import_project(archive, force=True)
            report = ie.import_project(archive, force=True)
            pid = report['new_project_id']
            self.assertFalse(report['complete'])
            self.assertTrue(any(
                item.get('old_published_task_id') == 99999
                for item in report['missing_evidence']))
            self.assertEqual(self.versions(pid), [['3', 0]])
            self.assertIn(preview['missing_evidence'][0], report['missing_evidence'])


class IndependentConnectionSlotTests(TransactionTestCase):
    def test_two_connections_compete_for_one_slot(self):
        tasks = [queued('连接一'), queued('连接二')]
        barrier = threading.Barrier(2)
        results = []

        def worker(task_id):
            try:
                connections.close_all()
                barrier.wait(timeout=10)
                result = life.claim_task(task_id, max_concurrency=1)
                results.append(result.outcome)
            except Exception as exc:
                results.append(type(exc).__name__)
            finally:
                connections.close_all()

        threads = [threading.Thread(target=worker, args=(t.pk,)) for t in tasks]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=20)
        self.assertEqual(sorted(results), ['claimed', 'no_slot'])
        self.assertEqual(ScanSlot.objects.exclude(task_id=None).count(), 1)
