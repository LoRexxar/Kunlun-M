"""首轮验收返修回归：标准/直接写入、归档分诊、完整证据继承、启动前取消。"""
import json
import os
import tarfile
import tempfile
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from django.db import transaction
from django.test import RequestFactory, TestCase
from django.utils import timezone

from Kunlun_M.const import VulnerabilityResult
from tests import test_archived_receipts as packages
from core import import_export
from core import vendors
from web.api import views
from web.backend.views import exportresult
from web.index import scan_dispatcher as dispatcher
from web.index.models import (ArchivedResultReceipt, Project, ResultAiTriage,
                              ScanResultTask, ScanSlot, ScanTask, TaskResultStage,
                              TaintChain, check_update_or_new_scanresult,
                              publish_task_results, result_identity,
                              save_ai_verdict)
from web.result_chains import ChainWriter
from web.result_occurrences import persist_results
from web.task_results import task_rows


def make_row(analysis='说明甲', line=7, code='普通文案'):
    row = VulnerabilityResult()
    row.id, row.language = '12', 'text'
    row.file_path, row.line_number = '普通.txt', line
    row.code_content, row.analysis, row.is_unconfirm = code, analysis, False
    return row


class ResultPublicationReworkTests(TestCase):
    def setUp(self):
        self.project = Project.objects.create(project_name='返修发布')
        self.task = ScanTask.objects.create(
            project_id=self.project.pk, task_name='运行',
            target_path='target', is_finished=2)
        self.factory = RequestFactory()

    def export(self, task, fmt='json'):
        request = self.factory.get('/', {'format': fmt, 'apitoken': 'local-test'})
        request.user = SimpleNamespace(is_authenticated=True)
        with patch('web.index.controller.API_TOKEN', 'local-test'):
            return exportresult(request, task.pk)

    def test_direct_running_write_preserves_active_and_publishes(self):
        # 两种编号不同的夹具：暂存编号与发布后的结果主键不同。
        TaskResultStage.objects.create(id=500, task_id=999, sequence=1, params_json='{}')
        stage = check_update_or_new_scanresult(
            self.task.pk, '1000', 'php', '普通.php:7', '普通文案', '直接说明',
            is_active=False)
        self.assertIsInstance(stage, TaskResultStage)
        self.assertEqual(stage.pk, 501)
        params = json.loads(stage.params_json)
        self.assertIs(params['is_active'], False)
        task = self.task
        task.is_finished = 1
        task.save(update_fields=['is_finished'])
        result = ScanResultTask.objects.get(scan_task_id=task.pk)
        self.assertNotEqual(result.pk, stage.pk)
        self.assertIs(result.is_active, False)
        self.assertEqual(result.result_type, '直接说明')

    def test_vendor_staged_chain_uses_published_result_id(self):
        TaskResultStage.objects.create(id=700, task_id=999, sequence=1, params_json='{}')
        vendor = SimpleNamespace(
            id=55, affected_versions='1.0', reference='vendor-ref',
            title='组件漏洞', description='组件描述')
        with patch.object(vendors, 'get_vendor_vul_by_name', return_value=[vendor]):
            vendors.check_and_save_result(self.task.pk, 'php', '厂商', '1.0')
        stage = TaskResultStage.objects.get(task_id=self.task.pk)
        self.assertEqual(stage.pk, 701)
        self.assertEqual(json.loads(stage.chain_json)[0]['node_name'], '组件漏洞')
        self.assertEqual(TaintChain.objects.filter(scan_task=self.task.pk).count(), 0)
        self.task.is_finished = 1
        self.task.save(update_fields=['is_finished'])
        result = ScanResultTask.objects.get(scan_task_id=self.task.pk)
        self.assertNotEqual(result.pk, stage.pk)
        chain = TaintChain.objects.get(scan_task=self.task.pk)
        self.assertEqual(chain.vul_result, result.pk)
        self.assertEqual(chain.node_label, 'sca_scan')
        self.assertEqual(chain.node_name, '组件漏洞')

    def test_task_save_publish_failure_rolls_back_and_retries(self):
        persist_results(self.task.pk, '', [make_row()], ChainWriter(self.task.pk, None))
        stage = TaskResultStage.objects.get(task_id=self.task.pk)
        with patch('web.index.models.ScanResultTask.objects.bulk_create',
                   side_effect=RuntimeError('模拟保存失败')):
            self.task.is_finished = 1
            with self.assertRaises(RuntimeError):
                self.task.save(update_fields=['is_finished'])
        self.task.refresh_from_db()
        stage.refresh_from_db()
        self.assertEqual((self.task.is_finished, stage.published,
                          ScanResultTask.objects.count()), (2, False, 0))
        self.task.is_finished = 1
        self.task.save(update_fields=['is_finished'])
        self.task.refresh_from_db()
        stage.refresh_from_db()
        self.assertEqual((self.task.is_finished, stage.published,
                          ScanResultTask.objects.count()), (1, True, 1))
        first_id = stage.published_result_id
        self.assertEqual(publish_task_results(self.task.pk), 0)
        self.task.save(update_fields=['is_finished'])
        self.assertEqual(ScanResultTask.objects.count(), 1)
        self.assertEqual(ScanResultTask.objects.get().pk, first_id)

    def test_late_write_after_failed_task_keeps_published_data(self):
        ok_task = ScanTask.objects.create(
            project_id=self.project.pk, task_name='成功', target_path='target',
            is_finished=1)
        original = check_update_or_new_scanresult(
            ok_task.pk, '1000', 'php', '普通.php:7', '普通文案', '原始说明')
        ScanResultTask.objects.filter(pk=original.pk).update(
            verification_status='fp', verification_notes='人工结论')
        before = list(ScanResultTask.objects.filter(pk=original.pk).values())
        failed = ScanTask.objects.create(
            project_id=self.project.pk, task_name='失败', target_path='target',
            is_finished=0)
        self.assertIsNone(check_update_or_new_scanresult(
            failed.pk, '1000', 'php', '普通.php:7', '普通文案', '迟到的说明'))
        self.assertEqual(list(ScanResultTask.objects.filter(pk=original.pk).values()), before)
        row = task_rows(ok_task)[0]
        self.assertEqual((row['result_type'], row['verification_status'],
                          row['verification_notes']), ('原始说明', 'fp', '人工结论'))
        response = self.export(ok_task)
        self.assertEqual(response.status_code, 200)
        payload = json.loads(response.content)
        self.assertEqual(payload['message'][0]['result_type'], '原始说明')

    def test_stale_running_object_cannot_settle_terminal_task(self):
        ok_task = ScanTask.objects.create(
            project_id=self.project.pk, task_name='原始成功', target_path='target',
            is_finished=1)
        original = check_update_or_new_scanresult(
            ok_task.pk, '1000', 'php', '普通.php:7', '普通文案', '原始说明')
        for terminal, partial in ((0, True), (-1, False)):
            running = ScanTask.objects.create(
                project_id=self.project.pk, task_name='运行{}'.format(terminal),
                target_path='target', is_finished=2)
            persist_results(running.pk, '', [make_row('新摘要')],
                            ChainWriter(running.pk, None))
            stale = ScanTask.objects.get(pk=running.pk)
            ScanTask.objects.filter(pk=running.pk).update(
                is_finished=terminal, exit_code=-1, error_message='终态错误')
            stale.is_finished = 1
            if partial:
                stale.save(update_fields=['is_finished'])
            else:
                stale.save()
            running.refresh_from_db()
            self.assertEqual((running.is_finished, running.exit_code,
                              running.error_message), (terminal, -1, '终态错误'))
            stage = TaskResultStage.objects.get(task_id=running.pk)
            self.assertFalse(stage.published)
            master = ScanResultTask.objects.get(pk=original.pk)
            self.assertEqual((master.scan_task_id, master.result_type),
                             (ok_task.pk, '原始说明'))
        console_task = ScanTask.objects.create(
            project_id=self.project.pk, task_name='控制台', target_path='target')
        console_task.is_finished = 1
        console_task.save()
        console_task.refresh_from_db()
        self.assertEqual(console_task.is_finished, 1)


class ArchiveTriageReworkTests(TestCase):
    def snapshot(self, project, tasks, result):
        return (
            list(Project.objects.filter(pk=project.pk).values()),
            list(ScanTask.objects.filter(pk__in=tasks).order_by('pk').values()),
            list(ScanResultTask.objects.filter(pk=result.pk).values()),
            list(ResultAiTriage.objects.filter(result=result).order_by('pk').values()),
        )

    def test_archive_roundtrip_keeps_triage_mapping_and_identity(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as root:
            src_ws = os.path.join(root, 'src_ws')
            dst_ws = os.path.join(root, 'dst_ws')
            os.makedirs(src_ws)
            os.makedirs(dst_ws)
            project = Project.objects.create(
                project_name='归档返修', project_hash='archive-rework-hash')
            base_time = timezone.now()
            first = ScanTask.objects.create(
                project_id=project.pk, task_name='五', target_path='target',
                is_finished=1, created_at=base_time - timedelta(minutes=2))
            second = ScanTask.objects.create(
                project_id=project.pk, task_name='六', target_path='target',
                is_finished=1, created_at=base_time - timedelta(minutes=1))
            original = check_update_or_new_scanresult(
                first.pk, '1000', 'php', '普通.php:7', '普通文案', '说明甲')
            ScanResultTask.objects.filter(pk=original.pk).update(
                verification_status='fp', verification_notes='人工保留')
            save_ai_verdict(original, 'fp', 'high', '沿用理由', '', 'keep')
            inherited = check_update_or_new_scanresult(
                second.pk, '1000', 'php', '普通.php:7', '普通文案', '说明甲')
            self.assertEqual(inherited.pk, original.pk)
            original.refresh_from_db()
            self.assertTrue(original.ai_inherited)
            self.assertEqual(original.ai_source_task_id, first.pk)
            old_hash = original.vul_hash
            before = self.snapshot(project, [first.pk, second.pk], original)
            with patch.object(import_export, 'WORKSPACE_ROOT', src_ws):
                archive = import_export.export_project(project.id, output_dir=root)
            with tarfile.open(archive, 'r:gz') as tar:
                self.assertIn('db/ai_triages.json', tar.getnames())
            with patch.object(import_export, 'WORKSPACE_ROOT', dst_ws):
                report = import_export.import_project(archive)
            self.assertTrue(report['complete'], report)
            self.assertEqual(report['ai_triages_imported'], 2)
            self.assertEqual(report['missing_evidence'], [])
            self.assertEqual(self.snapshot(project, [first.pk, second.pk], original), before)
            new_project_id = report['new_project_id']
            self.assertNotEqual(new_project_id, project.id)
            new_tasks = list(ScanTask.objects.filter(project_id=new_project_id).order_by('pk'))
            self.assertEqual(len(new_tasks), 2)
            new_first, new_second = new_tasks
            new_result = ScanResultTask.objects.get(scan_project_id=new_project_id)
            self.assertNotEqual(new_result.vul_hash, old_hash)
            self.assertEqual(new_result.vul_hash, result_identity(
                new_project_id, '1000', 'php', '普通.php:7', '普通文案'))
            records = {r.task_id: r for r in ResultAiTriage.objects.filter(result=new_result)}
            self.assertEqual(set(records), {new_first.pk, new_second.pk})
            self.assertEqual((records[new_first.pk].ai_verdict,
                              records[new_first.pk].source_task_id,
                              records[new_first.pk].inherited,
                              records[new_first.pk].needs_review),
                             ('fp', new_first.pk, False, False))
            self.assertEqual((records[new_second.pk].ai_verdict,
                              records[new_second.pk].source_task_id,
                              records[new_second.pk].inherited,
                              records[new_second.pk].needs_review),
                             ('fp', new_first.pk, True, False))
            row_first = task_rows(new_first)[0]
            row_second = task_rows(new_second)[0]
            self.assertEqual((row_first['ai_verdict'], row_first['ai_source_task_id'],
                              row_first['ai_inherited']), ('fp', new_first.pk, False))
            self.assertEqual((row_second['ai_verdict'], row_second['ai_source_task_id'],
                              row_second['ai_inherited']), ('fp', new_first.pk, True))
            # 导入项目下同一事实再次写入仍是一个身份并保留人工标签。
            next_task = ScanTask.objects.create(
                project_id=new_project_id, task_name='后续', target_path='target',
                is_finished=1)
            again = check_update_or_new_scanresult(
                next_task.pk, '1000', 'php', '普通.php:7', '普通文案', '说明甲')
            self.assertEqual(again.pk, new_result.pk)
            self.assertEqual(ScanResultTask.objects.filter(
                scan_project_id=new_project_id).count(), 1)
            again.refresh_from_db()
            self.assertEqual((again.verification_status, again.verification_notes),
                             ('fp', '人工保留'))

    def import_without_proof(self, archive, root, *, pre_receipts=False):
        # 旧包保留展示值、原摘要和判定，只缺发布时才有的差量。
        def legacy(name, rows):
            if name == 'db/results.json':
                row, = rows
                self.assertTrue(row.pop('identity_proof'))
            if pre_receipts:
                if name == 'manifest.json':
                    rows.pop('receipt_count')
                if name == 'db/receipts.json':
                    return False

        self.root = Path(root)
        old = packages.ArchivedReceiptTests.variant(self, archive, '缺证旧包', legacy)
        preview = import_export.preview_import_project(old)
        report = import_export.import_project(old)
        for record in (preview, report):
            self.assertFalse(record['complete'])
            self.assertTrue(record['incomplete'])
            self.assertFalse(record['snapshot_complete'])
            self.assertFalse(record['history_complete'])
            self.assertTrue(record['missing_evidence'])
            self.assertEqual(record['receipts_missing'], 0 if pre_receipts else 1)
        self.assertEqual(preview['missing_evidence'], report['missing_evidence'])
        self.assertEqual(preview['receipts_expected'], report['receipts_expected'])
        self.assertEqual(preview['receipts_complete'], report['receipts_complete'])
        self.assertEqual(report['receipts_expected'], 0 if pre_receipts else 1)
        self.assertFalse(report['snapshot_complete'])
        self.assertEqual(report['receipts_imported'], 0)
        self.assertEqual(len(report['isolated_results']), 1)
        self.assertFalse(ArchivedResultReceipt.objects.filter(project_id=report['new_project_id']).exists())
        isolated = ScanResultTask.objects.get(scan_project_id=report['new_project_id'])
        self.assertNotEqual(isolated.vul_hash, result_identity(
            report['new_project_id'], '1000', 'php', '普通.php:7', isolated.source_code))
        return report

    def test_legacy_display_without_receipt_section_has_no_identity_proof(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as root, patch.object(
                import_export, 'WORKSPACE_ROOT', os.path.join(root, 'ws')):
            project = Project.objects.create(project_name='旧来源', project_hash='old-source')
            task = ScanTask.objects.create(project_id=project.pk, task_name='旧版',
                                           target_path='target', is_finished=1)
            check_update_or_new_scanresult(
                task.pk, '1000', 'php', '普通.php:7', '第一行\n第二行', '说明')
            archive = import_export.export_project(project.id, output_dir=root)
            self.import_without_proof(archive, root, pre_receipts=True)

    def check_single_roundtrip(self, text, plain, occurrence=None):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as root, patch.object(
                import_export, 'WORKSPACE_ROOT', os.path.join(root, 'ws')):
            with transaction.atomic():
                project = Project.objects.create(pk=81, project_name='发布', project_hash='published')
                task = ScanTask.objects.create(pk=91, project_id=project.pk, task_name='原任务',
                                               target_path='target', is_finished=1)
                extra = {'occurrence': occurrence} if occurrence else {}
                item = check_update_or_new_scanresult(
                    task.pk, '1000', 'php', '普通.php:7', text, '说明', **extra)
                stage = TaskResultStage.objects.get(task_id=task.pk, published=True,
                                                    published_result_id=item.pk, batch__producer='single')
                params = json.loads(stage.params_json)
                self.assertEqual(params['source_code'], text)
                self.assertEqual(params['occurrence'], list(occurrence) if occurrence else None)
                self.assertEqual(item.vul_hash, result_identity(
                    project.pk, '1000', 'php', '普通.php:7', text, occurrence))
                ScanResultTask.objects.filter(pk=item.pk).update(
                    verification_status='fp', verified_by='复核员', verification_notes='人工原判',
                    ai_verdict='fp', ai_reasoning='自动原判')
                package = import_export.export_project(project.pk, output_dir=root)
                with tarfile.open(package) as tar:
                    self.assertTrue(json.load(tar.extractfile('manifest.json'))['complete'])
                    source, = json.load(tar.extractfile('db/results.json'))
                    self.assertTrue(source['identity_proof'])
                transaction.set_rollback(True)
            self.assertFalse(Project.objects.exists())
            preview = import_export.preview_import_project(package)
            report = import_export.import_project(package)
            for record in (preview, report):
                self.assertEqual(record['receipts_expected'], 1)
                self.assertTrue(record['receipts_complete'])
                self.assertEqual(record['receipts_missing'], 0)
                self.assertEqual(record['missing_evidence'], [])
            for key in ('complete', 'snapshot_complete', 'history_complete'):
                self.assertTrue(report[key], report)
            self.assertFalse(report['incomplete'])
            self.assertEqual(report['isolated_results'], [])
            self.assertEqual(report['receipts_imported'], 1)
            pid = report['new_project_id']
            self.assertNotEqual(pid, project.pk)
            owner = ScanTask.objects.get(project_id=pid)
            saved = ScanResultTask.objects.get(scan_project_id=pid)
            self.assertEqual(saved.scan_task_id, owner.pk)
            self.assertNotEqual(saved.vul_hash, item.vul_hash)
            self.assertEqual(saved.vul_hash, result_identity(
                pid, '1000', 'php', '普通.php:7', text, occurrence))
            self.assertFalse(TaskResultStage.objects.exists())
            receipt = ArchivedResultReceipt.objects.get(project_id=pid)
            self.assertEqual((receipt.task_id, receipt.result_id), (owner.pk, saved.pk))
            later = ScanTask.objects.create(project_id=pid, task_name='后续',
                                            target_path='target', is_finished=1)
            new = check_update_or_new_scanresult(
                later.pk, '1000', 'php', '普通.php:7', plain, '说明')
            saved.refresh_from_db()
            new.refresh_from_db()
            self.assertNotEqual(saved.pk, new.pk)
            self.assertEqual(new.vul_hash, result_identity(pid, '1000', 'php', '普通.php:7', plain))
            self.assertEqual(ScanResultTask.objects.filter(scan_project_id=pid).count(), 2)
            self.assertEqual((saved.verification_status, saved.verified_by, saved.verification_notes,
                              saved.ai_verdict, saved.ai_reasoning), ('fp', '复核员', '人工原判', 'fp', '自动原判'))
            self.assertEqual((new.verification_status, new.verified_by, new.verification_notes,
                              new.ai_verdict, new.ai_reasoning), ('', '', '', '', ''))
            self.assertEqual(ResultAiTriage.objects.get(result=saved, task_id=owner.pk).ai_verdict, 'fp')
            self.assertFalse(ResultAiTriage.objects.filter(result=new).exists())

    def test_single_proven_newline(self):
        self.check_single_roundtrip('第一行\n第二行', '第一行 第二行')

    def test_single_proven_truncation(self):
        self.check_single_roundtrip('甲' * 200 + '尾', '甲' * 200)

    def test_single_proven_position(self):
        self.check_single_roundtrip('短文案', '短文案', ('line', '普通.php', 2, 0))

    def test_unreconstructable_identity_reports_missing_evidence(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as root:
            ws = os.path.join(root, 'ws')
            os.makedirs(ws)
            project = Project.objects.create(
                project_name='截断缺证', project_hash='truncated-hash')
            task = ScanTask.objects.create(
                project_id=project.pk, task_name='截断', target_path='target',
                is_finished=1)
            check_update_or_new_scanresult(
                task.pk, '1000', 'php', '普通.php:7', '第一行\n第二行', '说明')
            with patch.object(import_export, 'WORKSPACE_ROOT', ws):
                archive = import_export.export_project(project.id, output_dir=root)
                report = self.import_without_proof(archive, root)
            self.assertFalse(report['complete'], report)
            self.assertTrue(report['missing_evidence'])
            self.assertTrue(report['incomplete'])

    def test_unresolved_identity_is_isolated_from_future_short_text(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as root:
            ws = os.path.join(root, 'ws')
            os.makedirs(ws)
            project = Project.objects.create(
                project_name='截断隔离', project_hash='isolated-hash')
            task = ScanTask.objects.create(
                project_id=project.pk, task_name='长文案', target_path='target',
                is_finished=1)
            long_a = '甲' * 200 + '尾'
            short_b = '甲' * 200
            imported_source = check_update_or_new_scanresult(
                task.pk, '1000', 'php', '普通.php:7', long_a, '说明')
            ScanResultTask.objects.filter(pk=imported_source.pk).update(
                verification_status='fp', verified_by='只核对了长文案',
                verification_notes='人工长文案', ai_verdict='fp',
                ai_reasoning='长文案自动结论')
            before = list(ScanResultTask.objects.filter(pk=imported_source.pk).values())
            with patch.object(import_export, 'WORKSPACE_ROOT', ws):
                archive = import_export.export_project(project.id, output_dir=root)
                report = self.import_without_proof(archive, root)
            self.assertFalse(report['complete'], report)
            self.assertTrue(report['missing_evidence'])
            self.assertEqual(len(report['isolated_results']), 1)
            self.assertEqual(list(ScanResultTask.objects.filter(
                pk=imported_source.pk).values()), before)
            new_project_id = report['new_project_id']
            new_task = ScanTask.objects.create(
                project_id=new_project_id, task_name='后续短文案',
                target_path='target', is_finished=1)
            isolated = ScanResultTask.objects.get(scan_project_id=new_project_id)
            short = check_update_or_new_scanresult(
                new_task.pk, '1000', 'php', '普通.php:7', short_b, '说明')
            self.assertNotEqual(short.pk, isolated.pk)
            self.assertEqual(ScanResultTask.objects.filter(
                scan_project_id=new_project_id).count(), 2)
            isolated.refresh_from_db()
            self.assertEqual((isolated.verification_status, isolated.verified_by,
                              isolated.verification_notes, isolated.ai_verdict),
                             ('fp', '只核对了长文案', '人工长文案', 'fp'))
            self.assertEqual((short.verification_status, short.verified_by,
                              short.verification_notes, short.ai_verdict),
                             ('', '', '', ''))

    def test_position_evidence_change_is_also_isolated(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as root:
            ws = os.path.join(root, 'ws')
            os.makedirs(ws)
            project = Project.objects.create(
                project_name='位置隔离', project_hash='position-hash')
            task = ScanTask.objects.create(
                project_id=project.pk, task_name='位置', target_path='target',
                is_finished=1)
            positional = check_update_or_new_scanresult(
                task.pk, '1000', 'php', '普通.php:7', '短文案', '说明',
                occurrence=('line', '普通.php', 2, 0))
            ScanResultTask.objects.filter(pk=positional.pk).update(
                verification_status='fp', verified_by='只核对位置')
            with patch.object(import_export, 'WORKSPACE_ROOT', ws):
                archive = import_export.export_project(project.id, output_dir=root)
                report = self.import_without_proof(archive, root)
            self.assertFalse(report['complete'], report)
            self.assertTrue(report['isolated_results'])
            new_project_id = report['new_project_id']
            new_task = ScanTask.objects.create(
                project_id=new_project_id, task_name='后续无位置',
                target_path='target', is_finished=1)
            imported = ScanResultTask.objects.get(scan_project_id=new_project_id)
            normal = check_update_or_new_scanresult(
                new_task.pk, '1000', 'php', '普通.php:7', '短文案', '说明')
            self.assertNotEqual(normal.pk, imported.pk)
            self.assertEqual(ScanResultTask.objects.filter(
                scan_project_id=new_project_id).count(), 2)
            imported.refresh_from_db()
            self.assertEqual(imported.verification_status, 'fp')
            self.assertEqual(normal.verification_status, '')


class AiEvidenceReworkTests(TestCase):
    def setUp(self):
        self.project = Project.objects.create(project_name='证据集合')
        self.seq = 0

    def new_task(self):
        self.seq += 1
        return ScanTask.objects.create(
            project_id=self.project.pk, task_name='任务{}'.format(self.seq),
            target_path='target', is_finished=2)

    def publish_rows(self, task, analyses, code='普通文案'):
        rows = [make_row(text, line=7, code=code) for text in analyses]
        persist_results(task.pk, '', rows, ChainWriter(task.pk, None))
        task.is_finished = 1
        task.save(update_fields=['is_finished'])
        return ScanResultTask.objects.get(scan_task_id=task.pk)

    def test_two_rounds_same_full_evidence_inherits_in_both_orders(self):
        first_task = self.new_task()
        first = self.publish_rows(first_task, ['说明甲', '说明乙'])
        ScanResultTask.objects.filter(pk=first.pk).update(
            verification_status='fp', verification_notes='人工保留')
        save_ai_verdict(first, 'fp', 'high', '原始理由', '', 'keep')
        first.refresh_from_db()
        version = first.ai_evidence_version
        for order in (['说明甲', '说明乙'], ['说明乙', '说明甲'],
                      ['说明乙', '说明甲', '说明乙']):
            task = self.new_task()
            result = self.publish_rows(task, order)
            result.refresh_from_db()
            self.assertEqual(result.pk, first.pk)
            self.assertEqual((result.ai_verdict, result.ai_reasoning,
                              result.ai_needs_review, result.ai_inherited,
                              result.ai_source_task_id, result.ai_evidence_version),
                             ('fp', '原始理由', False, True, first_task.pk, version),
                             order)
            self.assertEqual((result.verification_status, result.verification_notes),
                             ('fp', '人工保留'))
            self.assertEqual(task_rows(task)[0]['ai_verdict'], 'fp')

    def test_changed_evidence_marks_review_and_keeps_history(self):
        first_task = self.new_task()
        first = self.publish_rows(first_task, ['说明甲', '说明乙'])
        save_ai_verdict(first, 'fp', 'high', '原始理由', '', 'keep')
        changed_task = self.new_task()
        changed = self.publish_rows(changed_task, ['说明甲', '说明丙'])
        changed.refresh_from_db()
        self.assertEqual((changed.ai_verdict, changed.ai_reasoning,
                          changed.ai_needs_review), ('', '', True))
        old_row = task_rows(first_task)[0]
        self.assertEqual((old_row['ai_verdict'], old_row['ai_reasoning'],
                          old_row['ai_source_task_id']),
                         ('fp', '原始理由', first_task.pk))
        self.assertEqual(task_rows(changed_task)[0]['ai_needs_review'], True)

    def test_direct_write_orders_keep_full_evidence_inheritance(self):
        for order in (['说明甲', '说明乙'], ['说明乙', '说明甲']):
            self.project = Project.objects.create(project_name='直接' + order[0])
            first_task = ScanTask.objects.create(
                project_id=self.project.pk, task_name='直接一',
                target_path='target', is_finished=1)
            for text in ('说明甲', '说明乙'):
                result = check_update_or_new_scanresult(
                    first_task.pk, '1000', 'php', '普通.php:7', '普通文案', text)
            save_ai_verdict(result, 'fp', 'high', '直接理由', '', 'keep')
            version = result.ai_evidence_version
            second_task = ScanTask.objects.create(
                project_id=self.project.pk, task_name='直接二',
                target_path='target', is_finished=1)
            for text in order:
                inherited = check_update_or_new_scanresult(
                    second_task.pk, '1000', 'php', '普通.php:7', '普通文案', text)
            inherited.refresh_from_db()
            self.assertEqual((inherited.ai_verdict, inherited.ai_needs_review,
                              inherited.ai_inherited, inherited.ai_source_task_id,
                              inherited.ai_evidence_version),
                             ('fp', False, True, first_task.pk, version), order)


class DispatchReworkTests(TestCase):
    def test_cancel_during_target_check_does_not_start_original_task(self):
        project = Project.objects.create(project_name='启动前取消')
        first = ScanTask.objects.create(
            project_id=project.pk, task_name='十六', target_path='input',
            options_json=json.dumps({'language': 'python'}), is_finished=3)
        second = ScanTask.objects.create(
            project_id=project.pk, task_name='十七', target_path='input',
            options_json=json.dumps({'language': 'python'}), is_finished=3)
        request = RequestFactory().post('/', {'apitoken': 'local-test'})
        request.user = SimpleNamespace(is_authenticated=True)
        started, api_codes = [], []
        check_calls = []

        def check_target(path):
            check_calls.append(path)
            if len(check_calls) == 1:
                response = views.TaskCancelApiView.as_view()(request, task_id=first.pk)
                api_codes.append(json.loads(response.content)['code'])
            return None

        def popen(cmd, *args, **kwargs):
            started.append(int(cmd[cmd.index('--task-id') + 1]))
            return Mock(pid=92000 + len(started))

        def immediate_on_commit(fn, robust=False):
            return fn()

        with patch.object(dispatcher.settings, 'WEB_SCAN_MAX_CONCURRENCY', 1,
                          create=True), \
                patch.object(dispatcher, 'cleanup_packages'), \
                patch.object(dispatcher, '_check_target_too_large', side_effect=check_target), \
                patch.object(dispatcher.subprocess, 'Popen', side_effect=popen), \
                patch('web.api.views.transaction.on_commit', side_effect=immediate_on_commit):
            self.assertEqual(dispatcher.try_dispatch(), 0)
        self.assertEqual(api_codes, [200])
        self.assertEqual(started, [second.pk])
        first.refresh_from_db()
        second.refresh_from_db()
        self.assertEqual((first.is_finished, first.error_message),
                         (0, 'Cancelled by user.'))
        self.assertEqual((second.is_finished, second.pid), (2, 92001))
        self.assertEqual(list(ScanSlot.objects.filter(task_id__isnull=False)
                              .values_list('task_id', flat=True)), [second.pk])
