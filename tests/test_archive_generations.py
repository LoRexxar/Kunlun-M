"""以发布的原身份、人工判断和已知缺项为基准，跨两次空库核对。"""
import json
import tarfile
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from django.db import transaction
from django.test import TestCase

from core import import_export as archive
from Kunlun_M.const import VulnerabilityResult
from tests import test_archived_receipts as packages
from web.index.models import (ArchivedResultReceipt, Project, ScanResultTask, ScanTask,
                              TaskResultStage, TaskWriteBatch, result_identity)
from web.index.task_lifecycle import settle_success
from web.result_chains import ChainWriter
from web.result_occurrences import persist_results
from web.verdict_ledger import fold_status, record_event


class ArchiveGenerationTests(TestCase):
    variant = packages.ArchivedReceiptTests.variant

    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        workspace = patch.object(archive, 'WORKSPACE_ROOT', str(self.root / '工作区'))
        workspace.start()
        self.addCleanup(workspace.stop)

    def export(self, pid):
        return archive.export_project(pid, output_dir=str(self.root))

    @staticmethod
    def read(path, name='manifest'):
        with tarfile.open(path) as package:
            return json.load(package.extractfile(name + '.json'))

    def publish(self, texts, *, gaps=0):
        project = Project.objects.create(pk=81, project_name='读本', project_hash='reader')
        task = ScanTask.objects.create(pk=91, project_id=project.pk, task_name='读本',
                                       target_path='读本', parameter_config='[]', is_finished=2)
        rows = []
        for text in texts:
            row = VulnerabilityResult.from_match(('book.txt', 7, '标题'), '9000', 'php')
            row.code_content, row.analysis, row.chain = text, '题注', []
            rows.append(row)
        persist_results(task.pk, '读本', rows, ChainWriter(task.pk, None))
        self.assertTrue(settle_success(task.pk).ok)
        expected = {}
        for stage in TaskResultStage.objects.filter(published=True):
            code = json.loads(stage.params_json)['source_code']
            result = ScanResultTask.objects.get(pk=stage.published_result_id)
            self.assertEqual(result.vul_hash, self.key(81, code))
            label = 'fp' if code == texts[0] else 'tp'
            ScanResultTask.objects.filter(pk=result.pk).update(
                verification_status=label, verified_by=label, verification_notes='人工' + label)
            record_event(result.pk, '', label, 'human', actor=label, vul=result)
            expected[code] = label
        self.assertEqual(set(expected), set(texts))
        for n in range(gaps):
            ArchivedResultReceipt.objects.create(project_id=81, task_id=91, result_id=990 + n)
        return expected

    @staticmethod
    def key(pid, code):
        return result_identity(pid, '9000', 'php', 'book.txt:7', code)

    def check_package(self, path, expected, gaps):
        meta = self.read(path)
        self.assertEqual(meta['complete'], not gaps)
        self.assertEqual(meta['receipt_count'], len(expected))
        issues = [x for x in meta['scope_issues'] if x.get('section') == 'receipts']
        self.assertEqual(len(issues), gaps)
        self.assertTrue(all(x.get('reason') for x in issues))
        results = {x['id']: x for x in self.read(path, 'db/results')}
        tasks = {x['id']: x['task_name'] for x in self.read(path, 'db/scantasks')}
        pairs = self.read(path, 'db/receipts')
        self.assertCountEqual([(tasks[x['task_id']], results[x['result_id']]['vul_hash'])
                               for x in pairs],
                              [('读本', self.key(meta['project_id'], text)) for text in expected])
        return issues

    def check_report(self, report, valid, gaps):
        self.assertEqual(report['receipts_expected'], valid + gaps)
        self.assertEqual(report['receipts_missing'], gaps)
        self.assertEqual(report['receipts_complete'], not gaps)
        if not report.get('preview'):
            self.assertEqual(report['receipts_imported'], valid)
        if gaps or not report.get('preview'):
            self.assertEqual(report['history_complete'], not gaps)
            self.assertEqual(report['complete'], not gaps, report)

    def generations(self, texts, gaps=0):
        with transaction.atomic():
            expected = self.publish(texts, gaps=gaps)
            path = self.export(81)
            issues = self.check_package(path, expected, gaps)
            transaction.set_rollback(True)
        for generation in (1, 2):
            with transaction.atomic():
                self.assertFalse(Project.objects.exists())
                self.check_report(archive.preview_import_project(path, force=True), len(texts), gaps)
                for _ in range(2):
                    report = archive.import_project(path, force=True)
                    self.check_report(report, len(texts), gaps)
                    pid = report['new_project_id']
                    self.assertNotEqual(pid, 81)
                    self.assertEqual(ScanResultTask.objects.count(), len(texts))
                    for code, label in expected.items():
                        item = ScanResultTask.objects.get(vul_hash=self.key(pid, code))
                        self.assertEqual((item.verification_status, item.verified_by,
                                          item.verification_notes, fold_status(item.pk)),
                                         (label, label, '人工' + label, label))
                    self.assertFalse(TaskResultStage.objects.exists())
                    self.assertFalse(TaskWriteBatch.objects.exists())
                path = self.export(pid)
                self.assertCountEqual(issues, self.check_package(path, expected, gaps), generation)
                transaction.set_rollback(True)

    def test_short_control(self):
        self.generations(['短', '对照'])

    def test_exact_boundary(self):
        self.generations(['书' * 200, '对照'])

    def test_truncated(self):
        self.generations(['书' * 201, '对照'])

    def test_folded_lines(self):
        self.generations(['甲\n乙', '甲 乙', ' 甲\r\n乙 '])

    def test_same_display_different_verdicts(self):
        self.generations(['书' * 200 + '甲', '书' * 200 + '乙'])

    def test_orphans_survive_every_generation(self):
        self.generations(['短', '对照'], gaps=2)

    def test_missing_published_evidence_fails_export_preflight(self):
        self.publish(['书' * 201, '对照'])
        TaskResultStage.objects.filter(published=True).update(params_json='{}')
        path = self.export(81)
        self.check_package(path, ['对照'], 1)
        self.check_report(archive.preview_import_project(path, force=True), 1, 1)

    def test_tampered_proof_is_rejected_before_writes(self):
        with transaction.atomic():
            self.publish(['书' * 201, '对照'])
            path = self.export(81)
            transaction.set_rollback(True)

        def change(name, rows):
            if name == 'db/results.json':
                row = next(x for x in rows if len(x['source_code']) == 200)
                self.assertIn('identity_proof', row)
                row['identity_proof']['tail'] = '改'

        bad = self.variant(path, '证明被改', change)
        for op in (archive.preview_import_project, archive.import_project):
            with self.assertRaises(ValueError):
                op(bad, force=True)
            self.assertFalse(Project.objects.exists())

    def test_verified_repair_only_closes_one_gap(self):
        with transaction.atomic():
            self.publish(['书' * 201, '对照'])
            good = self.export(81)
            ArchivedResultReceipt.objects.create(project_id=81, task_id=91, result_id=999)
            damaged = self.export(81)
            transaction.set_rollback(True)

        def legacy(name, rows):
            if name == 'db/results.json':
                for row in rows:
                    row.pop('identity_proof', None)

        old = self.variant(damaged, '旧包缺证', legacy)
        for operation in (archive.preview_import_project, archive.import_project, archive.import_project):
            report = operation(old, force=True)
            self.check_report(report, 1, 2)
        self.assertTrue(report['isolated_results'])
        pid = report['new_project_id']
        gaps = self.check_package(self.export(pid), ['对照'], 2)
        for operation in (archive.preview_import_project, archive.import_project, archive.import_project):
            self.check_report(operation(good, force=True), 2, 1)
        remaining = self.check_package(self.export(pid), ['书' * 201, '对照'], 1)
        self.assertIn(remaining[0], gaps)
        self.assertEqual(remaining[0]['result_id'], 999)
        archive.import_project(old, force=True)
        self.assertEqual(self.check_package(self.export(pid), ['书' * 201, '对照'], 1), remaining)

    def test_unproven_identity_survives_reexport_and_late_proof(self):
        long_text = '书' * 200 + '甲'
        with transaction.atomic():
            self.publish([long_text, '对照'])
            clean = self.export(81)
            TaskResultStage.objects.filter(published=True).update(params_json='{}')
            path = self.export(81)
            expected = self.check_package(path, ['对照'], 1)
            transaction.set_rollback(True)
        for step in (1, 2):
            with transaction.atomic():
                self.assertFalse(Project.objects.exists())
                for op in (archive.preview_import_project, archive.import_project, archive.import_project):
                    report = op(path, force=True)
                    self.check_report(report, 1, 1)
                pid = report['new_project_id']
                path = self.export(pid)
                self.assertEqual(self.check_package(path, ['对照'], 1), expected)
                if step == 2:
                    for op in (archive.preview_import_project, archive.import_project, archive.import_project):
                        self.check_report(op(clean, force=True), 2, 0)
                    self.assertEqual(ScanResultTask.objects.count(), 2)
                    recovered = ScanResultTask.objects.get(vul_hash=self.key(pid, long_text))
                    self.assertEqual(recovered.verification_status, 'fp')
                    self.assertEqual(fold_status(recovered.pk), 'fp')
                    self.check_package(self.export(pid), [long_text, '对照'], 0)
                transaction.set_rollback(True)

    def test_distinct_same_prefix_does_not_repair_gap(self):
        with transaction.atomic():
            self.publish(['书' * 200 + '甲', '对照'])
            TaskResultStage.objects.filter(published=True).update(params_json='{}')
            path = self.export(81)
            expected = self.check_package(path, ['对照'], 1)
            run = ScanTask.objects.get().source_run_id
            transaction.set_rollback(True)
        with transaction.atomic():
            self.publish(['书' * 200 + '乙', '对照'])
            ScanTask.objects.update(source_run_id=run)
            other = self.export(81)
            transaction.set_rollback(True)
        archive.import_project(path, force=True)
        for op in (archive.preview_import_project, archive.import_project):
            report = op(other, force=True)
            self.check_report(report, 2, 1)
        self.assertEqual([x for x in report['missing_evidence'] if x.get('section') == 'receipts'], expected)
        self.assertEqual(ScanResultTask.objects.count(), 3)
