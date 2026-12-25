"""只用合成书目比对归档配对和普通链写权限。"""
import io
import json
import tarfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from django.db import transaction
from django.test import TestCase

from core import import_export as ie
from core.parse_context import capture_sources
from Kunlun_M.const import VulnerabilityResult
from web.index.models import (Project, ScanTask, ScanResultTask, TaskWriteBatch,
                              TaskResultStage, TaintChain, ResultAiTriage, result_ai_evidence_version)
from web.index.task_lifecycle import settle_success
from web.result_chains import ChainWriter
from web.result_occurrences import _source_lines, persist_results


class ArchivedReceiptTests(TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        workspace = patch.object(ie, 'WORKSPACE_ROOT', str(self.root / '工作区'))
        workspace.start()
        self.addCleanup(workspace.stop)

    def test_source_lines_manifest(self):
        book = self.root / 'book.py'
        book.write_bytes(b'count=2\r\nprice(3); price(4)\r\n')
        other = self.root / 'outside.py'
        other.write_text('outside')
        row = VulnerabilityResult.from_match((str(book), 2, 'price'), '9000', 'python')
        outside = VulnerabilityResult.from_match((str(other), 1, 'price'), '9000', 'python')
        for target in (self.root, book):
            for entry in (str(book), book.name, './book.py'):
                with self.subTest(target=target, entry=entry):
                    files = [('.py', {'list': [entry]})]
                    with patch('builtins.open', wraps=open) as opened:
                        self.assertEqual(dict(_source_lines([row, outside], str(target), files,
                                                           capture_sources(target, files))),
                                         {(str(book), 2): 'price(3); price(4)'})
                        self.assertNotIn(str(other), [str(c.args[0]) for c in opened.call_args_list])
        row.file_path = book.name
        files = [('.py', {'list': [book.name]})]
        self.assertEqual(dict(_source_lines([row], str(self.root), files, capture_sources(self.root, files))),
                         {(book.name, 2): 'price(3); price(4)'})
        self.assertFalse(list(_source_lines([outside], str(self.root), [])))
        self.assertFalse(list(_source_lines([], str(self.root), files)))

    def test_persist_ranked_receipts(self):
        book = self.root / 'book.py'
        line = 'price(3); price(4)'
        book.write_text('count=2\n' + line + '\n')
        project = Project.objects.create(project_name='书架', project_hash='shelf')
        rows = [VulnerabilityResult.from_match((str(book), 2, 'price'), '9000', 'python')
                for _ in range(3)]
        for row, note in zip(rows, ('乙', '甲', '补充')):
            row.analysis, row.chain = note, []
        for entries in ([book.name], []):
            task = ScanTask.objects.create(project_id=project.pk, task_name='书架',
                                           target_path=str(self.root), parameter_config='[]', is_finished=2)
            files = [('.py', {'list': entries})]
            persist_results(task.pk, str(self.root), rows, ChainWriter(task.pk, None),
                            vertices=dict(zip(rows, [29, 10, 29])), source_files=files,
                            sources=capture_sources(self.root, files))
            stages = TaskResultStage.objects.filter(task_id=task.pk).order_by('ordinal')
            prefix = ['line', line] if entries else ['unresolved', task.pk]
            self.assertEqual([json.loads(s.params_json)['occurrence'] for s in stages],
                             [prefix + [2, rank] for rank in (1, 0, 1)])
            self.assertTrue(settle_success(task.pk).ok)
            ids = list(stages.values_list('published_result_id', flat=True))
            self.assertEqual(len(ids), 3)
            self.assertNotIn(None, ids)
            self.assertEqual(ids[0], ids[2])
            self.assertNotEqual(ids[0], ids[1])

    def test_delayed_receipts(self):
        from core.parse_context import ParseContext
        from core.graph.graph_pipeline import scan_input_digest
        book = self.root / 'book.py'
        project = Project.objects.create(project_name='书价', project_hash='price')
        entries = [('.py', {'list':[book.name]})]
        ids = []
        for explicit in (False, False, True, True):
            book.write_text('price(3)')
            task = ScanTask.objects.create(project_id=project.pk, task_name='书价',
                                           target_path=str(self.root), parameter_config='[]', is_finished=2)
            with ParseContext(str(self.root)) as ctx:
                scan_input_digest(str(self.root), entries, ctx)
                sources = ctx.source_index(entries) if explicit else None
                row = VulnerabilityResult.from_match((str(book), 1, 'price'), '9000', 'python')
                row.analysis, row.chain = '价格', []
            book.write_text('price(99)')
            persist_results(task.pk, str(self.root), [row], ChainWriter(task.pk, None),
                            vertices={row: 1}, source_files=entries, sources=sources)
            self.assertTrue(settle_success(task.pk).ok)
            stage = TaskResultStage.objects.get(task_id=task.pk)
            identity = ['line', 'price(3)'] if explicit else ['unresolved', task.pk]
            self.assertEqual(json.loads(stage.params_json)['occurrence'], identity + [1, 0])
            ids.append(stage.published_result_id)
        self.assertEqual(len(set(ids)), 3)
        self.assertEqual(ids[-1], ids[-2])

    def export(self, pid):
        return ie.export_project(pid, output_dir=str(self.root))

    def source(self, shared=True, chain=False, keep=False):
        with transaction.atomic():
            project = Project.objects.create(pk=81, project_name='书库', project_hash='library')
            created = datetime(2025, 1, 1, tzinfo=timezone.utc)
            for index in range(2 if shared else 1):
                task = ScanTask.objects.create(pk=91 + index, project_id=project.pk,
                                               created_at=created + timedelta(seconds=index),
                                               task_name='卷' + str(index), target_path='书库',
                                               parameter_config='[]', is_finished=2)
                rows = []
                for line in range(1, 2 if shared else 3):
                    row = VulnerabilityResult.from_match(('book.txt', line, '书名'), '9000', 'php')
                    row.analysis = '书号'
                    row.chain = [('note', '标题', 'book.txt', line)] if chain else []
                    rows.append(row)
                persist_results(task.pk, '书库', rows, ChainWriter(task.pk, None))
                self.assertTrue(settle_success(task.pk).ok)
            if shared:
                result = ScanResultTask.objects.get(scan_task_id=92)
                ResultAiTriage.objects.update_or_create(
                    task_id=91, result_id=result.pk,
                    defaults=dict(ai_verdict='fp', source_task_id=91,
                                  evidence_version=result_ai_evidence_version(result, 91)))
            archive = self.export(project.pk)
            transaction.set_rollback(not keep)
        return archive

    def pairs(self, archive):
        with tarfile.open(archive) as tar:
            def rows(name):
                return json.load(tar.extractfile('db/' + name + '.json'))
            tasks = {r['id']: r['task_name'] for r in rows('scantasks')}
            results = {r['id']: r['vulfile_path'] for r in rows('results')}
            return sorted((tasks[r['task_id']], results[r['result_id']]) for r in rows('receipts'))

    def round_trip(self, shared=True, chain=False, target='空库'):
        archive = self.source(shared, chain, target == '原项目')
        expected = self.pairs(archive)
        self.assertEqual(len(set(expected)), 2)
        if target == '已有项目':
            Project.objects.create(pk=22, project_name='书库', project_hash='library')
            other = ScanTask.objects.create(task_name='占位', target_path='其他', is_finished=1)
            persist_results(other.pk, '其他', [VulnerabilityResult.from_match(
                ('other.txt', 5, '占位'), '9001', 'php')], ChainWriter(other.pk, None))
        before = (TaskResultStage.objects.count(), TaskWriteBatch.objects.count())
        for _ in range(2):
            preview = ie.preview_import_project(archive, force=True)
            report = ie.import_project(archive, force=True)
            pid = report['new_project_id']
            self.assertEqual(expected, self.pairs(self.export(pid)))
            self.assertTrue(report['complete'] and report['history_complete'], report)
            self.assertEqual(preview['receipts_expected'], 2)
            self.assertTrue(preview['receipts_complete'])
            self.assertEqual(report['receipts_missing'], 0)
            self.assertEqual(report['receipts_imported'], 2)
            self.assertEqual(before, (TaskResultStage.objects.count(), TaskWriteBatch.objects.count()))
            if target != '原项目':
                tasks = ScanTask.objects.filter(project_id=pid)
                self.assertFalse(tasks.exclude(execution_attempt='', settled_execution_attempt='').exists())
                self.assertFalse(tasks.filter(pk__in=[91, 92]).exists())
                if shared:
                    first = tasks.get(task_name='卷0')
                    result = ScanResultTask.objects.get(scan_project_id=pid)
                    self.assertNotEqual(result.scan_task_id, first.pk)
                    count = TaintChain.objects.count()
                    self.assertIs(ChainWriter(first.pk, None).append(
                        result.pk, [('note', '越权', 'book.txt', 1)]), False)
                    self.assertEqual(TaintChain.objects.count(), count)
                    self.assertTrue(ResultAiTriage.objects.filter(
                        result_id=result.pk, task_id=first.pk, ai_verdict='fp').exists())

    def test_shared_without_chain(self):
        # 两次读取默认时钟返回同一刻，夹具仍应按声明的任务先后移交归属。
        field = ScanTask._meta.get_field('created_at')
        with patch.object(field, 'get_default', return_value=datetime(2025, 1, 1, tzinfo=timezone.utc)):
            self.round_trip()

    def test_shared_with_chain(self):
        self.round_trip(chain=True)

    def test_single_without_chain(self):
        self.round_trip(shared=False)

    def test_single_with_chain(self):
        self.round_trip(shared=False, chain=True)

    def test_replay_original(self):
        self.round_trip(target='原项目')

    def test_merge_existing(self):
        self.round_trip(target='已有项目')

    def variant(self, archive, name, change):
        output = self.root / (name + '.tar.gz')
        with tarfile.open(archive) as source, tarfile.open(output, 'x:gz') as target:
            for member in source:
                data = json.load(source.extractfile(member))
                if change(member.name, data) is False:
                    continue
                raw = json.dumps(data).encode()
                member.size = len(raw)
                target.addfile(member, io.BytesIO(raw))
        return output

    def test_invalid_pairs_rejected_before_writes(self):
        archive = self.source()
        for label, section, modify in (
            ('外任务', 'receipts', lambda rows: rows[0].update(task_id=999)),
            ('外结果', 'receipts', lambda rows: rows[0].update(result_id=999)),
            ('重复', 'receipts', lambda rows: rows.__setitem__(1, rows[0])),
            ('跨项目', 'results', lambda rows: rows[0].update(scan_project_id=999)),
            ('伪归属', 'receipts', lambda rows: rows[0].update(project_id=999)),
            ('重号', 'results', lambda rows: rows.append(rows[0])),
            ('缺节', 'receipts', lambda rows: False),
        ):
            with self.subTest(label=label):
                path = self.variant(archive, label, lambda name, data:
                                    modify(data) if name == 'db/' + section + '.json' else None)
                for operation in (ie.preview_import_project, ie.import_project):
                    with self.assertRaises(ValueError):
                        operation(path, force=True)
                    self.assertFalse(Project.objects.exists())

    def test_uncertain_result_identity_reports_both_pairs(self):
        archive = self.source()
        path = self.variant(archive, '缺身份证据', lambda name, rows:
                            rows[0].update(vul_hash='未知') if name == 'db/results.json' else None)
        for operation in (ie.preview_import_project, ie.import_project):
            report = operation(path, force=True)
            self.assertFalse(report['history_complete'])
            self.assertFalse(report['complete'])
            self.assertEqual(report['receipts_missing'], 2)
            issues = [r for r in report['missing_evidence'] if r.get('section') == 'receipts']
            self.assertEqual({r['task_id'] for r in issues if r['reason']}, {91, 92})
        self.assertEqual(self.pairs(self.export(report['new_project_id'])), [])

    def test_legacy_without_receipt_section(self):
        archive = self.source(shared=False)
        def legacy(name, data):
            if name == 'manifest.json':
                data.pop('receipt_count', None)
            return name != 'db/receipts.json'
        path = self.variant(archive, '旧包', legacy)
        self.assertTrue(ie.preview_import_project(path, force=True)['preview'])
        self.assertTrue(ie.import_project(path, force=True)['complete'])

    def test_old_package_and_cached_report_without_receipt_proof(self):
        from web.index.models import ImportBatch, ArchivedResultReceipt
        archive = self.source()
        def legacy(name, data):
            if name == 'manifest.json':
                data.pop('receipt_count')
        path = self.variant(archive, '旧版有配对', legacy)
        with patch.object(ie.ArchivedResultReceipt.objects, 'get_or_create') as save:
            # 用替身构造旧版成功报告和缺失的历史表记录。
            first = ie.import_project(path, force=True)
            self.assertEqual(save.call_count, 2)
        self.assertFalse(ArchivedResultReceipt.objects.exists())
        batch = ImportBatch.objects.get(target_project_id=first['new_project_id'])
        cached = json.loads(batch.report_json)
        cached.pop('receipts_imported')
        batch.report_json = json.dumps(cached)
        batch.save(update_fields=['report_json'])
        report = ie.import_project(path, force=True)
        self.assertEqual(self.pairs(path), self.pairs(self.export(report['new_project_id'])))
        self.assertEqual(ArchivedResultReceipt.objects.count(), 2)

    def test_ambiguous_local_result_cannot_claim_receipts(self):
        archive = self.source(keep=True)
        original = ScanResultTask.objects.get()
        original.pk = None
        original.save(force_insert=True)
        for operation in (ie.preview_import_project, ie.import_project):
            report = operation(archive, force=True)
            self.assertFalse(report['history_complete'])
            self.assertEqual(report['receipts_missing'], 2)
        self.assertEqual(TaskResultStage.objects.count(), 2)

    def test_unexportable_archived_pair_is_not_silently_dropped(self):
        from web.index.models import ArchivedResultReceipt
        self.source(keep=True)
        ArchivedResultReceipt.objects.create(project_id=81, task_id=91, result_id=999)
        archive = self.export(81)
        self.assertEqual(len(self.pairs(archive)), 2)
        for operation in (ie.preview_import_project, ie.import_project):
            report = operation(archive, force=True)
            self.assertFalse(report['history_complete'])
            self.assertFalse(report['receipts_complete'])
            self.assertEqual(report['receipts_missing'], 1)
            self.assertEqual(report['receipts_expected'], 3)
        self.assertTrue(ArchivedResultReceipt.objects.filter(result_id=999).exists())
