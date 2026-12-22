"""第二批问题6：同名项目唯一编号定位，归档审计事件往返与旧包不补造历史。"""
import os
import tarfile
import tempfile
from unittest.mock import patch

from django.test import TestCase

from core import import_export
from web.index.models import (Project, ScanResultTask, ScanTask, VerdictEvent,
                              check_update_or_new_scanresult)
from web.verdict_ledger import fold_status, record_event
from web.pattern_suggest import _norm_pattern, build_suggestion_index
from web.verdict_ledger import pattern_verdict_mix


class ArchiveHistoryTests(TestCase):
    def setUp(self):
        self.root = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.root.cleanup)
        self.ws = os.path.join(self.root.name, 'ws')
        os.makedirs(self.ws, exist_ok=True)

    def export(self, project_id):
        with patch.object(import_export, 'WORKSPACE_ROOT', self.ws):
            return import_export.export_project(project_id, output_dir=self.root.name)

    def test_duplicate_project_name_requires_unique_id(self):
        first = Project.objects.create(project_name='同名', project_hash='hash-a')
        second = Project.objects.create(project_name='同名', project_hash='hash-b')
        with self.assertRaises(ValueError) as ctx:
            self.export('同名')
        self.assertIn(str(first.id), str(ctx.exception))
        self.assertIn(str(second.id), str(ctx.exception))
        path = self.export(second.id)
        with tarfile.open(path, 'r:gz') as tar:
            import json
            manifest = json.load(tar.extractfile('manifest.json'))
        self.assertEqual(manifest['project_id'], second.id)

    def make_project(self, name, text='说明'):
        project = Project.objects.create(
            project_name=name, project_hash='hash-' + name)
        task = ScanTask.objects.create(
            project_id=project.pk, task_name='任务', target_path='target',
            is_finished=1)
        result = check_update_or_new_scanresult(
            task.pk, '1000', 'php', '普通.php:7', '普通文案', text)
        return project, task, result

    def test_audit_events_roundtrip_mapped_and_replayable(self):
        project, task, result = self.make_project('历史回放')
        record_event(result.pk, '', 'tp', 'human', actor='甲', notes='先确认',
                     vul=result)
        record_event(result.pk, 'tp', 'fp', 'human', actor='乙', notes='复核误报',
                     vul=result)
        ScanResultTask.objects.filter(pk=result.pk).update(
            verification_status='fp', verified_by='乙', verification_notes='复核误报')
        original_events = list(VerdictEvent.objects.filter(vul_id=result.pk)
                               .order_by('id').values_list(
                                   'old_status', 'new_status', 'source', 'actor', 'notes'))
        original_rows = list(ScanResultTask.objects.filter(pk=result.pk).values())
        archive = self.export(project.id)
        with patch.object(import_export, 'WORKSPACE_ROOT', self.ws):
            report = import_export.import_project(archive)
        self.assertTrue(report['complete'], report)
        self.assertTrue(report['snapshot_complete'])
        self.assertTrue(report['history_complete'])
        self.assertTrue(report['audit_history_included'])
        self.assertEqual((report['verdict_events_expected'],
                          report['verdict_events_imported']), (2, 2))
        self.assertEqual(report['missing_history_refs'], 0)
        new_project_id = report['new_project_id']
        self.assertNotEqual(new_project_id, project.id)
        moved = ScanResultTask.objects.get(scan_project_id=new_project_id)
        self.assertEqual((moved.verification_status, moved.verified_by,
                          moved.verification_notes), ('fp', '乙', '复核误报'))
        new_events = list(VerdictEvent.objects.filter(vul_id=moved.pk)
                          .order_by('id').values_list(
                              'old_status', 'new_status', 'source', 'actor', 'notes'))
        self.assertEqual(new_events, original_events)
        self.assertEqual(fold_status(moved.pk), 'fp')
        self.assertEqual(list(ScanResultTask.objects.filter(pk=result.pk).values()),
                         original_rows)
        self.assertEqual(list(VerdictEvent.objects.filter(vul_id=result.pk)
                              .order_by('id').values_list(
                                  'old_status', 'new_status', 'source', 'actor', 'notes')),
                         original_events)

    def test_old_archive_without_events_does_not_fabricate_history(self):
        project, task, result = self.make_project('旧包快照')
        record_event(result.pk, '', 'tp', 'human', actor='甲', vul=result)
        record_event(result.pk, 'tp', 'fp', 'human', actor='乙', vul=result)
        ScanResultTask.objects.filter(pk=result.pk).update(
            verification_status='fp', verified_by='乙', verification_notes='当前保留')
        archive = self.export(project.id)
        old_archive = os.path.join(self.root.name, 'old-no-events.tar.gz')
        with tarfile.open(archive, 'r:gz') as src, \
                tarfile.open(old_archive, 'w:gz') as dst:
            for member in src.getmembers():
                if member.name == 'db/verdict_events.json':
                    continue
                dst.addfile(member, src.extractfile(member))
        with patch.object(import_export, 'WORKSPACE_ROOT', self.ws):
            report = import_export.import_project(old_archive)
        self.assertFalse(report['complete'], report)
        self.assertTrue(report['snapshot_complete'])
        self.assertFalse(report['audit_history_included'])
        self.assertFalse(report['history_complete'])
        self.assertIn('verdict_events', report['missing_sections'])
        self.assertEqual(report['verdict_events_imported'], 0)
        moved = ScanResultTask.objects.get(scan_project_id=report['new_project_id'])
        self.assertEqual((moved.verification_status, moved.verified_by,
                          moved.verification_notes), ('fp', '乙', '当前保留'))
        self.assertEqual(VerdictEvent.objects.filter(vul_id=moved.pk).count(), 0)
        # 原项目历史保持不变，旧包不依据当前标签补造事件。
        self.assertEqual(VerdictEvent.objects.filter(vul_id=result.pk).count(), 2)

    def test_archive_copy_does_not_add_independent_votes(self):
        project, task, result = self.make_project('归档判例复用')
        record_event(result.pk, '', 'fp', 'human', actor='甲', notes='一次判定',
                     vul=result)
        ScanResultTask.objects.filter(pk=result.pk).update(
            verification_status='fp', verified_by='甲', verification_notes='一次判定')
        event = VerdictEvent.objects.get(vul_id=result.pk)
        pat = event.pattern_hash or _norm_pattern(result.source_code)

        def counts():
            mix = pattern_verdict_mix(pat, '1000')
            exact = build_suggestion_index()['exact']
            return mix['major_n'], exact.get(('1000', pat))

        before = counts()
        self.assertEqual(before, (1, None))
        archive = self.export(project.id)
        with patch.object(import_export, 'WORKSPACE_ROOT', self.ws):
            first = import_export.import_project(archive)
            second = import_export.import_project(archive)
        self.assertEqual(counts(), (1, None))
        for report in (first, second):
            copy = ScanResultTask.objects.get(scan_project_id=report['new_project_id'])
            events = list(VerdictEvent.objects.filter(vul_id=copy.pk).order_by('id'))
            self.assertEqual(len(events), 1)
            self.assertEqual(events[0].origin_key, event.origin_key)
            self.assertEqual((events[0].old_status, events[0].new_status,
                              events[0].source, events[0].actor, events[0].notes),
                             ('', 'fp', 'human', '甲', '一次判定'))
            self.assertEqual((copy.verification_status, copy.verified_by,
                              copy.verification_notes), ('fp', '甲', '一次判定'))
            self.assertEqual(fold_status(copy.pk), 'fp')
        # 独立人工判定仍计票，不能仅按相同正文合并所有项目。
        other_project, other_task, other_result = self.make_project('独立判定')
        record_event(other_result.pk, '', 'fp', 'human', actor='乙', notes='独立复核',
                     vul=other_result)
        ScanResultTask.objects.filter(pk=other_result.pk).update(
            verification_status='fp', verified_by='乙')
        self.assertEqual(pattern_verdict_mix(pat, '1000')['major_n'], 2)

    def test_revoked_original_invalidates_archived_copy_vote(self):
        project, task, result = self.make_project('归档撤销')
        record_event(result.pk, '', 'fp', 'human', actor='甲', vul=result)
        ScanResultTask.objects.filter(pk=result.pk).update(
            verification_status='fp', verified_by='甲')
        event = VerdictEvent.objects.get(vul_id=result.pk)
        pat = event.pattern_hash or _norm_pattern(result.source_code)
        archive = self.export(project.id)
        with patch.object(import_export, 'WORKSPACE_ROOT', self.ws):
            report = import_export.import_project(archive)
        copy = ScanResultTask.objects.get(scan_project_id=report['new_project_id'])
        self.assertEqual(pattern_verdict_mix(pat, '1000')['major_n'], 1)
        record_event(result.pk, 'fp', 'unknown', 'human', actor='甲', vul=result)
        ScanResultTask.objects.filter(pk=result.pk).update(verification_status='unknown')
        self.assertEqual(pattern_verdict_mix(pat, '1000')['major_n'], 0)
        self.assertFalse(build_suggestion_index()['exact'])
        # 副本自身的历史与回放仍保留，独立人工操作仍可投票。
        self.assertEqual(copy.verification_status, 'fp')
        self.assertEqual(fold_status(copy.pk), 'fp')
        other_project, _, other = self.make_project('撤销后独立')
        record_event(other.pk, '', 'fp', 'human', actor='乙', vul=other)
        ScanResultTask.objects.filter(pk=other.pk).update(
            verification_status='fp', verified_by='乙')
        self.assertEqual(pattern_verdict_mix(pat, '1000')['major_n'], 1)

    def test_import_without_original_still_counts_copy_vote(self):
        project, task, result = self.make_project('独立导入库')
        record_event(result.pk, '', 'fp', 'human', actor='甲', vul=result)
        ScanResultTask.objects.filter(pk=result.pk).update(
            verification_status='fp', verified_by='甲')
        event = VerdictEvent.objects.get(vul_id=result.pk)
        pat = event.pattern_hash or _norm_pattern(result.source_code)
        archive = self.export(project.id)
        with patch.object(import_export, 'WORKSPACE_ROOT', self.ws):
            report = import_export.import_project(archive)
        copy = ScanResultTask.objects.get(scan_project_id=report['new_project_id'])
        VerdictEvent.objects.filter(vul_id=result.pk).delete()
        ScanResultTask.objects.filter(pk=result.pk).delete()
        self.assertEqual(pattern_verdict_mix(pat, '1000')['major_n'], 1)
        self.assertEqual(fold_status(copy.pk), 'fp')
