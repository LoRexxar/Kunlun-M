"""自动分诊来源可追溯：相同证据继承、变化重判、历史任务保留自身判断与人工复核。"""
from unittest.mock import patch
from datetime import timedelta

from django.test import TestCase
from django.utils import timezone

from Kunlun_M.const import VulnerabilityResult
from web.ai_pipeline import _triage_project_inner
from web.index.models import (Project, ScanTask, ScanResultTask, ResultAiTriage,
                              check_update_or_new_scanresult, save_ai_verdict)
from web.task_results import task_rows


class AiProvenanceTests(TestCase):
    def setUp(self):
        self.project = Project.objects.create(project_name='分诊项目')
        base = timezone.now()
        self.first = ScanTask.objects.create(project_id=self.project.pk, task_name='八',
                                             target_path='target', is_finished=1,
                                             created_at=base - timedelta(minutes=3))
        self.second = ScanTask.objects.create(project_id=self.project.pk, task_name='九',
                                              target_path='target', is_finished=1,
                                              created_at=base - timedelta(minutes=2))
        self.third = ScanTask.objects.create(project_id=self.project.pk, task_name='十',
                                             target_path='target', is_finished=1,
                                             created_at=base - timedelta(minutes=1))

    def record(self, task, text):
        row = VulnerabilityResult.from_match(('普通.php', 7, 'echo $x;'), 1000, 'php')
        row.analysis = text
        return check_update_or_new_scanresult(task.pk, **row.to_db_params(target_directory='target'))

    def test_same_evidence_inherited_with_source_and_manual_review_kept(self):
        result = self.record(self.first, '原始说明')
        save_ai_verdict(result, 'fp', 'high', '只在甲运行', '', 'keep')
        ScanResultTask.objects.filter(pk=result.pk).update(
            verification_status='tp', verified_by='人工', verification_notes='保留人工')
        original_version = ScanResultTask.objects.get(pk=result.pk).ai_evidence_version
        inherited = self.record(self.third, '原始说明')
        self.assertEqual(inherited.pk, result.pk)
        master = ScanResultTask.objects.get(pk=result.pk)
        self.assertEqual((master.scan_task_id, master.ai_verdict, master.ai_reasoning),
                         (self.third.pk, 'fp', '只在甲运行'))
        self.assertTrue(master.ai_inherited)
        self.assertFalse(master.ai_needs_review)
        self.assertEqual(master.ai_source_task_id, self.first.pk)
        self.assertEqual(master.ai_evidence_version, original_version)
        self.assertEqual((master.verification_status, master.verified_by,
                          master.verification_notes), ('tp', '人工', '保留人工'))
        old_row = task_rows(self.first)[0]
        new_row = task_rows(self.third)[0]
        self.assertEqual((old_row['ai_verdict'], old_row['ai_source_task_id'],
                          old_row['ai_inherited']), ('fp', self.first.pk, False))
        self.assertEqual((new_row['ai_verdict'], new_row['ai_source_task_id'],
                          new_row['ai_inherited']), ('fp', self.first.pk, True))
        self.assertEqual(ResultAiTriage.objects.filter(result=result).count(), 2)

    def test_changed_evidence_marks_needs_review_and_keeps_old_history(self):
        result = self.record(self.first, '原始说明')
        save_ai_verdict(result, 'fp', 'high', '只在甲运行', '', 'keep')
        ScanResultTask.objects.filter(pk=result.pk).update(
            verification_status='tp', verification_notes='保留人工')
        changed = self.record(self.second, '乙任务的新说明')
        self.assertEqual(changed.pk, result.pk)
        master = ScanResultTask.objects.get(pk=result.pk)
        self.assertEqual((master.scan_task_id, master.ai_verdict, master.ai_reasoning),
                         (self.second.pk, '', ''))
        self.assertTrue(master.ai_needs_review)
        self.assertFalse(master.ai_inherited)
        self.assertIsNone(master.ai_source_task_id)
        self.assertNotEqual(master.ai_evidence_version,
                            ResultAiTriage.objects.get(task_id=self.first.pk).evidence_version)
        self.assertEqual((master.verification_status, master.verification_notes),
                         ('tp', '保留人工'))
        old_row = task_rows(self.first)[0]
        self.assertEqual((old_row['result_type'], old_row['ai_verdict'],
                          old_row['ai_reasoning'], old_row['ai_source_task_id']),
                         ('原始说明', 'fp', '只在甲运行', self.first.pk))
        new_row = task_rows(self.second)[0]
        self.assertEqual((new_row['result_type'], new_row['ai_verdict'],
                          new_row['ai_needs_review']), ('乙任务的新说明', '', True))

        # 待分诊查询仍会选中证据变化后的当前结果并写入本次判断。
        response = {'verdict': 'tp', 'confidence': 'medium',
                    'reasoning': '新证据下重新判断', 'fix': '', 'severity_adjust': 'keep'}
        with patch('web.utils_ai.chat_json', return_value=response):
            self.assertEqual(_triage_project_inner(self.project.pk), 1)
        master.refresh_from_db()
        self.assertEqual((master.ai_verdict, master.ai_reasoning,
                          master.ai_needs_review, master.ai_inherited,
                          master.ai_source_task_id),
                         ('tp', '新证据下重新判断', False, False, self.second.pk))
        old_record = ResultAiTriage.objects.get(result=result, task_id=self.first.pk)
        self.assertEqual((old_record.ai_verdict, old_record.ai_reasoning,
                          old_record.source_task_id, old_record.inherited),
                         ('fp', '只在甲运行', self.first.pk, False))
        new_record = ResultAiTriage.objects.get(result=result, task_id=self.second.pk)
        self.assertEqual((new_record.ai_verdict, new_record.ai_reasoning,
                          new_record.source_task_id, new_record.needs_review),
                         ('tp', '新证据下重新判断', self.second.pk, False))
