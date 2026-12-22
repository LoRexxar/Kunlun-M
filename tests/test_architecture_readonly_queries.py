"""旧结果查询不得写库，缺归属行首末位置返回一致，迁移先预览后明确应用。"""
import json
from types import SimpleNamespace
from unittest.mock import patch

from django.test import RequestFactory, TestCase

from web.backend import views as backend_views
from web.index.models import (Project, ScanTask, ScanResultTask,
                              audit_result_project_ownership,
                              get_and_check_scanresult,
                              migrate_result_project_ownership)
from web.task_results import task_rows, task_row


class ReadonlyOwnershipQueryTests(TestCase):
    def setUp(self):
        self.project = Project.objects.create(project_name='归属项目')
        self.other = Project.objects.create(project_name='其他项目')
        self.task = ScanTask.objects.create(
            project_id=self.project.pk, task_name='旧任务', target_path='target',
            is_finished=1)
        self.factory = RequestFactory()

    def make_row(self, code, scan_project_id):
        row = ScanResultTask.objects.create(
            scan_task_id=self.task.pk, scan_project_id=scan_project_id or self.project.pk,
            cvi_id='1000', language='php', vulfile_path='普通.php:7',
            source_code=code, result_type='说明', is_active=True)
        if not scan_project_id:
            ScanResultTask.objects.filter(pk=row.pk).update(scan_project_id=0)
            row.scan_project_id = 0
        return row

    def snapshot(self, ids):
        return list(ScanResultTask.objects.filter(pk__in=ids).order_by('pk')
                    .values_list('pk', 'scan_project_id'))

    def test_missing_first_and_missing_last_return_same_rows_without_writes(self):
        for order in ('first', 'last'):
            ScanResultTask.objects.all().delete()
            if order == 'first':
                missing = self.make_row('缺失在前', 0)
                valid = self.make_row('归属正常', self.project.pk)
            else:
                valid = self.make_row('归属正常', self.project.pk)
                missing = self.make_row('缺失在后', 0)
            before = self.snapshot([missing.pk, valid.pk])
            rows = task_rows(self.task)
            self.assertEqual({row['id'] for row in rows}, {missing.pk, valid.pk})
            self.assertEqual(task_row(self.task, missing.pk)['id'], missing.pk)
            self.assertEqual(task_row(self.task, valid.pk)['id'], valid.pk)
            get_and_check_scanresult(self.task.pk)
            request = self.factory.get('/export/?format=json')
            request.user = SimpleNamespace(is_authenticated=True)
            with patch('web.index.controller.API_TOKEN', 'local-test'):
                response = backend_views.exportresult(request, self.task.pk)
            self.assertEqual(response.status_code, 200)
            payload = json.loads(response.content)
            self.assertEqual({row['id'] for row in payload['message']},
                             {missing.pk, valid.pk})
            self.assertEqual(self.snapshot([missing.pk, valid.pk]), before)

    def test_conflict_excluded_and_migration_preview_then_apply(self):
        missing = self.make_row('缺失', 0)
        conflict = self.make_row('冲突', self.other.pk)
        valid = self.make_row('正常', self.project.pk)
        before = self.snapshot([missing.pk, conflict.pk, valid.pk])
        report = audit_result_project_ownership(self.task.pk)
        self.assertEqual((report['total'], report['missing'], report['conflict'],
                          report['ok']), (3, 1, 1, 1))
        preview = migrate_result_project_ownership(self.task.pk, apply=False)
        self.assertTrue(preview['preview'])
        self.assertEqual(preview['applied'], 0)
        self.assertEqual(self.snapshot([missing.pk, conflict.pk, valid.pk]), before)
        applied = migrate_result_project_ownership(self.task.pk, apply=True)
        self.assertFalse(applied['preview'])
        self.assertEqual(applied['applied'], 1)
        self.assertEqual(applied['changes'], [{
            'result_id': missing.pk, 'old_project_id': 0,
            'new_project_id': self.project.pk}])
        self.assertEqual(self.snapshot([missing.pk, conflict.pk, valid.pk]), [
            (missing.pk, self.project.pk), (conflict.pk, self.other.pk),
            (valid.pk, self.project.pk)])
