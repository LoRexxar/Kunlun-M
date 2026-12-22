"""项目来源身份：同名不同目录独立，显式同项目复用，历史来源缺失保留待核。"""
import json
import os
import tempfile
from unittest.mock import patch

from django.test import RequestFactory, TestCase

from Kunlun_M.const import VulnerabilityResult
from web.api import views
from web.index.models import (Project, ScanTask, ScanResultTask,
                              check_update_or_new_scanresult, list_identity_review_projects, md5)


class ProjectIdentityTests(TestCase):
    def setUp(self):
        self.factory = RequestFactory()

    def create_task(self, target, project_id=None):
        data = {'target_path': target, 'language': 'text', 'apitoken': 'local-test'}
        if project_id is not None:
            data['project_id'] = str(project_id)
        request = self.factory.post('/', data)
        with patch('web.index.controller.API_TOKEN', 'local-test'), \
                patch('Kunlun_M.settings.WEB_SCAN_ALLOWED_PATHS', ['*'], create=True), \
                patch('web.index.scan_dispatcher.try_dispatch') as dispatch:
            response = views.TaskCreateWithConfigApiView.as_view()(request)
        self.assertEqual(response.status_code, 200, response.content)
        body = json.loads(response.content)
        self.assertEqual(body['code'], 200, body)
        return ScanTask.objects.get(pk=body['message']['task_id'])

    def put_result(self, task, target, text='原始说明'):
        task.is_finished = 1
        task.save(update_fields=['is_finished'])
        row = VulnerabilityResult.from_match(('普通.txt', 7, '文字'), 12, 'text')
        row.analysis = text
        return check_update_or_new_scanresult(task.pk, **row.to_db_params(target_directory=target))

    def test_same_basename_different_directories_are_independent(self):
        with tempfile.TemporaryDirectory() as root:
            first_dir = os.path.join(root, '甲', 'common')
            second_dir = os.path.join(root, '乙', 'common')
            os.makedirs(first_dir)
            os.makedirs(second_dir)
            first = self.create_task(first_dir)
            second = self.create_task(second_dir)
            self.assertEqual((first.task_name, second.task_name), ('common', 'common'))
            self.assertNotEqual(first.project_id, second.project_id)
            p1 = Project.objects.get(pk=first.project_id)
            p2 = Project.objects.get(pk=second.project_id)
            self.assertEqual((p1.identity_status, p2.identity_status), ('verified', 'verified'))
            self.assertNotEqual(p1.project_identity, p2.project_identity)

            r1 = self.put_result(first, first_dir)
            r2 = self.put_result(second, second_dir)
            self.assertNotEqual(r1.pk, r2.pk)
            self.assertEqual((r1.scan_project_id, r2.scan_project_id),
                             (first.project_id, second.project_id))
            ScanResultTask.objects.filter(pk=r1.pk).update(verification_status='fp')
            r2.refresh_from_db()
            self.assertEqual(r2.verification_status, '')

    def test_explicit_project_reuses_review_across_directories_and_rename(self):
        with tempfile.TemporaryDirectory() as root:
            first_dir = os.path.join(root, 'old', 'app')
            second_dir = os.path.join(root, 'renamed')
            os.makedirs(first_dir)
            os.makedirs(second_dir)
            project = Project.objects.create(project_name='显式项目', project_hash='explicit',
                                             project_identity='explicit-source',
                                             identity_status='verified')
            first = self.create_task(first_dir, project_id=project.pk)
            second = self.create_task(second_dir, project_id=project.pk)
            self.assertEqual((first.project_id, second.project_id), (project.pk, project.pk))
            r1 = self.put_result(first, first_dir)
            ScanResultTask.objects.filter(pk=r1.pk).update(verification_status='fp')
            r2 = self.put_result(second, second_dir)
            self.assertEqual(r1.pk, r2.pk)
            r2.refresh_from_db()
            self.assertEqual(r2.verification_status, 'fp')

    def test_legacy_missing_identity_is_marked_for_review_not_merged(self):
        with tempfile.TemporaryDirectory() as root:
            target = os.path.join(root, 'legacy', 'common')
            os.makedirs(target)
            legacy = Project.objects.create(project_name='common', project_hash=md5('common'))
            self.assertEqual(legacy.identity_status, 'needs_review')
            self.assertIn(legacy.pk, {row['id'] for row in list_identity_review_projects()})
            task = self.create_task(target)
            self.assertNotEqual(task.project_id, legacy.pk)
            project = Project.objects.get(pk=task.project_id)
            self.assertEqual(project.identity_status, 'verified')
            legacy.refresh_from_db()
            self.assertEqual((legacy.identity_status, legacy.project_identity),
                             ('needs_review', None))
