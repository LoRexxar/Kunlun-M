import io
import zipfile
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import RequestFactory, TestCase

from web.dashboard.controller import tasks as views
from web.index.models import (Project, ScanTask, list_identity_review_projects,
                              task_project_identity)


class UploadIdentityTests(TestCase):
    def upload(self, file, title, note, explicit=None, payload=None):
        b = io.BytesIO()
        with zipfile.ZipFile(b, 'w') as z:
            z.writestr('title.txt', title)
        req = RequestFactory().post('/', dict(archive=SimpleUploadedFile(
            file, payload if payload is not None else b.getvalue(),
            content_type='application/zip')))
        req.user = SimpleNamespace(is_authenticated=True, username='合成复核')
        resp = views.TaskNewView.as_view()(req)
        obj = ScanTask.objects.order_by('-id').first()
        if resp.status_code == 302 and (obj.target_path or '').strip():
            opts = dict(task_name=note, description=note)
            if explicit:
                opts['project_id'] = str(explicit)
            config = RequestFactory().post('/', opts)
            config.user = req.user
            resp2 = views.TaskConfigView.as_view()(config, task_id=obj.pk)
            obj.refresh_from_db()
            p = Project.objects.get(pk=obj.project_id)
            return dict(task=obj, project=p, config=resp2, material=title)
        obj.refresh_from_db()
        return dict(task=obj, project=None, config=resp, material=title)

    def test_same_name_different_content_does_not_merge_projects(self):
        with TemporaryDirectory() as td, \
                patch.object(views.settings, 'PACKAGE_PATH', td, create=True), \
                patch('web.index.scan_dispatcher.try_dispatch', return_value=0):
            first = self.upload('catalog.zip', 'A-only', '书店甲')
            second = self.upload('catalog.zip', 'B-only', '书店乙')
            different = self.upload('catalog-b.zip', 'C-only', '书店丙')
            self.assertNotEqual(first['project'].pk, second['project'].pk)
            self.assertEqual((first['project'].project_des, second['project'].project_des),
                             ('书店甲', '书店乙'))
            self.assertTrue(task_project_identity(first['task']) == first['project'].project_identity)
            self.assertTrue(task_project_identity(second['task']) == second['project'].project_identity)
            self.assertNotIn('name:', first['project'].project_identity)
            control = self.upload('catalog.zip', '指定项目', '书店指定',
                                  explicit=different['project'].pk)
            self.assertEqual(control['project'].pk, different['project'].pk)
            # 上传失败不创建按名字绑定的已验证项目，也不影响已完成项目。
            bad = self.upload('catalog.zip', 'bad', '', payload=b'not-a-zip')
            self.assertEqual(bad['task'].is_finished, 0)
            bad_project = Project.objects.filter(
                tasks__isnull=True).first() if False else bad['task'].project_id
            if bad_project:
                self.assertEqual(Project.objects.get(pk=bad_project).identity_status, 'needs_review')
            self.assertEqual(Project.objects.get(pk=first['project'].pk).project_des, '书店甲')

    def test_legacy_name_projects_are_listed_for_review_not_rewritten(self):
        p = Project.objects.create(project_name='旧项目', project_hash='x' * 32,
                                   project_identity='name:catalog',
                                   identity_status='verified')
        listed = {row['id'] for row in list_identity_review_projects()}
        self.assertIn(p.pk, listed)
        p.refresh_from_db()
        self.assertEqual((p.project_identity, p.identity_status), ('name:catalog', 'verified'))
