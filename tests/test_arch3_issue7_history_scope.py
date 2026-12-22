import json
from types import SimpleNamespace
from unittest.mock import patch

from django.test import RequestFactory, TestCase

from Kunlun_M.const import VulnerabilityResult
from web.api.views import TaskResultApiView
from web.api.views_verify import TaskVerifyBatchApiView
from web.dashboard.controller.ai import _build_project_user_msg
from web.index.models import ScanResultTask, ScanTask
from web.result_chains import ChainWriter
from web.result_occurrences import persist_results


class HistoryScopeTests(TestCase):
    def task(self, name, state=2):
        return ScanTask.objects.create(
            task_name=name, target_path=name, parameter_config='[]',
            options_json=json.dumps(dict(language='php')), is_finished=state)

    def fixture(self, task, value):
        row = VulnerabilityResult.from_match(('chapter.php', 7, '图书名'), '9000', 'php')
        row.analysis = value
        row.chain = []
        persist_results(task.pk, 'demo', [row], ChainWriter(task.pk, None))

    def settle(self, task):
        task.is_finished = 1
        task.save(update_fields=['is_finished'])

    def read(self, task):
        req = RequestFactory().get('/?apitoken=local-test')
        req.user = SimpleNamespace(is_authenticated=True, username='测试')
        with patch('web.index.controller.API_TOKEN', 'local-test'):
            resp = TaskResultApiView.as_view()(req, task_id=task.pk)
        data = json.loads(resp.content)
        return data, [dict(id=x['id'], label=x['verification_status'],
                           summary=x['result_type'], task=x['scan_task_id'])
                      for x in data['message']]

    def batch(self, task, status):
        req = RequestFactory().post(
            '/?apitoken=local-test',
            data=json.dumps(dict(status=status, verified_by='模拟复核员')),
            content_type='application/json')
        req.user = SimpleNamespace(is_authenticated=True, username='模拟复核员')
        with patch('web.index.controller.API_TOKEN', 'local-test'):
            resp = TaskVerifyBatchApiView.as_view()(req, task_id=task.pk)
        return json.loads(resp.content)['data']

    def test_history_batch_and_latest_owner_survive_publish_order(self):
        prev = self.task('任务历史')
        self.fixture(prev, '旧版标题')
        self.settle(prev)
        cur = self.task('任务历史')
        self.fixture(cur, '新版标题')
        self.settle(cur)
        data, rows = self.read(prev)
        self.assertEqual(rows[0]['summary'], '旧版标题')
        self.assertIn('summary_scope', data)
        self.assertIn('verification_scope', data)
        old_batch = self.batch(prev, 'fp')
        self.assertEqual((old_batch['count'], old_batch['writable'],
                          old_batch['skipped']), (0, 0, 1))
        _, old_rows = self.read(prev)
        self.assertEqual(old_rows[0]['label'], '')
        new_batch = self.batch(cur, 'tp')
        self.assertEqual(new_batch['count'], 1)
        _, old_rows = self.read(prev)
        self.assertEqual(old_rows[0]['label'], 'tp')
        self.assertEqual(old_rows[0]['summary'], '旧版标题')
        _, current_rows = self.read(cur)
        self.assertEqual(current_rows[0]['summary'], '新版标题')
        for reverse in (False, True):
            with self.subTest(reverse=reverse):
                older = self.task('顺序')
                newer = self.task('顺序')
                self.fixture(older, '旧输入')
                self.fixture(newer, '新输入')
                for t in ([newer, older] if reverse else [older, newer]):
                    self.settle(t)
                main = ScanResultTask.objects.get(scan_project_id=older.project_id)
                self.assertEqual((main.scan_task_id, main.result_type),
                                 (newer.pk, '新输入'))
                _, old_rows = self.read(older)
                _, new_rows = self.read(newer)
                self.assertEqual(old_rows[0]['summary'], '旧输入')
                self.assertEqual(new_rows[0]['summary'], '新输入')

    def test_empty_later_task_keeps_project_stock_and_explains_scope(self):
        task = self.task('任务历史')
        self.fixture(task, '旧版标题')
        self.settle(task)
        empty = self.task('任务历史')
        self.settle(empty)
        data, rows = self.read(empty)
        self.assertEqual(rows, [])
        self.assertIn('项目当前活跃存量', data['scope_note'])
        msg = _build_project_user_msg(empty.project_id)
        self.assertIn('项目当前活跃存量', msg)
        self.assertIn('活跃漏洞: 1 条', msg)
