import json
from types import SimpleNamespace
from unittest.mock import patch

from django.test import RequestFactory, TestCase

from web import ai_pipeline as ap
from web.api import views_verify
from web.index.models import Project, ScanResultTask, ScanTask, check_update_or_new_scanresult


class ReviewSemanticsTests(TestCase):
    def task(self, name):
        return ScanTask.objects.create(task_name=name, target_path=name,
                                       parameter_config='[]',
                                       options_json=json.dumps(dict(language='php')),
                                       is_finished=1)

    def add(self, task, rule, text, pending=False):
        return check_update_or_new_scanresult(
            task.pk, rule, 'php', 'book.txt:1', '标题', text, pending)

    def verify(self, item, status, batch=False):
        request = RequestFactory().post(
            '/?apitoken=local-test',
            data=json.dumps(dict(status=status, verified_by='复核员')),
            content_type='application/json')
        request.user = SimpleNamespace(is_authenticated=True, username='复核员')
        with patch('web.index.controller.API_TOKEN', 'local-test'):
            if batch:
                response = views_verify.TaskVerifyBatchApiView.as_view()(request, task_id=item.pk)
            else:
                response = views_verify.TaskVerifyResultApiView if False else \
                    views_verify.TaskResultVerifyApiView.as_view()(request, result_id=item.pk)
        return json.loads(response.content)

    def test_only_fp_tp_are_evidence_labels_and_same_rule(self):
        for status, present, markfp, marktp in (
                ('fp', True, True, False), ('tp', True, False, True),
                ('unknown', False, False, False), ('pending', False, False, False),
                ('stale', False, False, False), ('verified', False, False, False),
                ('confirmed', False, False, False), ('', False, False, False)):
            with self.subTest(status=status):
                rule = '9240' if status == '' else '9240' + str(abs(hash(status)) % 1000)
                t = self.task('语义' + status)
                r = self.add(t, '9200', '样本') if False else self.add(t, rule, '样本')
                ScanResultTask.objects.filter(pk=r.pk).update(verification_status=status)
                msg = ap.few_shot_examples(rule, project_id=t.project_id, source_code='书名')
                self.assertEqual('误报 FP' in msg, markfp)
                self.assertEqual('真实漏洞 TP' in msg, marktp)
                self.assertEqual(('人工结论' in msg), present)
        # 同项目不同类别不能作为判例。
        t = self.task('跨类别')
        self.add(t, '9201', '待定样本', pending=True)
        msg = ap.few_shot_examples('9202', project_id=t.project_id, source_code='书名')
        self.assertNotIn('待定样本', msg)
        self.assertNotIn('误报 FP', msg)

    def test_page_api_batch_unconfirm_consistent(self):
        for status, expected in (('fp', False), ('tp', False)):
            for mode in ('页面', 'api', 'batch'):
                t = self.task('渠道' + mode + status)
                r = self.add(t, '9231', '样本', pending=True)
                if mode == '页面':
                    request = RequestFactory().post('/', data={'action': status})
                    request.user = SimpleNamespace(is_authenticated=True, username='复核员')
                    from web.dashboard.interface.scanresult import ScanResultVerifyView
                    response = json.loads(
                        ScanResultVerifyView.as_view()(request, vul_id=r.pk).content)
                    self.assertEqual(response['code'], 200)
                elif mode == 'api':
                    self.assertEqual(self.verify(r, status)['code'], 200)
                else:
                    from web.api.views_verify import TaskVerifyBatchApiView
                    request = RequestFactory().post(
                        '/?apitoken=local-test',
                        data=json.dumps(dict(status=status)),
                        content_type='application/json')
                    request.user = SimpleNamespace(is_authenticated=True, username='复核员')
                    with patch('web.index.controller.API_TOKEN', 'local-test'):
                        TaskVerifyBatchApiView.as_view()(request, task_id=t.pk)
                r.refresh_from_db()
                self.assertEqual(r.is_unconfirm, expected)
                self.assertEqual(r.verification_status, status)
