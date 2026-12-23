"""任务结果成功结算后发布，失败只保留暂存诊断，历史详情按任务配对。"""
import json
from types import SimpleNamespace
from unittest.mock import patch

from django.test import RequestFactory, TestCase

from Kunlun_M.const import VulnerabilityResult
from web.api.views import TaskResultApiView, TaskResultDetailApiView
from web.backend.views import exportresult
from web.index.models import (Project, ScanTask, ScanResultTask, ResultAnalysis,
                              TaintChain, TaskResultStage, publish_task_results)
from web.result_chains import ChainWriter
from web.result_occurrences import persist_results


def make_row(analysis='原始说明', line=7):
    row = VulnerabilityResult()
    row.id, row.language = '12', 'text'
    row.file_path, row.line_number = '普通.txt', line
    row.code_content, row.analysis = '第一句。第二句。', analysis
    row.is_unconfirm = False
    row.chain = [('source', '来源', '普通.txt', 3, 1),
                 ('sink', '输出', '普通.txt', line, 2)]
    return row


class ResultPublicationTests(TestCase):
    def setUp(self):
        project = Project.objects.create(project_name='合成发布')
        self.ok = ScanTask.objects.create(project_id=project.pk, task_name='成功',
                                          is_finished=1)
        self.bad = ScanTask.objects.create(project_id=project.pk, task_name='失败',
                                           is_finished=2)
        self.next = ScanTask.objects.create(project_id=project.pk, task_name='新版本',
                                            is_finished=2)
        self.factory = RequestFactory()

    def request(self, fmt='json'):
        request = self.factory.get('/', {'format': fmt, 'apitoken': 'local-test'})
        request.user = SimpleNamespace(is_authenticated=True)
        return request

    def api(self, task, view=TaskResultApiView):
        with patch('web.index.controller.API_TOKEN', 'local-test'):
            response = view.get(self.request(), task.pk)
        return json.loads(response.content)

    def detail(self, task, result_id, query=False):
        with patch('web.index.controller.API_TOKEN', 'local-test'):
            request = self.request()
            if query:
                request.GET = request.GET.copy()
                request.GET['task_id'] = str(task.pk)
                response = TaskResultDetailApiView.get(request, result_id)
            else:
                response = TaskResultDetailApiView.get(request, result_id, task_id=task.pk)
        return json.loads(response.content)

    def export(self, task, fmt='json'):
        with patch('web.index.controller.API_TOKEN', 'local-test'):
            return exportresult(self.request(fmt), task.pk)

    def publish_ok(self):
        persist_results(self.ok.pk, '', [make_row()], ChainWriter(self.ok.pk, None))
        result = ScanResultTask.objects.get(scan_task_id=self.ok.pk)
        ScanResultTask.objects.filter(pk=result.pk).update(
            verification_status='fp', verification_notes='人工确认')
        return result

    def test_relation_failure_keeps_last_success(self):
        result = self.publish_ok()
        before = list(ScanResultTask.objects.values())
        # 前一完整批次必须保留，随后中断的批次不得留下明细。
        previous, = persist_results(self.bad.pk, '', [make_row('前一批')],
                                    ChainWriter(self.bad.pk, None), batch_key='前一批')
        with patch('web.result_chains.ChainWriter.append',
                   side_effect=RuntimeError('关联写入失败')):
            with self.assertRaises(RuntimeError):
                persist_results(self.bad.pk, '', [make_row('本次未完成')],
                                ChainWriter(self.bad.pk, None))
        self.bad.refresh_from_db()
        ScanTask.objects.filter(pk=self.bad.pk).update(
            is_finished=0, exit_code=1, error_message='关联写入失败')
        self.assertEqual(list(ScanResultTask.objects.values()), before)
        self.assertEqual(ScanResultTask.objects.get(pk=result.pk).scan_task_id, self.ok.pk)
        self.assertEqual(ScanResultTask.objects.get(pk=result.pk).result_type, '原始说明')
        self.assertEqual(ScanResultTask.objects.get(pk=result.pk).verification_status, 'fp')
        self.assertEqual(self.api(self.ok)['code'], 200)
        self.assertEqual(self.api(self.ok)['message'][0]['result_type'], '原始说明')
        self.assertEqual(self.detail(self.ok, result.pk)['code'], 200)
        self.assertEqual(self.detail(self.ok, result.pk, query=True)['code'], 200)
        self.assertEqual(self.export(self.ok).status_code, 200)
        self.assertEqual(json.loads(self.export(self.ok).content)['message'][0]['result_type'],
                         '原始说明')
        self.assertEqual(self.api(self.bad)['code'], 403)
        self.assertEqual(self.detail(self.bad, result.pk)['code'], 403)
        self.assertEqual(self.export(self.bad).status_code, 409)
        from web.index.models import TaskWriteBatch
        self.assertEqual(TaskResultStage.objects.filter(task_id=self.bad.pk).count(), 1)
        self.assertFalse(TaskResultStage.objects.get(task_id=self.bad.pk).published)
        self.assertEqual(TaskResultStage.objects.get(task_id=self.bad.pk).pk, previous.pk)
        failed = TaskWriteBatch.objects.get(task_id=self.bad.pk, state='FAILED')
        self.assertEqual(TaskResultStage.objects.filter(batch=failed).count(), 0)
        self.assertEqual(TaintChain.objects.filter(scan_task=self.bad.pk).count(), 0)

    def test_publish_failure_rolls_back_whole_task(self):
        result = self.publish_ok()
        before = list(ScanResultTask.objects.values())
        persist_results(self.next.pk, '', [make_row('新说明')],
                        ChainWriter(self.next.pk, None))
        # 运行中的任务只有显式成功后才发布；关联写入失败必须整次回滚。
        ScanTask.objects.filter(pk=self.next.pk).update(is_finished=1)
        with patch('web.index.models.TaintChain.objects.bulk_create',
                   side_effect=RuntimeError('发布关联失败')):
            with self.assertRaises(RuntimeError):
                publish_task_results(self.next.pk)
        self.assertEqual(list(ScanResultTask.objects.values()), before)
        self.assertEqual(ScanResultTask.objects.get(pk=result.pk).scan_task_id, self.ok.pk)
        self.assertEqual(TaskResultStage.objects.get(task_id=self.next.pk).published, False)

    def test_failure_at_last_shard_or_export_keeps_old(self):
        result = self.publish_ok()
        # 模拟多分片已暂存后，最后分片/导出失败，任务按失败结算且不发布。
        persist_results(self.bad.pk, '', [make_row('甲说明', 7)], ChainWriter(self.bad.pk, None))
        persist_results(self.bad.pk, '', [make_row('乙说明', 8)], ChainWriter(self.bad.pk, None))
        ScanTask.objects.filter(pk=self.bad.pk).update(is_finished=0)
        self.assertEqual(TaskResultStage.objects.filter(task_id=self.bad.pk).count(), 2)
        self.assertEqual(ScanResultTask.objects.get(pk=result.pk).scan_task_id, self.ok.pk)
        self.assertEqual(self.detail(self.ok, result.pk)['code'], 200)
        self.assertEqual(self.export(self.ok).status_code, 200)
        self.assertEqual(self.export(self.bad).status_code, 409)

    def test_success_publishes_once_and_history_stays_task_scoped(self):
        result = self.publish_ok()
        persist_results(self.next.pk, '', [make_row('新说明')], ChainWriter(self.next.pk, None))
        ScanTask.objects.filter(pk=self.next.pk).update(is_finished=1, exit_code=0)
        self.assertEqual(publish_task_results(self.next.pk), 1)
        self.assertEqual(publish_task_results(self.next.pk), 0)
        master = ScanResultTask.objects.get(pk=result.pk)
        self.assertEqual(master.scan_task_id, self.next.pk)
        self.assertEqual(master.verification_status, 'fp')
        self.assertEqual(master.verification_notes, '人工确认')
        counts = (ScanResultTask.objects.count(), ResultAnalysis.objects.count(),
                  TaintChain.objects.count())
        self.assertEqual(publish_task_results(self.next.pk), 0)
        self.assertEqual((ScanResultTask.objects.count(), ResultAnalysis.objects.count(),
                          TaintChain.objects.count()), counts)
        old = self.detail(self.ok, result.pk)['message'][0]
        new = self.detail(self.next, result.pk)['message'][0]
        self.assertEqual(old['result_type'], '原始说明')
        self.assertEqual(new['result_type'], '新说明')
        self.assertEqual(self.api(self.ok)['message'][0]['result_type'], '原始说明')
        self.assertEqual(self.api(self.next)['message'][0]['result_type'], '新说明')
        self.assertEqual(self.export(self.ok).status_code, 200)
        self.assertEqual(self.export(self.next).status_code, 200)
