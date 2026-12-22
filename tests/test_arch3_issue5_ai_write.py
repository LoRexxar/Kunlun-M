import json
from unittest.mock import patch

from django.test import TestCase

from web import ai_pipeline as ap
from web.index.models import (ResultAiTriage, ScanResultTask, ScanTask,
                              TaintChain, check_update_or_new_scanresult,
                              result_ai_evidence_version, save_ai_verdict)


class AiWriteContractTests(TestCase):
    def make(self, name):
        task = ScanTask.objects.create(
            task_name=name, target_path=name, parameter_config='[]',
            options_json=json.dumps(dict(language='php')), is_finished=1)
        result = check_update_or_new_scanresult(
            task.pk, '9000', 'php', 'book.txt:1', '书名', '原始')
        TaintChain.objects.create(
            scan_task=task.pk, vul_result=result.pk, node_label='note',
            node_name='旧关联', file_path='book.txt', lineno=1, source_code='旧关联')
        return task, result

    def test_new_request_after_evidence_change_saves_and_matches_history(self):
        task, result = self.make('已有记录后变化')
        save_ai_verdict(result, 'fp', 'high', '旧判定', '', 'keep')
        TaintChain.objects.create(
            scan_task=task.pk, vul_result=result.pk, node_label='note',
            node_name='当前标题', file_path='book.txt', lineno=1, source_code='当前标题')
        with patch('web.utils_ai.chat_json', return_value={
                'verdict': 'tp', 'reasoning': '模拟新判定'}) as callback:
            ok, verdict = ap.analyze_vul_object(
                ScanResultTask.objects.get(pk=result.pk), '当前标题', '文案')
        self.assertEqual((ok, verdict), (True, 'tp'))
        self.assertEqual(callback.call_count, 1)
        result.refresh_from_db()
        record = ResultAiTriage.objects.get(result_id=result.pk, task_id=task.pk)
        self.assertEqual((result.ai_verdict, record.ai_verdict), ('tp', 'tp'))
        self.assertEqual(record.evidence_version,
                         result_ai_evidence_version(result, task_id=task.pk))
        self.assertFalse(result.ai_needs_review)

    def test_stale_old_reply_is_distinguished_and_does_not_overwrite(self):
        task, result = self.make('迟到拒绝')
        obj = ScanResultTask.objects.get(pk=result.pk)
        old_evidence = result_ai_evidence_version(obj, task_id=task.pk)

        def late(*args, **kwargs):
            TaintChain.objects.create(
                scan_task=task.pk, vul_result=result.pk, node_label='note',
                node_name='新证据', file_path='book.txt', lineno=1, source_code='新证据')
            current = ScanResultTask.objects.get(pk=result.pk)
            saved = save_ai_verdict(current, 'tp', 'high', '新判定', '', 'keep')
            self.assertEqual(saved._ai_write_status, 'saved')
            return {'verdict': 'fp', 'reasoning': '过期结果'}

        with patch('web.utils_ai.chat_json', side_effect=late):
            ok, verdict = ap.analyze_vul_object(obj, '旧内容', '')
        self.assertEqual((ok, verdict), (False, 'fp'))
        result.refresh_from_db()
        self.assertEqual(result.ai_verdict, 'tp')
        self.assertTrue(old_evidence)
        self.assertEqual(list(ResultAiTriage.objects.filter(
            result_id=result.pk, task_id=task.pk).values_list('ai_verdict', flat=True)),
            ['tp'])

    def test_same_evidence_retry_and_first_judgment_save(self):
        task, result = self.make('同版本重试')
        with patch('web.utils_ai.chat_json', return_value={'verdict': 'fp'}):
            self.assertEqual(ap.analyze_vul_object(result, '', '')[:2], (True, 'fp'))
            self.assertEqual(ap.analyze_vul_object(result, '', '')[:2], (True, 'fp'))
        result.refresh_from_db()
        self.assertEqual(result.ai_verdict, 'fp')
