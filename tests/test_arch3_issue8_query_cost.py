import json
from unittest.mock import patch

from django.db import connection
from django.test import TestCase
from django.test.utils import CaptureQueriesContext

from web import ai_pipeline as ap
from web.index.models import (ScanResultTask, ScanTask,
                              check_update_or_new_scanresult,
                              result_ai_evidence_version,
                              result_ai_evidence_versions_batch)


class QueryCostTests(TestCase):
    def test_enqueue_100_results_under_30_queries(self):
        task = ScanTask.objects.create(
            task_name='开销', target_path='开销', parameter_config='[]',
            options_json=json.dumps(dict(language='php')), is_finished=1)
        for i in range(100):
            check_update_or_new_scanresult(
                task.pk, '9000', 'php', 'book:%d' % (i + 1), '书名%d' % i, '文案', False)

        class Submit:
            def submit(self, fn, *args, **kwargs):
                pass

        with patch.object(ap, '_get_executor', return_value=Submit()), \
                CaptureQueriesContext(connection) as ctx:
            row = ap.enqueue_project_triage(task.project_id)
        self.assertEqual(row.status, 'pending')
        self.assertLess(len(ctx), 30)

    def test_batch_evidence_versions_match_single_and_no_full_ledger_read(self):
        task = ScanTask.objects.create(
            task_name='判例读取', target_path='判例读取', parameter_config='[]',
            options_json=json.dumps(dict(language='php')), is_finished=1)
        rows = [check_update_or_new_scanresult(
            task.pk, '9010', 'php', 'book:%d' % (i + 1), '书名%d' % i, '文案', False)
            for i in range(10)]
        batch = result_ai_evidence_versions_batch(rows)
        for row in rows:
            self.assertEqual(batch[row.id],
                             result_ai_evidence_version(row, task_id=task.pk))
        with CaptureQueriesContext(connection) as ctx:
            for i in range(10):
                ap.few_shot_examples('9010', project_id=task.project_id,
                                     source_code='普通书目%d' % i)
        full_reads = [q['sql'] for q in ctx if 'FROM "verdict_event"' in q['sql']
                      and ' WHERE ' not in q['sql'].upper()]
        self.assertEqual(full_reads, [])
