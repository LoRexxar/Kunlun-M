import json
from datetime import timedelta
from unittest.mock import patch

from django.test import TestCase
from django.utils import timezone

from web import ai_pipeline as ap
from web.index.models import (AiTriageQueue, ResultAiTriage, ScanTask,
                              check_update_or_new_scanresult)


class TriageProgressTests(TestCase):
    def test_stable_identity_lease_renew_and_progress(self):
        task = ScanTask.objects.create(
            task_name='分诊', target_path='分诊', parameter_config='[]',
            options_json=json.dumps(dict(language='php')), is_finished=1)
        for i in range(5):
            check_update_or_new_scanresult(
                task.pk, '9000', 'php', 'book:%d' % i, '书目%d' % i, '注释')
        clock = [timezone.now()]

        class Pool:
            def __init__(self):
                self.jobs = []

            def submit(self, fn, *args, **kwargs):
                self.jobs.append(lambda: fn(*args, **kwargs))

        pool = Pool()
        calls = []

        def answer(*args, **kwargs):
            calls.append(1)
            clock[0] += timedelta(seconds=110)
            return {'verdict': 'tp', 'reasoning': '说明'}

        with patch.object(timezone, 'now', side_effect=lambda: clock[0]), \
                patch.object(ap, '_get_executor', return_value=pool), \
                patch('web.utils_ai.chat_json', side_effect=answer):
            row = ap.enqueue_project_triage(task.project_id)
            pool.jobs[0]()
        row.refresh_from_db()
        self.assertEqual((row.status, row.processed, row.attempts), ('done', 5, 1))
        self.assertEqual(len(calls), 5)
        self.assertEqual(ResultAiTriage.objects.filter(task_id=task.pk).count(), 5)
