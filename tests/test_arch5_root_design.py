import json
import os
from tempfile import TemporaryDirectory
from unittest.mock import patch

from django.db import connection, transaction
from django.test import TestCase
from django.utils import timezone

from Kunlun_M.const import VulnerabilityResult
from utils import export
from web.index import models as m
from web.index.models import (ProjectVendors, ScanResultTask, ScanSlot,
                              ScanTask, TaskResultStage,
                              apply_task_vendor_declarations,
                              check_update_or_new_scanresult,
                              publish_task_results)
from web.index.task_lifecycle import (cancel_task, claim_task, recover_task,
                                      settle_failure, settle_success, start_task)
from web.result_chains import ChainWriter
from web.result_occurrences import persist_results


class RootDesignAcceptanceTests(TestCase):
    def make_task(self, state=3, **kwargs):
        return ScanTask.objects.create(
            task_name='根设计', target_path='根设计', parameter_config='[]',
            options_json=json.dumps({'language': 'php'}), is_finished=state,
            **kwargs)

    def test_lifecycle_service_distinguishes_outcomes_and_slot_once(self):
        task = self.make_task()
        ScanSlot.objects.get_or_create(slot=0)
        claimed = claim_task(task.pk, started_at=timezone.now(), options={},
                             max_concurrency=1)
        self.assertTrue(claimed.ok)
        self.assertEqual(ScanSlot.objects.filter(task_id=task.pk).count(), 1)
        self.assertFalse(claim_task(task.pk).ok)
        started = start_task(task.pk, claim=claimed.claim,
                             execution_attempt='exec-a')
        self.assertTrue(started.ok)
        stale = settle_success(task.pk, execution_attempt='wrong')
        self.assertFalse(stale.ok)
        self.assertEqual(stale.outcome, 'stale_execution')
        settled = settle_success(task.pk, execution_attempt='exec-a')
        self.assertTrue(settled.ok)
        self.assertEqual(ScanSlot.objects.filter(task_id=task.pk).count(), 0)
        repeat = settle_success(task.pk, execution_attempt='exec-a')
        self.assertEqual(repeat.outcome, 'already_done')
        late_fail = settle_failure(task.pk, 'exec-a', error_message='迟到')
        self.assertFalse(late_fail.ok)
        task.refresh_from_db()
        self.assertEqual(task.is_finished, 1)

    def test_delivery_confirmation_interruption_recovers_without_rewrite(self):
        with TemporaryDirectory() as td:
            with open(os.path.join(td, 'sid_data'), 'w', encoding='utf8') as fh:
                json.dump({'code': 1001, 'result': {
                    'vulnerabilities': [], 'coverage': {}}}, fh)
            dest = os.path.join(td, 'out.csv')
            task = self.make_task(state=2, execution_attempt='run-1')
            with patch.object(export, 'RUNNING_PATH', td):
                self.assertTrue(export.stage_task_export(
                    'target', 'sid', 'csv', dest, None, task.pk, 'run-1'))
            ScanTask.objects.filter(pk=task.pk).update(
                is_finished=1, execution_attempt='',
                settled_execution_attempt='run-1')

            def interrupt(execute, sql, params, many, context):
                if (os.path.exists(dest) and sql.lstrip().upper().startswith('UPDATE')
                        and 'export_status' in sql and 'delivered' in str(params)):
                    raise RuntimeError('模拟替换成功后写库中断')
                return execute(sql, params, many, context)

            with connection.execute_wrapper(interrupt):
                try:
                    with transaction.atomic():
                        export.deliver_task_export(task.pk, 'run-1')
                except RuntimeError:
                    pass
                else:
                    self.fail('expected confirmation interruption')
            self.assertTrue(os.path.isfile(dest))
            self.assertTrue(export.retry_task_export(task.pk))
            task.refresh_from_db()
            self.assertEqual((task.export_status, task.export_error),
                             ('delivered', ''))

    def test_newer_task_vendor_version_wins_and_old_replay_is_idempotent(self):
        def stage(task, version):
            ScanTask.objects.filter(pk=task.pk).update(
                execution_attempt='key-' + version)
            m.set_execution_attempt(task.pk, 'key-' + version)
            ctx = m.set_active_execution_task(task.pk)
            try:
                m.update_and_new_project_vendor(
                    task.project_id, 'book', version, 'txt', '目录')
            finally:
                m.reset_active_execution_task(ctx)
                m.clear_execution_attempt(task.pk, 'key-' + version)

        old = self.make_task(state=2)
        new = self.make_task(state=2, project_id=old.project_id)
        ScanTask.objects.filter(pk__in=[old.pk, new.pk]).update(
            target_path='根设计', project_id=old.project_id)
        stage(old, '1')
        stage(new, '2')
        for task, version in ((new, '2'), (old, '1')):
            ScanTask.objects.filter(pk=task.pk).update(
                is_finished=1, execution_attempt='',
                settled_execution_attempt='key-' + version)
            publish_task_results(task.pk, execution_attempt='key-' + version)
        self.assertEqual(list(ProjectVendors.objects.filter(
            project_id=old.project_id).values_list('version', flat=True)), ['2'])
        publish_task_results(old.pk, execution_attempt='key-1')
        self.assertEqual(list(ProjectVendors.objects.filter(
            project_id=old.project_id).values_list('version', flat=True)), ['2'])
