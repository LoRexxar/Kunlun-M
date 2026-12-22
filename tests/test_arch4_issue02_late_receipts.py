from django.test import TestCase

from web.api.views_verify import TaskVerifyBatchApiView
from web.index.models import ScanResultTask, ScanTask, TaskResultStage, check_update_or_new_scanresult
from web.task_results import task_rows


class LateReceiptTests(TestCase):
    def test_older_task_multiple_receipts_do_not_steal_master(self):
        old = ScanTask.objects.create(task_name='同', target_path='同', parameter_config='[]',
                                     is_finished=1)
        new = ScanTask.objects.create(task_name='同', target_path='同', parameter_config='[]',
                                     is_finished=1)
        check_update_or_new_scanresult(new.pk, '9000', 'php', 'book:1', 'code', '新版')
        for i in range(2):
            check_update_or_new_scanresult(
                old.pk, '9000', 'php', 'book:1', 'code', '旧书%d' % i)
        master = ScanResultTask.objects.get(scan_project_id=new.project_id)
        self.assertEqual((master.scan_task_id, master.result_type),
                         (new.pk, '新版'))
        old_rows = task_rows(old)
        self.assertEqual(len(old_rows), 1)
        self.assertEqual(old_rows[0]['result_type'], '多条说明（并列）')
        self.assertEqual(old_rows[0]['analyses'], ['旧书0', '旧书1'])
        self.assertEqual(task_rows(new)[0]['result_type'], '新版')
