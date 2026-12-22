from django.test import TestCase

from web.index.models import (ProjectVendors, ScanTask,
                              apply_task_vendor_declarations,
                              set_active_execution_task, reset_active_execution_task,
                              set_execution_attempt, clear_execution_attempt,
                              update_and_new_project_vendor)


class VendorSourceTests(TestCase):
    def test_sources_coexist_and_task_declarations_apply_only_on_success(self):
        task = ScanTask.objects.create(
            task_name='组件', target_path='组件', parameter_config='[]',
            is_finished=2, execution_attempt='v1')
        set_execution_attempt(task.pk, 'v1')
        token = set_active_execution_task(task.pk)
        update_and_new_project_vendor(task.project_id, 'book', '2', 'txt', '目录乙')
        reset_active_execution_task(token)
        clear_execution_attempt(task.pk)
        self.assertFalse(ProjectVendors.objects.filter(project_id=task.project_id).exists())
        # 未成功不应用；成功后按来源并存。
        apply_task_vendor_declarations(task.pk)
        rows = list(ProjectVendors.objects.filter(project_id=task.project_id)
                    .values_list('name', 'version', 'source'))
        self.assertEqual(rows, [('book', '2', '目录乙')])
        update_and_new_project_vendor(task.project_id, 'book', '1', 'txt', '目录甲')
        rows = set(ProjectVendors.objects.filter(project_id=task.project_id)
                   .values_list('name', 'version', 'source'))
        self.assertEqual(rows, {('book', '1', '目录甲'), ('book', '2', '目录乙')})
