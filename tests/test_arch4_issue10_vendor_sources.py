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
        # 运行、失败、取消状态独立调用均拒绝且零写入。
        for state in (2, 0, -1):
            ScanTask.objects.filter(pk=task.pk).update(is_finished=state)
            self.assertEqual(apply_task_vendor_declarations(task.pk), 0)
        self.assertFalse(ProjectVendors.objects.filter(project_id=task.project_id).exists())
        # 真实成功结算后才应用，重复应用零变动。
        ScanTask.objects.filter(pk=task.pk).update(
            is_finished=1, settled_execution_attempt='v1')
        self.assertEqual(apply_task_vendor_declarations(task.pk), 1)
        self.assertEqual(apply_task_vendor_declarations(task.pk), 0)
        rows = list(ProjectVendors.objects.filter(project_id=task.project_id)
                    .values_list('name', 'version', 'source'))
        self.assertEqual(rows, [('book', '2', '目录乙')])
        update_and_new_project_vendor(task.project_id, 'book', '1', 'txt', '目录甲')
        rows = set(ProjectVendors.objects.filter(project_id=task.project_id)
                   .values_list('name', 'version', 'source'))
        self.assertEqual(rows, {('book', '1', '目录甲'), ('book', '2', '目录乙')})
