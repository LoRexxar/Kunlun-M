"""使用 Django 测试库验证已生成记录的持久化和页面读取。"""
from types import SimpleNamespace

from django.db import connection
from django.test import TestCase
from django.test.utils import CaptureQueriesContext

from web.index.models import Project, ScanResultTask, ScanTask, TaintChain, TaskResultStage
from web.result_chains import ChainWriter, chain_map, chain_summary
from web.task_results import task_result_counts, task_rows


def row(task, rid):
    return SimpleNamespace(scan_task_id=task, id=rid)


def context(path, line):
    return f'{path}:{line}'


class ResultChainTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.project = Project.objects.create(project_name='关联', project_hash='chain')
        for pk in (1, 2, 3):
            ScanTask.objects.create(
                pk=pk, project_id=cls.project.pk, task_name=f'任务{pk}', target_path='图书',
                parameter_config='[]', is_finished=1, settled_execution_attempt=f'执行{pk}')

    def result(self, pk, owner):
        return ScanResultTask.objects.create(
            pk=pk, scan_task_id=owner, scan_project_id=self.project.pk,
            cvi_id='9000', language='txt', vulfile_path=f'图书:{pk}',
            source_code='章节', result_type='记录')

    def assert_rejected(self, task_id, result_id):
        def snapshot():
            return (list(TaintChain.objects.order_by('pk').values()),
                    list(TaskResultStage.objects.order_by('pk').values()),
                    list(ScanResultTask.objects.order_by('pk').values()),
                    task_result_counts([1, 2, 3]),
                    [task_rows(task) for task in ScanTask.objects.order_by('pk')])
        before = snapshot()
        with CaptureQueriesContext(connection) as queries:
            self.assertIs(ChainWriter(task_id, context).append(
                result_id, [('记录', '不应写入', 'a', 1)]), False)
        self.assertEqual([q['sql'] for q in queries if q['sql'].lstrip().upper().startswith(
            ('INSERT', 'UPDATE', 'DELETE', 'REPLACE'))], [])
        self.assertEqual(snapshot(), before)

    def test_missing_task_rejected(self):
        self.result(7, 1)
        self.assert_rejected(999, 7)

    def test_missing_result_rejected(self):
        self.assert_rejected(1, 999)

    def test_same_project_without_receipt_rejected(self):
        self.result(7, 1)
        self.assert_rejected(2, 7)
        TaintChain.objects.create(scan_task=2, vul_result=7, node_name='历史只读')
        self.assert_rejected(2, 7)

    def test_groups_and_resume(self):
        self.result(7, 2)
        self.result(8, 2)
        TaskResultStage.objects.create(
            task_id=3, execution_attempt='执行3', params_json='{}',
            published=True, published_result_id=7)
        writer = ChainWriter(2, context)
        writer.append(7, [])
        writer.append(7, [('记录', '甲', 'a', 8, 3), '备注', ('记录', '乙', 'b', 9)])
        writer.append(8, [('记录', '丙', 'c', 4)])
        writer.append(7, [('记录', '丁', 'd', 2)])
        ChainWriter(2, context).append(7, [('记录', '戊', 'e', 5)])
        ChainWriter(3, context).append(7, [('记录', '己', 'f', 6)])
        self.assertEqual(list(TaintChain.objects.order_by('id').values_list(
            'scan_task', 'vul_result', 'chain_index', 'step_order', 'node_name', 'source_code', 'vid')),
            [(2, 7, 0, 0, '甲', 'a:8', 3), (2, 7, 0, 1, '乙', 'b:9', None),
             (2, 8, 0, 0, '丙', 'c:4', None), (2, 7, 1, 0, '丁', 'd:2', None),
             (2, 7, 2, 0, '戊', 'e:5', None), (3, 7, 0, 0, '己', 'f:6', None)])

    def test_current_pairs_only(self):
        self.result(7, 1)
        self.result(8, 2)
        self.result(9, 2)
        a, b = ChainWriter(1, context), ChainWriter(2, context)
        a.append(7, [('记录', '甲', 'a', 1), ('记录', '乙', 'b', 2)])
        a.append(7, [('记录', '丙', 'c', 3)])
        b.append(8, [('记录', '丁', 'd', 4)])
        # 历史配对仅供读取，不能通过普通写入入口制造。
        for task, rid, name, path, line in (
                (2, 7, '错配一', 'e', 5), (1, 8, '错配二', 'f', 6), (1, 9, '仅历史', 'g', 7)):
            TaintChain.objects.create(scan_task=task, vul_result=rid, node_label='记录',
                                      node_name=name, file_path=path, lineno=line,
                                      source_code=context(path, line))
        rows = [row(1, 7), row(2, 8), row(2, 9)]
        for list_view in (True, False):
            with self.assertNumQueries(1):
                groups = chain_map(rows, list_view=list_view)
            self.assertEqual(set(groups), {(1, 7), (2, 8)})
            nodes, single, empty = [groups.get((r.scan_task_id, r.id), []) for r in rows]
            self.assertEqual([n['content'] for n in nodes], list('乙甲丙' if list_view else '甲乙丙'))
            self.assertEqual([n['position'] for n in nodes], [0, 1, 0])
            self.assertEqual(chain_summary(nodes).count('→'), 1)
            self.assertEqual(single[0]['source_code' if list_view else 'source'], 'd:4')
            self.assertEqual(single[0]['lineno'], 4 if list_view else '4')
            self.assertEqual(empty, [])

    def test_branch_summary_keeps_original_node(self):
        self.result(7, 1)
        ChainWriter(1, context).append(7, [('operator', 'echo', 'a', 1), ('branch', '$qty', 'a', 1)])
        nodes = chain_map([row(1, 7)], list_view=True)[1, 7]
        self.assertIn('分支（$qty）', chain_summary(nodes))
        self.assertEqual((nodes[0]['type'], nodes[0]['content']), ('branch', '$qty'))

    def test_legacy_conflict(self):
        self.result(7, 2)
        for step in (0, 1, 0):
            TaintChain.objects.create(scan_task=1, vul_result=7, chain_index=0,
                                      step_order=step, node_name=str(step))
        for list_view in (True, False):
            nodes = chain_map([row(1, 7)], list_view=list_view)[1, 7]
            self.assertEqual([n['step_order'] for n in nodes], [0, 1, 0])
            self.assertTrue(all(n['conflict'] for n in nodes))
            self.assertIn('顺序未知', chain_summary(nodes))
            self.assertNotIn('→', chain_summary(nodes))
        self.assertEqual(TaintChain.objects.count(), 3)
