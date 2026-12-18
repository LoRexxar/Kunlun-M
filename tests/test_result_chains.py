"""使用 Django 测试库验证已生成记录的持久化和页面读取。"""
from types import SimpleNamespace

from django.test import TestCase


def row(task, rid):
    return SimpleNamespace(scan_task_id=task, id=rid)


def context(path, line):
    return f'{path}:{line}'


class ResultChainTests(TestCase):
    def test_groups_and_resume(self):
        from web.index.models import TaintChain
        from web.result_chains import ChainWriter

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
        from web.result_chains import ChainWriter, chain_map, chain_summary

        a, b = ChainWriter(1, context), ChainWriter(2, context)
        a.append(7, [('记录', '甲', 'a', 1), ('记录', '乙', 'b', 2)])
        a.append(7, [('记录', '丙', 'c', 3)])
        b.append(8, [('记录', '丁', 'd', 4)])
        b.append(7, [('记录', '错配一', 'e', 5)])
        a.append(8, [('记录', '错配二', 'f', 6)])
        a.append(9, [('记录', '仅历史', 'g', 7)])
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
        from web.result_chains import ChainWriter, chain_map, chain_summary

        ChainWriter(1, context).append(7, [('operator', 'echo', 'a', 1), ('branch', '$qty', 'a', 1)])
        nodes = chain_map([row(1, 7)], list_view=True)[1, 7]
        self.assertIn('分支（$qty）', chain_summary(nodes))
        self.assertEqual((nodes[0]['type'], nodes[0]['content']), ('branch', '$qty'))

    def test_legacy_conflict(self):
        from web.index.models import TaintChain
        from web.result_chains import chain_map, chain_summary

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
