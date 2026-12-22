"""质量统计只使用合成明细和内存库，不运行扫描。"""
from django.test import SimpleTestCase, TestCase

from tests.test_fp_reconcile import OLD, shard, task
from tests.test_result_analysis import record
from tools.ci_scan import _task_results
from tools.fp_compare import compare
from web.index.models import ScanTask


class ExportTests(TestCase):
    def test_task_scope(self):
        a, b = [ScanTask.objects.create(task_name='合成', is_finished=1) for _ in range(2)]
        record(a, '甲待定', '共享', pending=True)
        record(b, '乙说明', '共享')
        record(a, '甲确认', '仅甲')
        record(b, '乙待定', '仅乙', pending=True)
        self.assertEqual({r['result_type'] for r in _task_results(a, True)}, {'甲待定', '甲确认'})
        self.assertEqual([r['result_type'] for r in _task_results(a, False)], ['甲确认'])
        self.assertEqual([r['result_type'] for r in _task_results(b, False)], ['乙说明'])
        self.assertEqual(len(_task_results(b, True)), 2)


def receipt(*rows):
    item = task(*[{'language': '甲', **r} for r in rows], expected_shards=['甲', '乙'],
                coverage=[dict(OLD, processed=True, language='甲')])
    item['export']['task_id'] = item['id']
    item['result'] = {'language': '甲,乙', 'coverage': {'complete': True, 'shards': [
        {'language': lang, 'complete': True, 'coverage': {'complete': True}} for lang in ('甲', '乙')]}}
    return item


class EvidenceTests(SimpleTestCase):
    def test_execution(self):
        for change in ({'complete': False}, {'shards': []}, {'shards': [{'language': '甲', 'complete': True}]}):
            item = receipt()
            item['result']['coverage'].update(change)
            self.assertEqual(compare([OLD], [item])['身份统计'], {'缺覆盖证据': 1})
        for change in ({'error': '失败'}, {'timeout': True}, {'complete': False},
                       {'coverage': {'complete': True, 'pb_budget_tripped': True}}):
            item = receipt()
            item['result']['coverage']['shards'][1].update(change)
            self.assertEqual(compare([OLD], [item])['身份统计'], {'缺覆盖证据': 1})

    def test_partial(self):
        for lang, expected in [('甲', '仍见'), ('乙', '缺覆盖证据')]:
            item = receipt(dict(OLD, language=lang))
            item['status'] = 'timeout'
            item['result']['coverage']['shards'][1]['complete'] = False
            report = compare([OLD], [item])
            self.assertEqual(report['身份统计'], {expected: 1})
            self.assertFalse(report['核验行数'])

    def test_missing_project(self):
        report = compare([OLD, dict(OLD, id=8, scan_project_id=3)], [shard(10, expected=['左'])])
        batch = report['批次']['甲']
        self.assertFalse(batch['完整'])
        self.assertEqual(batch['项目']['3']['问题'][0], '缺整个项目')
        self.assertEqual(batch['核账汇总']['不可比'], 1)

    def test_positions(self):
        rows = [dict(OLD, id=7+i, occurrence=['line', 2, i]) for i in range(2)]
        item = receipt(*rows)
        item['export'].update(unique=2, in_db=2)
        self.assertEqual(compare(rows, [item])['身份统计'], {'仍见': 2})
        self.assertEqual(compare([OLD], [item])['身份统计'], {'身份冲突': 1})
        unresolved = dict(OLD, occurrence=['unresolved', 10, []])
        self.assertEqual(compare([unresolved], [item])['身份统计'], {'旧身份缺证': 1})

    def test_controls(self):
        item = receipt(dict(OLD, id=9, vulfile_path='新:1', verification_status=''))
        report = compare([dict(OLD, expected_present=True)], [item])
        self.assertEqual(report['应保留对照消失ID'], [7])
        self.assertEqual(report['新增任务及ID']['未判'], [(10, 9)])
        item['result']['coverage']['complete'] = False
        self.assertFalse(compare([dict(OLD, expected_present=True)], [item])['应保留对照消失ID'])

    def test_position_text(self):
        rows = [dict(OLD, id=7+i, occurrence=['line', '完整文本', 2, i]) for i in range(2)]
        item = receipt(*rows)
        item['export'].update(unique=2, in_db=2)
        self.assertEqual(compare(rows, [item])['身份统计'], {'仍见': 2})
        old = dict(OLD, occurrence=['line', '变更前文本', 2, 0])
        item['coverage'] = [dict(old, processed=True, language='甲')]
        self.assertEqual(compare([old], [item])['身份统计'], {'身份冲突': 1})

    def test_language(self):
        for field in ('result', 'coverage', 'shard', 'row'):
            item = receipt(dict(OLD, id=9, vulfile_path='新增:3'))
            locations = {'result': item['result'], 'coverage': item['coverage'][0],
                         'shard': item['result']['coverage']['shards'][0], 'row': item['rows'][0]}
            del locations[field]['language']
            self.assertEqual(compare([OLD], [item])['身份统计'], {'缺覆盖证据': 1})
        item = receipt()
        item['result']['language'] = '甲,丙'
        self.assertEqual(compare([OLD], [item])['身份统计'], {'缺覆盖证据': 1})

    def test_wrong_shard_or_missing_result(self):
        old = dict(OLD, language='乙')
        for item in (receipt(), receipt(OLD)):
            self.assertEqual(compare([old], [item])['身份统计'], {'缺覆盖证据': 1})
        item = receipt()
        del item['result']
        self.assertEqual(compare([OLD], [item])['身份统计'], {'缺覆盖证据': 1})

    def test_verdict_evidence(self):
        rows = [dict(OLD, id=i, vulfile_path=f'新:{i}', **values) for i, values in enumerate([
            {}, {'verification_status': 'pending'}, {'verification_status': 'fp'},
            {'manual_verdict': '保留'}, {'verification_status': 'tp'},
            {'verification_status': 'unknown'}], 10)]
        report = compare([OLD], [receipt(*rows)])
        self.assertEqual(report['新增任务及ID'], {'未判': [(10, 11)], '判定缺证': [(10, 10), (10, 15)],
                                            '已有判定记录': [(10, 12), (10, 13), (10, 14)]})

    def test_aggregate_schema(self):
        from core.scan_receipts import aggregate_receipts
        coverage = dict(graph='unavailable', graph_source='build', cache_scan_id=None,
                        complete=True, analysis_state='not_required', graph_required=False,
                        graph_issue='build_failed', applicable_files=None, incomplete_files=None,
                        edges_complete=None, php_incomplete_files=None,
                        pb_budget_tripped=False, analysis_warnings=[])
        item = receipt()
        item['expected_shards'] = ['甲']
        payload = dict(code=1001, result=dict(vulnerabilities=[], coverage=coverage))
        item.update(aggregate_receipts([('甲', payload, None)], 1, 1, '合成'))
        self.assertEqual(compare([OLD], [item])['身份统计'], {'覆盖内未见': 1})
        coverage.update(graph_required=True)
        payload = dict(code=1001, result=dict(vulnerabilities=[], coverage=coverage))
        item.update(aggregate_receipts([('甲', payload, None)], 1, 1, '合成'))
        self.assertEqual(compare([OLD], [item])['身份统计'], {'缺覆盖证据': 1})
