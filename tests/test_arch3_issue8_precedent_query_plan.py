import json

from django.db import connection
from django.test import TestCase
from django.test.utils import CaptureQueriesContext

from web import ai_pipeline as ap
from web.index.models import ScanResultTask, ScanTask, VerdictEvent
from web.index.models import check_update_or_new_scanresult
from web.pattern_suggest import _norm_pattern, valid_votes
from web.review_service import review_results
from web.verdict_ledger import pattern_verdict_mix, record_event


class PrecedentAndQueryPlanTests(TestCase):
    def make(self, name, rule):
        task = ScanTask.objects.create(
            task_name=name, target_path=name, parameter_config='[]',
            options_json=json.dumps(dict(language='php')), is_finished=1)
        result = check_update_or_new_scanresult(
            task.pk, rule, 'php', 'book.txt:1', '书名正文', '书名正文')
        ScanResultTask.objects.filter(pk=result.pk).update(verification_status='fp')
        return task, ScanResultTask.objects.get(pk=result.pk)

    def test_valid_deduped_and_revoked_precedents_match_ledger(self):
        cases = ('原判与归档副本', '只有迁移', '只有继承', '原判撤销后保留归档',
                 '同类独立两票', '无事件旧判例', '不同指纹时撤销')
        for index, mode in enumerate(cases):
            with self.subTest(mode=mode):
                rule = str(9300 + index)
                task, result = self.make(mode, rule)
                if mode in ('只有迁移', '只有继承'):
                    record_event(result.pk, '', 'fp',
                                 'migration' if mode == '只有迁移' else 'inherit-rescan',
                                 actor='迁移员')
                elif mode != '无事件旧判例':
                    event = record_event(result.pk, '', 'fp', 'human', actor='用户甲')
                    if mode in ('原判与归档副本', '原判撤销后保留归档',
                                '同类独立两票'):
                        _, copy = self.make(mode + '副本', rule)
                        copy_event = record_event(
                            copy.pk, '', 'fp', 'human',
                            actor='用户甲' if mode != '同类独立两票' else '用户乙')
                        if mode != '同类独立两票':
                            VerdictEvent.objects.filter(pk=copy_event.pk).update(
                                origin_key=event.origin_key)
                    if '撤销' in mode:
                        if mode == '不同指纹时撤销':
                            ScanResultTask.objects.filter(pk=result.pk).update(
                                source_code='另一标题')
                        review_results(
                            ScanResultTask.objects.filter(pk=result.pk), '',
                            actor='用户甲', mode='page')
                pat = _norm_pattern(result.source_code)
                mix = pattern_verdict_mix(pat, rule)
                all_valid = [ev['id'] for ev in valid_votes()
                             if ev['cvi_id'] == rule and ev['pattern_hash'] == pat]
                msg = ap.few_shot_examples(
                    rule, project_id=task.project_id, source_code=result.source_code)
                expected = {
                    '原判与归档副本': (1, 1, 1),
                    '只有迁移': (0, 0, 0),
                    '只有继承': (0, 0, 0),
                    '原判撤销后保留归档': (0, 0, 0),
                    '同类独立两票': (2, 2, 2),
                    '无事件旧判例': (0, 0, 1),
                    '不同指纹时撤销': (0, 0, 0),
                }[mode]
                self.assertEqual((len(all_valid), mix['major_n'] + mix['minor_n'],
                                  msg.count('人工结论')), expected)

    def test_real_few_shot_queries_use_indexes_not_full_scan(self):
        task, result = self.make('查询计划', '9400')
        event = record_event(result.pk, '', 'fp', 'human', actor='用户甲')
        _, copy = self.make('查询计划副本', '9400')
        copy_event = record_event(copy.pk, '', 'fp', 'human', actor='用户甲')
        VerdictEvent.objects.filter(pk=copy_event.pk).update(
            origin_key=event.origin_key)
        pat = _norm_pattern(result.source_code)
        with CaptureQueriesContext(connection) as ctx:
            ap.few_shot_examples('9400', project_id=task.project_id,
                                 source_code=result.source_code)
        sqls = [q['sql'] for q in ctx if 'FROM "verdict_event"' in q['sql']]
        self.assertTrue(sqls)
        plans = []
        with connection.cursor() as cursor:
            for sql in sqls:
                cursor.execute('EXPLAIN QUERY PLAN ' + sql)
                plans.extend(row[3] for row in cursor.fetchall())
        self.assertTrue(any('SEARCH verdict_event' in plan for plan in plans))
        self.assertFalse(any('SCAN verdict_event' in plan for plan in plans))
        # 定向模式查询直接命中复合索引。
        with connection.cursor() as cursor:
            cursor.execute(
                'EXPLAIN QUERY PLAN SELECT id FROM verdict_event '
                'WHERE cvi_id=? AND pattern_hash=? ORDER BY id DESC', ['9400', pat])
            details = [row[3] for row in cursor.fetchall()]
        self.assertTrue(any('verdict_rule_pattern_idx' in detail for detail in details))
        self.assertFalse(any('SCAN verdict_event' in detail for detail in details))
