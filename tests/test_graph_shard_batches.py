"""用手写图书数据验证 CLI 语种分片，只执行编排和数据库读写。"""
from contextlib import ExitStack
from unittest.mock import Mock, patch

from django.test import TestCase

from core import cli, scanner
from Kunlun_M.const import VulnerabilityResult
from web.index import task_lifecycle as life
from web.index.models import (ScanTask, ScanResultTask, TaskResultStage, TaskWriteBatch,
                              ResultAnalysis, TaintChain)
from web.write_batches import producing


class GraphShardBatchTests(TestCase):
    def setUp(self):
        self.task = ScanTask.objects.create(task_name='书库', target_path='书库',
                                            parameter_config='[]', is_finished=2)
        self.pk = self.task.pk
        self.receipts = {}
        self.between = []
        self.aggregate = []

    def run_languages(self, data, *, fail=None, probe=False):
        # 保留实际 CLI 循环、生产登记、分片写入、汇总及结算。屏蔽所有扫描和文件操作。
        @producing
        def scan(target_directory, a_sid=None, s_sid=None, language=None, **kwargs):
            name, = language
            rows = []
            for number, text in enumerate(data[name], 1):
                row = VulnerabilityResult.from_match(
                    ('book.txt', number, '标题'), '9000', name)
                row.analysis = text
                row.chain = [('note', text, 'book.txt', number)]
                rows.append(row)
            scanner._persist_graph_results(a_sid, target_directory, language, rows, None, {}, [])
            if fail == name:
                raise RuntimeError('模拟分片写入后失败')
            self.receipts[s_sid] = dict(code=1001, result=dict(
                vulnerabilities=[dict(title=text) for text in data[name]],
                coverage=dict(complete=True)))
            return True

        def running(sid):
            item = Mock()
            item.status.return_value = {}
            def receipt(*args):
                if args:
                    self.aggregate.append(args[0])
                    return
                # 已退出本片生产者，尚未进入下一个分片。
                if probe:
                    self.between.append(life.settle_success(self.pk).outcome)
                return self.receipts.get(sid)
            item.data.side_effect = receipt
            return item

        with ExitStack() as stack:
            for name in ('load_kunlunmignore', 'Vendors', 'write_to_file', 'ast_object',
                         'Directory', 'ParseArgs', 'Detection', 'get_sid'):
                stack.enter_context(patch.object(cli, name))
            cli.get_sid.return_value = '总回执'
            cli.ast_object.decompiled_files = []
            cli.ParseArgs.return_value.target_directory.return_value = '书库'
            cli.ParseArgs.return_value.special_rules = None
            cli.Directory.return_value.collect_files.return_value = ([], 0, 0)
            cli.Detection.return_value.language = list(data)
            cli.Detection.return_value.framework = []
            stack.enter_context(patch('core.graph.graph_pipeline.scan_input_digest', return_value='合成'))
            stack.enter_context(patch.object(cli, 'Running', side_effect=running))
            stack.enter_context(patch.object(cli, 'scan', scan))
            cli.start('书库', 'json', '', None, str(self.pk), 'all', skip_display=True)

    def assert_published(self, data):
        expected = sorted((name, text) for name, values in data.items() for text in values)
        self.assertTrue(life.settle_success(self.pk).ok)
        self.assertEqual(sorted(ScanResultTask.objects.values_list('language', 'result_type')), expected)
        self.assertEqual(TaskResultStage.objects.filter(published=True).count(), len(expected))
        self.assertEqual(TaintChain.objects.count(), len(expected))
        self.assertFalse(ResultAnalysis.objects.exists())
        self.assertEqual(TaskWriteBatch.objects.filter(
            producer='start', state='PUBLISHED').count(), 1)
        keys_by_producer = []
        for producer in ('scan', 'ordinary'):
            keys = TaskWriteBatch.objects.filter(producer=producer, state='PUBLISHED')
            self.assertEqual(keys.count(), len(data))
            self.assertEqual(keys.values('batch_key').distinct().count(), len(data))
            keys_by_producer.append(set(keys.values_list('batch_key', flat=True)))
        self.assertEqual(*keys_by_producer)

    def test_different_lengths(self):
        data = {'甲': ['一'], '乙': ['二', '三']}
        self.run_languages(data, probe=True)
        self.assertEqual(self.between, ['batch_pending', 'batch_pending'])
        self.assert_published(data)

    def test_same_length_reverse_order_and_retry(self):
        data = {'甲': ['一'], '乙': ['二']}
        self.run_languages(data)
        before = list(TaskResultStage.objects.values())
        self.run_languages(dict(reversed(list(data.items()))), probe=True)
        self.assertEqual(self.between, ['batch_pending', 'batch_pending'])
        self.assertEqual(before, list(TaskResultStage.objects.values()))
        self.assert_published(data)

    def test_empty_shards_hold_settlement_until_aggregate(self):
        data = {'甲': [], '乙': []}
        self.run_languages(data, probe=True)
        self.assertEqual(self.between, ['batch_pending', 'batch_pending'])
        self.assert_published(data)

    def test_empty_and_nonempty(self):
        data = {'甲': [], '乙': ['二']}
        self.run_languages(data)
        self.assert_published(data)

    def test_retry_conflict_preserves_original_rows(self):
        data = {'甲': ['一'], '乙': ['二']}
        self.run_languages(data)
        before = list(TaskResultStage.objects.values())
        receipts = list(self.aggregate)
        for changed in (['不同'], ['二', '三']):
            with self.assertRaisesRegex(RuntimeError, '冲突'):
                self.run_languages({'乙': changed, '甲': ['一']})
            self.assertEqual(life.settle_success(self.pk).outcome, 'batch_pending')
            self.assertEqual(receipts, self.aggregate)
            self.assertEqual(before, list(TaskResultStage.objects.values()))
            self.assertFalse(ScanResultTask.objects.exists())
        self.run_languages(data)
        self.assert_published(data)

    def test_failed_shard_cannot_publish_first_shard(self):
        data = {'甲': ['一'], '乙': ['二']}
        with self.assertRaisesRegex(RuntimeError, '模拟分片写入后失败'):
            self.run_languages(data, fail='乙')
        self.assertEqual(life.settle_success(self.pk).outcome, 'batch_pending')
        self.assertFalse(ScanResultTask.objects.exists())
        self.assertFalse(TaintChain.objects.exists())
        self.assertFalse(TaskResultStage.objects.filter(published=True).exists())
        self.run_languages(data)
        self.assert_published(data)

    def assert_conflict(self, changed):
        before = list(TaskResultStage.objects.order_by('pk').values())
        receipts = list(self.aggregate)
        with self.assertRaisesRegex(RuntimeError, '冲突'):
            self.run_languages(changed)
        self.assertEqual(receipts, self.aggregate)
        self.assertEqual(before, list(TaskResultStage.objects.order_by('pk').values()))
        self.assertEqual(life.settle_success(self.pk).outcome, 'batch_pending')
        self.assertFalse(ScanResultTask.objects.exists())
        self.assertFalse(TaintChain.objects.exists())

    def test_complete_roster_includes_empty_language(self):
        data = {'甲': ['一', '二'], '乙': ['三'], '丙': []}
        self.run_languages(data)
        self.assertEqual(self.aggregate[-1]['code'], 1001)
        for changed in ({'甲': data['甲']}, dict(data, 丁=[]),
                        {'甲': data['甲'], '乙': data['乙']}, {}, dict(data, **{' 甲 ': []})):
            with self.subTest(changed=changed):
                self.assert_conflict(changed)
        self.run_languages(dict(reversed(list(data.items()))))
        self.assertEqual(len(self.aggregate[-1]['result']['vulnerabilities']), 3)
        self.assert_published(data)

    def test_normalized_duplicate_on_first_call(self):
        self.assert_conflict({'ABC': [], ' abc ': []})
        self.assertFalse(TaskWriteBatch.objects.exclude(producer='start').exists())

    def test_failed_round_keeps_roster(self):
        data = {'甲': ['一'], '乙': []}
        with self.assertRaisesRegex(RuntimeError, '模拟'):
            self.run_languages(data, fail='甲')
        self.assert_conflict({'甲': ['一']})
        self.run_languages({'乙': [], '甲': ['一']})
        self.assert_published(data)

    def test_legacy_group_without_roster_is_not_complete(self):
        from web.write_batches import digest
        TaskWriteBatch.objects.create(task_id=self.pk, producer='start', batch_key='all',
                                      expected_rows=0, payload_digest=digest([]), state='READY')
        self.assertEqual(life.settle_success(self.pk).outcome, 'batch_pending')
        self.assert_conflict({'甲': []})

    def test_standalone_producer_does_not_need_round(self):
        @producing
        def scan(a_sid, language):
            return True
        self.assertTrue(scan(self.pk, ['甲']))
        self.assertTrue(life.settle_success(self.pk).ok)

    def test_zero_row_shard_requires_matching_write_key(self):
        data = {'甲': ['一'], '乙': []}
        self.run_languages(data)
        empty = TaskWriteBatch.objects.get(producer='ordinary', expected_rows=0)
        TaskWriteBatch.objects.filter(pk=empty.pk).update(batch_key='graph:["丙"]')
        self.assertEqual(life.settle_success(self.pk).outcome, 'batch_pending')
        self.assertFalse(ScanResultTask.objects.exists())
        TaskWriteBatch.objects.filter(pk=empty.pk).update(batch_key=empty.batch_key)
        self.assert_published(data)
