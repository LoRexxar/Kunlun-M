"""合成回执的入库、跨任务展示和增量迁移。"""
import csv
import io
import json
from contextlib import nullcontext
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from django.db import connection
from django.db.migrations.executor import MigrationExecutor
from django.test import RequestFactory, TestCase, TransactionTestCase, override_settings
from django.utils import timezone

from Kunlun_M.const import VulnerabilityResult
from utils.export import _export_csv
from web.api.views import TaskResultApiView, TaskResultDetailApiView, TaskTaintChainApiView
from web.backend.views import exportresult
from web.dashboard.controller.project import ProjectDetailView
from web.dashboard.controller.tasks import TaskDetailView
from web.dashboard.controller.vuls import VulListView
from web.index.models import (Project, ResultAnalysis, Rules, ScanResultTask, ScanTask,
                              TaintChain, check_update_or_new_scanresult)
from web.task_results import current_analyses, task_rows


def record(task, text, code='第一句。第二句。', pending=False):
    row = VulnerabilityResult()
    row.id, row.language = '12', 'text'
    row.file_path, row.line_number = '普通.txt', 7
    row.code_content, row.analysis, row.is_unconfirm = code, text, pending
    return check_update_or_new_scanresult(task.pk, **row.to_db_params())


class TaskAnalysisTests(TestCase):
    def setUp(self):
        project = Project.objects.create(project_name='合成')
        base = timezone.now()
        # 来源时序以任务可信时间比较；显式设置不同来源时刻，避免机器
        # 时钟粒度导致同刻，同时保持甲→乙→丙的顺序语义。
        self.a, self.b, self.c = [
            ScanTask.objects.create(
                project_id=project.pk, task_name=name, is_finished=1,
                created_at=base - timedelta(minutes=minutes))
            for name, minutes in zip('甲乙丙', (3, 2, 1))]
        self.factory = RequestFactory()

    def request(self, fmt='json'):
        request = self.factory.get('/', {'format': fmt, 'apitoken': 'local-test'})
        request.user = SimpleNamespace(is_authenticated=True)
        return request

    def api(self, task, view=TaskResultApiView):
        with patch('web.index.controller.API_TOKEN', 'local-test'):
            data = json.loads(view.get(self.request(), task.pk).content)
        self.assertEqual(data['code'], 200)
        return data['message']

    @override_settings(STATIC_URL='/static/', TEMPLATES=[{
        'BACKEND': 'django.template.backends.django.DjangoTemplates',
        'DIRS': [Path(__file__).resolve().parents[1] / 'templates'],
        'OPTIONS': {'loaders': [
            ('django.template.loaders.locmem.Loader',
             {'dashboard/base.html': '{% block body %}{% endblock %}'}),
            'django.template.loaders.filesystem.Loader',
        ]},
    }])
    def page(self, item, view=TaskDetailView):
        with patch('django.urls.reverse', return_value='/'):
            if view is VulListView:
                request = self.factory.get('/', {'project_id': item.pk})
                return view.as_view()(request).render().content.decode()
            return view.get(self.request(), item.pk).content.decode()

    def search(self, text):
        request = self.factory.get('/', {'type': text, 'project_id': self.a.project_id})
        return VulListView.as_view()(request).context_data

    def download(self, task):
        response = exportresult(self.request('csv'), task.pk)
        return list(csv.DictReader(io.StringIO(response.content.decode())))

    def test_order_raw_receipts_and_task_reuse(self):
        for task, sequence in [(self.a, ['甲句', '甲句', '乙句']), (self.b, ['乙句', '甲句', '甲句'])]:
            for text in sequence:
                result = record(task, text, pending=text == '乙句')
            self.assertEqual(result.result_type, '多条说明（并列）')
            self.assertEqual(list(ResultAnalysis.objects.filter(task_id=task.pk).order_by('id')
                                  .values_list('analysis', flat=True)), sequence)
        record(self.c, '丙句')
        for task in (self.a, self.b):
            row, = self.api(task)
            self.assertEqual(row['scan_task_id'], task.pk)
            self.assertTrue(row['is_unconfirm'])
            self.assertEqual(row['analyses'], sorted(['甲句', '乙句']))
            exported, = self.download(task)
            self.assertEqual(json.loads(exported['analyses']), row['analyses'])
            page = self.page(task)
            self.assertIn('甲句', page)
            self.assertIn('乙句', page)
            self.assertNotIn('丙句', page)
        current, = self.api(self.c)
        self.assertFalse(current['is_unconfirm'])
        self.assertEqual(current['result_type'], '丙句')
        self.assertNotIn('analyses', current)
        self.assertEqual(record(self.a, '甲句').result_type, '多条说明（并列）')
        self.assertEqual(self.download(self.c)[0]['result_type'], '丙句')

    def test_single_value_labels_and_original_identity(self):
        code = '文' * 50
        first = record(self.a, '原说明', code + '甲')
        self.assertFalse(ResultAnalysis.objects.exists())
        self.assertEqual(first.source_code, code + '甲')
        ScanResultTask.objects.filter(pk=first.pk).update(
            verification_status='fp', verification_notes='人工备注', is_unconfirm=True)
        current = record(self.b, '另一说明', code + '甲')
        self.assertEqual((current.pk, current.vul_hash), (first.pk, first.vul_hash))
        record(self.b, '另一说明', code + '甲')
        record(self.b, '独立说明', '同一行另一句')
        for task, text in [(self.a, '原说明'), (self.b, '另一说明')]:
            row = next(r for r in self.api(task) if r['id'] == first.pk)
            self.assertEqual(row['result_type'], text)
            self.assertTrue(row['is_unconfirm'])
            self.assertEqual((row['verification_status'], row['verification_notes']), ('fp', '人工备注'))
        self.assertEqual(len(self.download(self.a)), 1)
        self.assertEqual(len(self.download(self.b)), 2)
        self.assertIn('原说明', self.page(self.a))
        for fmt in ('html', 'md', 'json'):
            content = exportresult(self.request(fmt), self.a.pk).content.decode()
            if fmt == 'json':
                content = json.loads(content)['message'][0]['result_type']
            self.assertIn('原说明', content)
            self.assertNotIn('另一说明', content)

    def test_long_prefix_is_not_identity(self):
        for size in (50, 230):
            code = '文' * size
            first = record(self.a, '原说明', code + '甲')
            first.verification_status = 'fp'
            first.save()
            second = record(self.b, '另一说明', code + '乙')
            self.assertNotEqual(first.pk, second.pk)
            self.assertEqual(second.verification_status, '')
            self.assertLessEqual(len(second.source_code), 200)
            self.assertEqual(record(self.c, '复核', code + '甲').pk, first.pk)

    def test_legacy_duplicate_not_adopted_or_deleted(self):
        first = record(self.a, '原说明')
        first.verification_status = 'tp'
        first.save()
        first.pk = None
        first.save()
        current = record(self.b, '新说明')
        self.assertEqual(current.verification_status, '')
        self.assertEqual(record(self.b, '新说明').pk, current.pk)
        self.assertEqual(ScanResultTask.objects.filter(verification_status='tp').count(), 2)

    def test_file_target_and_similar_directory(self):
        item = VulnerabilityResult.from_match(('/same_prod/test.txt', 9, '文字'), 12, 'text')
        self.assertEqual(item.to_db_params('/same')['vulfile_path'], '/same_prod/test.txt:9')
        first = check_update_or_new_scanresult(self.a.pk, '5001', 'text', 'C:/first.txt:7', '内容', '甲')
        second = check_update_or_new_scanresult(self.a.pk, '5001', 'text', 'C:/second.txt:9', '内容', '甲')
        self.assertNotEqual(first.pk, second.pk)
        self.assertEqual(first.vulfile_path, 'C:/first.txt')

    def test_graph_identity_does_not_take_legacy_label(self):
        from web.result_occurrences import persist_results
        from web.result_chains import ChainWriter

        legacy = record(self.a, '旧说明', '文字')
        legacy.verification_status = 'fp'
        legacy.save()
        row = VulnerabilityResult.from_match(('普通.txt', 7, '文字'), 12, 'text')
        with patch('web.result_occurrences._source_lines', return_value={('普通.txt', 7): '文字（内容）'}):
            for task, vid in ((self.b, 21), (self.c, 98)):
                persist_results(task.pk, '', [row], ChainWriter(task.pk, None), vertices={row: vid})
                current = ScanResultTask.objects.get(scan_task_id=task.pk)
                if task == self.b:
                    self.assertNotEqual(current.pk, legacy.pk)
                    self.assertEqual(current.verification_status, '')
                    current.verification_status = 'tp'
                    current.save()
                    expected = current.pk
                else:
                    self.assertEqual((current.pk, current.verification_status), (expected, 'tp'))
        legacy.refresh_from_db()
        self.assertEqual((legacy.scan_task_id, legacy.verification_status), (self.a.pk, 'fp'))
        self.assertEqual(ScanResultTask.objects.count(), 2)

    def test_same_line_occurrences(self):
        from web.result_occurrences import persist_results
        from web.result_chains import ChainWriter

        def store(task, ids):
            rows = [VulnerabilityResult.from_match(('单文件.txt', 3, '文字'), 12, 'text') for _ in ids]
            for row, text in zip(rows, ['说明甲', '说明乙', '说明丙']):
                row.analysis = text
            persist_results(task.pk, '单文件.txt', rows, ChainWriter(task.pk, None),
                            vertices=dict(zip(rows, ids)))
            return self.api(task)

        with patch('web.result_occurrences._source_lines', return_value={('单文件.txt', 3): '文字 文字'}):
            old = store(self.a, [11, 11, 18])
            new = store(self.b, [210, 210, 215])
        with patch('web.result_occurrences._source_lines', return_value={('单文件.txt', 3): '文字 变化 文字'}):
            changed = store(self.c, [11, 11, 18])
        self.assertFalse({r['id'] for r in new} & {r['id'] for r in changed})
        self.assertEqual(len(new), 2)
        self.assertEqual({r['id'] for r in old}, {r['id'] for r in new})
        self.assertEqual({r['vulfile_path'] for r in new}, {'单文件.txt:3'})
        self.assertIn(['说明乙', '说明甲'], [r.get('analyses') for r in new])
        self.assertEqual(len(self.download(self.a)), 2)

    def test_status_ignores_display_text(self):
        from Kunlun_M.const import ReceiptDecision
        from utils.export import _normalize_vulnerabilities

        for code, downgraded, expected in ((1, False, False), (3, False, True), (1, True, True)):
            decision = ReceiptDecision.from_analysis(SimpleNamespace(code=code), selected_pending=downgraded)
            for text in ('unconfirmed', '变量 $unconfirmed', '普通翻译'):
                row = VulnerabilityResult.from_match(('说明.txt', 4, '文字'), 12, 'text')
                row.analysis = text
                row.apply_decision(decision)
                self.assertIs(row.to_db_params()['is_unconfirm'], expected)
                self.assertIs(_normalize_vulnerabilities([vars(row)], '')[0]['is_unconfirm'], expected)
                row.is_unconfirm = not expected
                row.apply_decision(decision)
                self.assertIs(row.is_unconfirmed, not expected)
        legacy = {'analysis': 'unconfirmed', 'is_unconfirm': None}
        self.assertIs(_normalize_vulnerabilities([legacy], '')[0]['is_unconfirm'], False)

    def test_chain_only_and_missing_evidence(self):
        row = record(self.b, '只属于乙')
        TaintChain.objects.create(scan_task=self.a.pk, vul_result=row.pk, node_name='步骤')
        self.assertEqual(self.api(self.a)[0]['result_type'], '历史说明缺失')
        self.assertNotIn('只属于乙', self.page(self.a))
        self.assertEqual(self.api(self.a, TaskTaintChainApiView)[0]['node_content'], '步骤')
        self.assertEqual(self.api(self.c), [])
        self.assertIn('空列表不能证明', self.page(self.c))
        self.assertEqual(self.download(self.c), [])

    def test_cli_table_and_chain_are_task_scoped(self):
        from core import cli

        Rules.objects.create(svid='12', rule_name='合成规则', level=1)
        row = record(self.a, '旧说明')
        record(self.b, '新说明')
        record(self.b, '无关说明', '仅乙')
        record(self.a, '待确认说明', '待确认', pending=True)
        for task, name in [(self.a, '甲步骤'), (self.b, '乙步骤')]:
            TaintChain.objects.create(scan_task=task.pk, vul_result=row.pk, node_name=name)
        with patch.object(cli, 'logger') as log, patch.object(cli, 'show_context'):
            cli.display_result(self.a.pk)
            output = str(log.method_calls)
            self.assertIn('旧说明', output)
            self.assertIn('甲步骤', output)
            for other in ('乙步骤', '新说明', '无关说明', '待确认说明'):
                self.assertNotIn(other, output)
            log.reset_mock()
            with patch('builtins.input', return_value='y'):
                cli.display_result(self.a.pk, is_ask=True)
            self.assertIn('待确认说明', str(log.method_calls))

    def test_long_single_value_and_bulk_reads(self):
        long_text = '文' * 311 + '末尾全文'
        for code in ('一', '二', '三'):
            row = record(self.a, long_text, code)
        if connection.vendor == 'sqlite':
            self.assertFalse(ResultAnalysis.objects.exists())
            row.refresh_from_db()
            self.assertEqual(row.result_type, long_text)
        self.assertEqual(self.search('末尾全文')['total'], 3)
        self.assertEqual(self.api(row, TaskResultDetailApiView)[0]['result_type'], long_text)
        # 普通读取不再执行 get_and_check_scanresult 的多余首行查询，
        # 查询从旧的3条降为2条；判据更严格且保持全程只读。
        with self.assertNumQueries(2):
            rows = task_rows(self.a)
        self.assertEqual([r['result_type'] for r in rows], [long_text] * 3)

    def test_limited_column_keeps_original(self):
        text = '文' * 150 + '保留后缀'
        with patch('web.index.models.connection', SimpleNamespace(vendor='postgresql')):
            row = record(self.a, text)
        self.assertEqual(len(row.result_type), 100)
        self.assertEqual(ResultAnalysis.objects.get().analysis, text)
        self.assertEqual(self.search('保留后缀')['results'][0]['result_type'], text)
        self.assertEqual(self.api(row, TaskResultDetailApiView)[0]['result_type'], text)

    def test_current_search_and_detail_ignore_old_tasks(self):
        Rules.objects.create(svid='12', rule_name='合成规则')
        project = Project.objects.get(pk=self.a.project_id)
        long_text = '文' * 311 + '当前后缀'
        record(self.a, '旧任务原句')
        row = record(self.b, long_text)
        self.assertIn(long_text, self.page(project, ProjectDetailView))
        record(self.b, '当前短句')
        record(self.b, '当前短句')
        expected = sorted([long_text, '当前短句'])
        for word in ('当前后缀', '当前短句'):
            context = self.search(word)
            self.assertEqual(context['total'], 1)
            self.assertEqual(context['results'][0]['analyses'], expected)
        self.assertEqual(self.search('旧任务原句')['total'], 0)
        self.assertEqual(self.api(row, TaskResultDetailApiView)[0]['analyses'], expected)
        html = self.page(project, ProjectDetailView)
        self.assertIn(long_text, html)
        self.assertEqual(html.count('当前短句'), 1)
        self.assertNotIn('旧任务原句', html)
        listing = self.page(project, VulListView)
        self.assertIn(long_text, listing)
        self.assertIn('当前短句', listing)
        self.assertNotIn('旧任务原句', listing)
        other = record(self.a, '另一行', '其他正文')
        record(self.a, '其他说明', '其他正文')
        with self.assertNumQueries(1):
            groups = current_analyses([row.pk, other.pk])
        self.assertEqual(set(groups), {(self.b.pk, row.pk), (self.a.pk, other.pk)})
        record(self.c, '换任务单值')
        self.assertEqual(self.search('当前短句')['total'], 0)
        self.assertNotIn('analyses', self.api(row, TaskResultDetailApiView)[0])

    def test_raw_csv_keeps_all_receipts_in_order(self):
        for sequence in ('甲甲乙', '乙甲甲'):
            rows = [dict(analysis=text, code_content='同一行', line_number=7) for text in sequence]
            output = io.StringIO()
            output.name = '临时.csv'
            with patch('utils.export.NamedTemporaryFile', return_value=nullcontext(output)), \
                    patch('utils.export.os.replace'):
                _export_csv({'code': 1001, 'result': {'vulnerabilities': rows}}, '普通', '报告.csv')
            output.seek(0)
            self.assertEqual([r['analysis'] for r in csv.DictReader(output)], list(sequence))

    def test_reappearance_and_mixed_csv(self):
        result = record(self.a, '旧说明')
        ScanResultTask.objects.filter(pk=result.pk).update(verification_status='stale', is_active=False)
        current = record(self.b, '新说明', pending=True)
        current.refresh_from_db()
        self.assertEqual((current.pk, current.verification_status, current.is_active,
                          current.is_unconfirm), (result.pk, '', True, True))
        record(self.b, '另一个', '不同内容')
        record(self.b, '又一个', '不同内容')
        rows = {row['source_code']: row for row in self.download(self.b)}
        self.assertEqual(rows['第一句。第二句。']['analyses'], '')
        self.assertEqual(set(json.loads(rows['不同内容']['analyses'])), {'另一个', '又一个'})


class AnalysisMigrationTests(TransactionTestCase):
    def test_upgrade_preserves_legacy_row_without_backfill(self):
        old = [('index', '0022_scanresulttask_linked_cve')]
        executor = MigrationExecutor(connection)
        latest = executor.loader.graph.leaf_nodes()
        executor.migrate(old)
        try:
            apps = executor.loader.project_state(old).apps
            task = apps.get_model('index', 'ScanTask').objects.create(project_id=9, task_name='旧')
            row = apps.get_model('index', 'ScanResultTask').objects.create(
                scan_task_id=task.pk, scan_project_id=9, cvi_id='12', language='text',
                vulfile_path='普通.txt:7', source_code='第一句。第二句。', result_type='早期说明',
                verification_status='tp', verification_notes='旧备注')
            from web.index.models import md5
            row.vul_hash = md5('9,12,text,普通.txt:7,第一句。第二句。')
            row.save()
        finally:
            MigrationExecutor(connection).migrate(latest)
        self.assertFalse(ResultAnalysis.objects.exists())
        self.assertEqual(task_rows(task)[0]['result_type'], '早期说明')
        # 写入资格新规禁止排队任务(默认3)补录主记录；本用例验证成功任务的
        # 合法历史补录仍复用旧主键并保留人工判定，故显式创建成功任务。
        new = ScanTask.objects.create(
            project_id=Project.objects.create(pk=9).pk, is_finished=1)
        moved = record(new, '新说明', pending=True)
        self.assertEqual(moved.pk, row.pk)
        self.assertEqual(task_rows(task)[0]['result_type'], '早期说明')
        self.assertEqual((moved.verification_status, moved.verification_notes, moved.is_unconfirm),
                         ('tp', '旧备注', False))
