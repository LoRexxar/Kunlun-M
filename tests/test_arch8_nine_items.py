import importlib
import json
import os
import re
from datetime import timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

from django.db import connection, transaction
from django.test import (RequestFactory, TestCase, TransactionTestCase,
                         override_settings)
from django.test.utils import CaptureQueriesContext
from django.utils import timezone

from Kunlun_M.const import VUL_LEVEL, VulnerabilityResult
from core import import_export as ie
from web.api.views import StatsApiView, TaskResultApiView
from web.api.views_verify import (TaskResultVerifyApiView,
                                  TaskVerifyBatchApiView)
from web.dashboard.controller.project import (ProjectDetailView,
                                              ProjectListView)
from web.dashboard.controller.tasks import TaskDetailView, TaskListView
from web.dashboard.controller.vendor import VendorListView
from web.dashboard.controller.vuls import VulListView
from web.index import models as m
from web.index.models import (Project, ProjectVendors, Rules, ScanResultTask,
                              ScanTask, TaskResultStage, VerdictEvent,
                              NewEvilFunc, ResultAnalysis, TaintChain,
                              VendorVulns)
from web.result_chains import ChainWriter
from web.result_occurrences import persist_results
from web.task_results import task_rows


def _req(**params):
    request = RequestFactory().get('/', params)
    request.user = SimpleNamespace(
        is_authenticated=True, is_staff=False, is_superuser=False,
        username='验收')
    return request


def _api_request(status='fp'):
    request = RequestFactory().post(
        '/?apitoken=local-test',
        data=json.dumps({'status': status, 'verified_by': '复核员'}),
        content_type='application/json')
    request.user = SimpleNamespace(is_authenticated=True, username='复核员')
    return request


def _writes(queries):
    return [q['sql'] for q in queries.captured_queries
            if q['sql'].lstrip().upper().startswith(
                ('UPDATE', 'INSERT', 'DELETE', 'REPLACE'))]


def _make_row(caption, line=7):
    row = VulnerabilityResult.from_match(
        ('chapter.php', line, '书名'), '9000', 'php')
    row.analysis = caption
    row.chain = []
    return row


class HistoryReadonlyAndEligibilityTests(TestCase):
    def test_history_detail_is_readonly_and_keeps_cross_task_rows(self):
        project = Project.objects.create(project_name='历史', project_hash='h1')
        tasks = [ScanTask.objects.create(
            project_id=project.pk, task_name='历史', target_path='',
            source_archive='', parameter_config='[]', is_finished=1)
            for _ in range(3)]
        rows = [NewEvilFunc.objects.create(
            svid=9000, scan_task_id=tasks[i].pk,
            project_id=(0 if i == 2 else project.pk),
            func_name='标签', origin_func_name='原标签',
            func_hash='same-hash') for i in range(2)]
        rows.append(NewEvilFunc.objects.create(
            svid=9000, scan_task_id=tasks[2].pk, project_id=0,
            func_name='标签', origin_func_name='原标签', func_hash='old'))
        before = list(NewEvilFunc.objects.order_by('id').values_list(
            'id', 'scan_task_id', 'project_id', 'func_hash'))
        with patch('web.dashboard.controller.tasks.render',
                   side_effect=lambda request, name, data: data):
            with CaptureQueriesContext(connection) as queries:
                TaskDetailView.get(_req(), tasks[2].pk)
        after = list(NewEvilFunc.objects.order_by('id').values_list(
            'id', 'scan_task_id', 'project_id', 'func_hash'))
        self.assertEqual(before, after)
        self.assertEqual(_writes(queries), [])
        self.assertEqual(NewEvilFunc.objects.count(), 3)

    def test_state_eligibility_and_review_scope(self):
        project = Project.objects.create(project_name='资格', project_hash='e1')
        done = ScanTask.objects.create(
            project_id=project.pk, task_name='成功', target_path='target',
            parameter_config='[]', is_finished=1)
        original = m.check_update_or_new_scanresult(
            done.pk, '9000', 'php', 'chapter.php:7', '书名', '已结算')
        for state in (4, 3, 0, -1):
            task = ScanTask.objects.create(
                project_id=project.pk, task_name='状态%s' % state,
                target_path='target', parameter_config='[]',
                is_finished=state)
            self.assertIsNone(m.check_update_or_new_scanresult(
                task.pk, '9000', 'php', 'chapter.php:7', '书名', '尚未成功'))
            persist_results(task.pk, '', [_make_row('批量')],
                            ChainWriter(task.pk, None))
            self.assertEqual(TaskResultStage.objects.filter(
                task_id=task.pk).count(), 0)
        running = ScanTask.objects.create(
            project_id=project.pk, task_name='运行', target_path='target',
            parameter_config='[]', is_finished=2)
        stage = m.check_update_or_new_scanresult(
            running.pk, '9000', 'php', 'chapter.php:7', '书名', '运行暂存')
        self.assertIsInstance(stage, TaskResultStage)
        original.refresh_from_db()
        self.assertEqual((original.scan_task_id, original.result_type),
                         (done.pk, '已结算'))
        self.assertIsNone(m.check_update_or_new_scanresult(
            999999, '9000', 'php', 'chapter.php:7', '书名', '无任务'))

        queued = ScanTask.objects.create(
            project_id=project.pk, task_name='排队复核', target_path='target',
            parameter_config='[]', is_finished=3)
        queued_result = ScanResultTask.objects.create(
            scan_project_id=project.pk, scan_task_id=queued.pk,
            cvi_id='9000', language='php', vulfile_path='chapter.php:7',
            source_code='书名', result_type='排队', is_active=True)
        with patch('web.index.controller.API_TOKEN', 'local-test'):
            response = TaskVerifyBatchApiView.as_view()(
                _api_request(), task_id=queued.pk)
            single = TaskResultVerifyApiView.as_view()(
                _api_request(), result_id=queued_result.pk)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(json.loads(single.content)['code'], 404)
        queued_result.refresh_from_db()
        self.assertEqual(queued_result.verification_status, '')
        self.assertEqual(VerdictEvent.objects.count(), 0)

    def test_batch_review_query_budget_scope_and_events(self):
        project = Project.objects.create(project_name='批复核', project_hash='b1')
        task = ScanTask.objects.create(
            project_id=project.pk, task_name='当前', target_path='批复核',
            parameter_config='[]', is_finished=1)
        rows = [ScanResultTask.objects.create(
            scan_project_id=project.pk, scan_task_id=task.pk,
            cvi_id='9000', language='php',
            vulfile_path='book.php:%d' % i, source_code='正文',
            result_type='说明', is_active=True) for i in range(50)]
        with patch('web.index.controller.API_TOKEN', 'local-test'):
            with CaptureQueriesContext(connection) as queries:
                response = TaskVerifyBatchApiView.as_view()(
                    _api_request(), task_id=task.pk)
        self.assertEqual(response.status_code, 200)
        data = json.loads(response.content)['data']
        self.assertEqual((data['count'], data['writable']), (50, 50))
        task_reads = sum(
            1 for q in queries.captured_queries
            if q['sql'].lstrip().upper().startswith('SELECT')
            and 'index_scantask' in q['sql'])
        self.assertLessEqual(task_reads, 4)
        self.assertEqual(VerdictEvent.objects.filter(
            vul_id__in=[row.pk for row in rows]).count(), 50)
        master = ScanResultTask.objects.get(pk=rows[0].pk)
        self.assertEqual((master.verification_status, master.verified_by),
                         ('fp', '复核员'))
        # 历史任务不能借批量提交改写当前任务持有的同一结果
        old = ScanTask.objects.create(
            project_id=project.pk, task_name='历史', target_path='批复核',
            parameter_config='[]', is_finished=1,
            created_at=task.created_at - timedelta(minutes=5))
        ResultAnalysis.objects.create(
            result=master, task_id=old.pk, analysis='历史说明')
        current_events = VerdictEvent.objects.count()
        with patch('web.index.controller.API_TOKEN', 'local-test'):
            historical = TaskVerifyBatchApiView.as_view()(
                _api_request(), task_id=old.pk)
        self.assertEqual(historical.status_code, 200)
        self.assertEqual(json.loads(historical.content)['data']['count'], 0)
        self.assertEqual(VerdictEvent.objects.count(), current_events)
        master.refresh_from_db()
        self.assertEqual(master.scan_task_id, task.pk)

    def test_staging_chain_and_publish_use_shared_eligibility_in_transaction(self):
        project = Project.objects.create(project_name='资格单点', project_hash='q1')
        queued = ScanTask.objects.create(
            project_id=project.pk, task_name='排队', target_path='资格单点',
            parameter_config='[]', is_finished=3)
        failed = ScanTask.objects.create(
            project_id=project.pk, task_name='失败', target_path='资格单点',
            parameter_config='[]', is_finished=0)
        with patch.object(m, 'task_write_eligibility',
                          wraps=m.task_write_eligibility) as shared:
            self.assertEqual(m._stage_scan_results(
                queued.pk, [{'cvi_id': '9000'}]), [])
            with self.assertRaises(RuntimeError):
                ChainWriter(failed.pk, None).append(
                    1, [('sink', '节点', 'a.php', 1)])
            self.assertEqual(m.publish_task_results(queued.pk), 0)
        self.assertTrue(shared.called)
        self.assertEqual(TaskResultStage.objects.filter(
            task_id__in=[queued.pk, failed.pk]).count(), 0)
        self.assertEqual(TaintChain.objects.filter(
            scan_task=failed.pk).count(), 0)
        running = ScanTask.objects.create(
            project_id=project.pk, task_name='运行', target_path='资格单点',
            parameter_config='[]', is_finished=2)
        token = 'shared-token'
        ScanTask.objects.filter(pk=running.pk).update(
            execution_attempt=token)
        m.set_execution_attempt(running.pk, token)
        try:
            stages = m._stage_scan_results(
                running.pk, [{'cvi_id': '9000', 'language': 'php',
                              'vulfile_path': 'a.php:1',
                              'source_code': '正文',
                              'result_type': '说明'}])
            self.assertEqual(len(stages), 1)
            writer = ChainWriter(running.pk, None)
            writer.staged = True
            writer.append(
                stages[0].pk, [('sink', '节点', 'a.php', 1)])
            stages[0].refresh_from_db()
            self.assertIn('节点', stages[0].chain_json)
            self.assertEqual(m.publish_task_results(running.pk), 0)
        finally:
            m.clear_execution_attempt(running.pk, token)


class OwnershipMigrationTests(TransactionTestCase):
    def test_identity_rebuild_reuse_and_atomic_rollback(self):
        project = Project.objects.create(project_name='迁移', project_hash='m1')
        task = ScanTask.objects.create(
            project_id=project.pk, task_name='迁移', target_path='迁移',
            parameter_config='[]', is_finished=1)
        ScanTask.objects.filter(pk=task.pk).update(project_id=0)
        task.refresh_from_db()
        result = ScanResultTask.objects.create(
            scan_task_id=task.pk, scan_project_id=0, cvi_id='9000',
            language='php', vulfile_path='chapter.php:7',
            source_code='书名', result_type='原始说明',
            verification_status='fp', verified_by='甲')
        task.project_id = project.pk
        task.save(update_fields=['project_id'])
        task.refresh_from_db()
        self.assertEqual(task.project_id, 0)
        # 直接构造历史冲突，不允许普通保存绕过归属校验。
        ScanTask.objects.filter(pk=task.pk).update(project_id=project.pk)
        task.refresh_from_db()
        preview = m.migrate_result_project_ownership(task.pk, apply=False)
        self.assertEqual(preview['applied'], 0)
        result.refresh_from_db()
        self.assertEqual(result.scan_project_id, 0)
        applied = m.migrate_result_project_ownership(task.pk, apply=True)
        self.assertEqual(applied['applied'], 1)
        result.refresh_from_db()
        self.assertEqual(result.scan_project_id, project.pk)
        self.assertEqual(m.audit_result_project_ownership(task.pk)['ok'], 1)
        # 同一事实再次写入复用原主键并保留人工判定
        other = ScanTask.objects.create(
            project_id=project.pk, task_name='再写', target_path='迁移',
            parameter_config='[]', is_finished=1,
            created_at=timezone.now() + timedelta(minutes=1))
        nextrow = m.check_update_or_new_scanresult(
            other.pk, '9000', 'php', 'chapter.php:7', '书名', '再写')
        self.assertEqual(nextrow.pk, result.pk)
        result.refresh_from_db()
        self.assertEqual(result.verification_status, 'fp')
        # 已发布任务不能仅改 project_id 挂到其他项目
        other_project = Project.objects.create(
            project_name='别处', project_hash='m2')
        other.project_id = other_project.pk
        other.save(update_fields=['project_id'])
        other.refresh_from_db()
        self.assertEqual(other.project_id, project.pk)
        self.assertEqual(len(task_rows(other)), 1)
        self.assertEqual(m.audit_result_project_ownership(other.pk)['conflict'], 0)

    def test_migration_batch_rolls_back_on_second_row_failure(self):
        project = Project.objects.create(project_name='回滚', project_hash='m3')
        task = ScanTask.objects.create(
            project_id=project.pk, task_name='回滚', target_path='回滚',
            parameter_config='[]', is_finished=1)
        for i in (1, 2):
            ScanResultTask.objects.create(
                scan_project_id=project.pk, scan_task_id=task.pk,
                cvi_id='9000', language='php',
                vulfile_path='书页%d' % i, source_code='图书',
                result_type='文案', is_active=True)
        ScanResultTask.objects.filter(scan_task_id=task.pk).update(
            scan_project_id=0)
        calls = []

        def fail_second(execute, sql, params, many, context):
            if ('index_scanresulttask' in sql.lower()
                    and sql.lstrip().upper().startswith('UPDATE')):
                calls.append(1)
                if len(calls) == 2:
                    raise RuntimeError('第二行故障')
            return execute(sql, params, many, context)

        with self.assertRaises(RuntimeError):
            with connection.execute_wrapper(fail_second):
                m.migrate_result_project_ownership(task.pk, apply=True)
        self.assertEqual(list(ScanResultTask.objects.filter(
            scan_task_id=task.pk).order_by('id').values_list(
            'scan_project_id', flat=True)), [0, 0])
        self.assertEqual(len(calls), 2)

    def test_migration_rejects_missing_target_inactive_dup_and_changed_plan(self):
        project = Project.objects.create(project_name='拒绝', project_hash='r1')
        task = ScanTask.objects.create(
            project_id=project.pk, task_name='拒绝', target_path='页码',
            parameter_config='[]', is_finished=1)
        ScanTask.objects.filter(pk=task.pk).update(project_id=0)
        task.refresh_from_db()
        row = ScanResultTask.objects.create(
            scan_task_id=task.pk, scan_project_id=0, cvi_id='9000',
            language='php', vulfile_path='页码', source_code='书名',
            result_type='说明', is_active=True)
        expected = m.result_identity(
            project.pk, '9000', 'php', '页码', '书名')
        task.project_id = project.pk
        task.save(update_fields=['project_id'])
        task.refresh_from_db()
        self.assertEqual(task.project_id, 0)
        # 直接构造历史冲突，不允许普通保存绕过归属校验。
        ScanTask.objects.filter(pk=task.pk).update(project_id=project.pk)
        task.refresh_from_db()
        # 停用目标冲突也阻止迁移
        peer_task = ScanTask.objects.create(
            project_id=project.pk, task_name='对端', target_path='对端',
            parameter_config='[]', is_finished=1)
        ScanResultTask.objects.create(
            scan_task_id=peer_task.pk, scan_project_id=project.pk,
            cvi_id='9000', language='php', vulfile_path='页码',
            source_code='书名', result_type='共用', is_active=False)
        audit = m.audit_result_project_ownership(task.pk)
        self.assertEqual(audit['conflict'], 1)
        self.assertEqual(m.migrate_result_project_ownership(
            task.pk, apply=True)['applied'], 0)
        ScanResultTask.objects.exclude(pk__in=[row.pk]).delete()
        # 当前项目号一致但可证摘要来自项目0 -> 冲突跳过
        ScanResultTask.objects.filter(pk=row.pk).update(
            scan_project_id=project.pk)
        self.assertEqual(m.audit_result_project_ownership(task.pk)['ok'], 0)
        self.assertEqual(m.migrate_result_project_ownership(
            task.pk, apply=True)['applied'], 0)
        ScanResultTask.objects.filter(pk=row.pk).update(
            scan_project_id=0, vul_hash=expected)
        # 目标项目不存在 -> 待核且0应用
        ScanTask.objects.filter(pk=task.pk).update(project_id=9999999)
        preview = m.migrate_result_project_ownership(task.pk, apply=False)
        self.assertEqual(preview['unresolved'], 1)
        self.assertEqual(m.migrate_result_project_ownership(
            task.pk, apply=True)['applied'], 0)
        # 计划后结果转移 -> 执行跳过并在报告说明
        ScanTask.objects.filter(pk=task.pk).update(project_id=project.pk)
        other = ScanTask.objects.create(
            project_id=project.pk, task_name='转移', target_path='转移',
            parameter_config='[]', is_finished=1)
        original_audit = m.audit_result_project_ownership
        changed = []

        def simulate(*args, **kwargs):
            plan = original_audit(*args, **kwargs)
            if not changed:
                ScanResultTask.objects.filter(pk=row.pk).update(
                    scan_task_id=other.pk)
                changed.append(1)
            return plan

        with patch.object(
                m, 'audit_result_project_ownership', side_effect=simulate):
            applied = m.migrate_result_project_ownership(
                task.pk, apply=True)
        self.assertEqual(applied['applied'], 0)
        self.assertTrue(applied['skipped'])
        row.refresh_from_db()
        self.assertEqual((row.scan_task_id, row.scan_project_id),
                         (other.pk, 0))


class SourceOrderAndScopeTests(TestCase):
    def test_source_time_beats_local_id_and_tie_keeps_both(self):
        project = Project.objects.create(project_name='时序', project_hash='t1')
        now = timezone.now()
        newer = ScanTask.objects.create(
            project_id=project.pk, task_name='时序', target_path='时序',
            parameter_config='[]', is_finished=1,
            created_at=now - timedelta(days=1))
        older = ScanTask.objects.create(
            project_id=project.pk, task_name='时序', target_path='时序',
            parameter_config='[]', is_finished=1,
            created_at=now - timedelta(days=5))
        m.check_update_or_new_scanresult(
            older.pk, '9000', 'php', 'chapter.php:7', '书名', '旧版')
        m.check_update_or_new_scanresult(
            newer.pk, '9000', 'php', 'chapter.php:7', '书名', '新版')
        master = ScanResultTask.objects.get(scan_project_id=project.pk)
        self.assertEqual((master.scan_task_id, master.result_type),
                         (newer.pk, '新版'))
        self.assertEqual(task_rows(older)[0]['result_type'], '旧版')
        tie = ScanTask.objects.create(
            project_id=project.pk, task_name='同刻', target_path='同刻',
            parameter_config='[]', is_finished=1, created_at=now)
        tie2 = ScanTask.objects.create(
            project_id=project.pk, task_name='同刻', target_path='同刻',
            parameter_config='[]', is_finished=1, created_at=now)
        first = m.check_update_or_new_scanresult(
            tie.pk, '9001', 'php', 'book.php:1', '正文', '甲说明')
        second = m.check_update_or_new_scanresult(
            tie2.pk, '9001', 'php', 'book.php:1', '正文', '乙说明')
        first.refresh_from_db()
        self.assertEqual(second.pk, first.pk)
        self.assertEqual(first.scan_task_id, tie.pk)
        self.assertEqual(task_rows(tie)[0]['result_type'], '甲说明')
        self.assertEqual(task_rows(tie2)[0]['result_type'], '乙说明')

    def test_project_scope_display_audit_and_first_occurrence_count(self):
        task = ScanTask.objects.create(
            task_name='历史项目', target_path='历史项目',
            parameter_config='[]', is_finished=2)
        project_id = task.project_id
        persist_results(task.pk, '', [_make_row('说明')],
                        ChainWriter(task.pk, None))
        task.is_finished = 1
        task.save(update_fields=['is_finished'])
        ScanTask.objects.filter(pk=task.pk).update(project_id=0)
        task.refresh_from_db()
        task_list = TaskListView.as_view()(_req()).context_data
        entry = task_list['tasks'][0]
        self.assertEqual(entry.project_name, '历史项目')
        self.assertEqual(entry.display_project_id, project_id)
        projects = ProjectListView.as_view()(
            _req()).context_data['projects']
        self.assertEqual([p.pk for p in projects], [project_id])
        result_ctx = VulListView.as_view()(
            _req()).context_data['results'][0]
        self.assertEqual(result_ctx['project_name'], '历史项目')
        audit = m.audit_result_project_ownership(task.pk)
        self.assertEqual((audit['ok'], audit['unresolved']), (1, 0))
        self.assertEqual(task_rows(task)[0]['result_type'], '说明')
        # 同一事实第二次复用：最早出现任务为新增 1，复用任务为 0
        second = ScanTask.objects.create(
            task_name='历史项目', target_path='历史项目',
            parameter_config='[]', is_finished=1,
            created_at=timezone.now() + timedelta(minutes=1))
        if second.project_id == 0:
            second.project_id = project_id
            second.save(update_fields=['project_id'])
        m.check_update_or_new_scanresult(
            second.pk, '9000', 'php', 'chapter.php:7', '书名', '再版')
        with patch('web.dashboard.controller.project.render',
                   side_effect=lambda request, name, data: data):
            data = ProjectDetailView.get(_req(), project_id)
        counts = {row['id']: row['results_count']
                  for row in data['scan_records']}
        self.assertEqual((counts[task.pk], counts[second.pk]), (1, 0))


class DisplayPaginationAggregateTests(TestCase):
    def test_shared_level_across_entries_filters_and_stats(self):
        Rules.objects.create(svid='9000', rule_name='规则', level=5,
                             language='php')
        project = Project.objects.create(project_name='等级', project_hash='lv1')
        task = ScanTask.objects.create(
            project_id=project.pk, task_name='等级', target_path='等级',
            parameter_config='[]', is_finished=1)
        normal = ScanResultTask.objects.create(
            scan_project_id=project.pk, scan_task_id=task.pk,
            cvi_id='9000', language='php', vulfile_path='book.php:1',
            source_code='正文', result_type='普通', is_active=True)
        vendor = VendorVulns.objects.create(
            vuln_id='V8', vendor_name='书库', title='高危组件',
            description='描述', severity=8, cves='[]',
            affected_versions='1', reference='')
        component = ScanResultTask.objects.create(
            scan_project_id=project.pk, scan_task_id=task.pk,
            cvi_id='9999', language='txt',
            vulfile_path='标识:%d' % vendor.pk, source_code='书签',
            result_type='组件', is_active=True)
        with patch('web.dashboard.controller.project.render',
                   side_effect=lambda request, name, data: data):
            detail_data = ProjectDetailView.get(_req(), project.pk)
        detail_levels = {row.pk: row.level
                         for row in detail_data['taskresults']}
        global_levels = {
            row['id']: row['level']
            for row in VulListView.as_view()(_req()).context_data['results']}
        self.assertEqual(detail_levels, global_levels)
        self.assertEqual(detail_levels[normal.pk], 'medium')
        self.assertEqual(detail_levels[component.pk], 'high')
        medium_ids = [
            row['id'] for row in VulListView.as_view()(
                _req(level='medium')).context_data['results']]
        high_ids = [
            row['id'] for row in VulListView.as_view()(
                _req(level='high')).context_data['results']]
        critical_ids = [
            row['id'] for row in VulListView.as_view()(
                _req(level='critical')).context_data['results']]
        self.assertEqual((medium_ids, high_ids, critical_ids),
                         ([normal.pk], [component.pk], []))
        with patch('web.api.views.login_required', lambda fn: fn):
            stats = json.loads(StatsApiView.get(_req()).content)
        self.assertEqual(stats['level_dist']['中危'], 1)
        self.assertEqual(stats['level_dist']['高危'], 1)
        # 负下标规则不能归入最高级
        Rules.objects.filter(svid='9000').update(level=-1)
        self.assertEqual([
            row['id'] for row in VulListView.as_view()(
                _req(level='critical')).context_data['results']], [])

    def test_first_occurrence_unknown_failure_and_template_rendering(self):
        tpl = [{
            'BACKEND': 'django.template.backends.django.DjangoTemplates',
            'DIRS': [Path(__file__).resolve().parents[1] / 'templates'],
            'OPTIONS': {'loaders': [
                ('django.template.loaders.locmem.Loader', {
                    'dashboard/base.html':
                    '{% block body %}{% endblock %}'}),
                'django.template.loaders.filesystem.Loader',
            ]},
        }]
        now = timezone.now()
        for mode in ('same', 'incomparable', 'failed'):
            project = Project.objects.create(
                project_name='首次-' + mode,
                project_hash='first-' + mode)
            old = ScanTask.objects.create(
                project_id=project.pk, task_name='旧', target_path='旧',
                parameter_config='[]',
                is_finished=(0 if mode == 'failed' else 1),
                created_at=(now if mode == 'same'
                            else now - timedelta(days=2)))
            new = ScanTask.objects.create(
                project_id=project.pk, task_name='新', target_path='新',
                parameter_config='[]', is_finished=1,
                created_at=now)
            if mode == 'incomparable':
                ScanTask.objects.filter(pk=old.pk).update(
                    ordering_time_valid=False)
            result = ScanResultTask.objects.create(
                scan_project_id=project.pk, scan_task_id=new.pk,
                cvi_id='9000', language='php', vulfile_path='f.php:1',
                source_code='正文', result_type='当前', is_active=True)
            TaintChain.objects.create(
                scan_task=old.pk, vul_result=result.pk, node_label='历史',
                node_name='旧', file_path='f.php', lineno=1)
            with override_settings(TEMPLATES=tpl):
                response = ProjectDetailView.get(_req(), project.pk)
            html = response.content.decode('utf8')
            section = html.split('id="scanRecordsBody"')[-1].split(
                '</table>')[0]
            compact = re.sub(r'\s+', '', section)
            if mode == 'failed':
                # 失败旧任务不计新增，新成功任务为 1
                self.assertIn('>1<', compact)
                self.assertNotIn('未知', compact)
            else:
                self.assertIn('未知', section)
    def test_status_level_daily_and_unconfirmed_contract(self):
        Rules.objects.create(svid='9000', rule_name='规则', level=5,
                             language='php')
        project = Project.objects.create(project_name='口径', project_hash='c1')
        done = ScanTask.objects.create(
            project_id=project.pk, task_name='状态', target_path='状态',
            parameter_config='[]', is_finished=1)
        for i in range(5):
            ScanResultTask.objects.create(
                scan_project_id=project.pk, scan_task_id=done.pk,
                cvi_id='9000', language='php',
                vulfile_path='chapter.php:%d' % (i + 1),
                source_code='书名', result_type='说明%d' % i,
                is_active=True)
        ids = list(ScanResultTask.objects.order_by('id').values_list(
            'id', flat=True))
        for rid, status in zip(ids, ['tp', 'fp', 'pending', 'unknown', '']):
            ScanResultTask.objects.filter(pk=rid).update(
                verification_status=status)
        for state in (0, -1, 4, 2, 3):
            ScanTask.objects.create(
                project_id=project.pk, task_name='状态', target_path='状态',
                parameter_config='[]', is_finished=state,
                created_at=timezone.now())
        request = _req()
        request.user.is_authenticated = True
        with patch('web.api.views.login_required',
                   lambda fn: fn):
            stats = json.loads(StatsApiView.get(request).content)
        self.assertEqual(sum(stats['task_status'].values()), 6)
        context = TaskListView.as_view()(_req()).context_data
        self.assertEqual(stats['task_status']['failed'],
                         context['st_failed'])
        project_ctx = ProjectListView.as_view()(_req()).context_data
        self.assertEqual(project_ctx['projects'][0].unconfirmed_count, 3)
        self.assertEqual(stats['level_dist']['中危'], 5)
        self.assertEqual(len(stats['daily_tasks']), 7)
        self.assertEqual(stats['daily_tasks'][-1]['count'], 6)

    def test_pagination_filter_literals_and_sql_budget(self):
        query_counts = []
        for index in range(1, 52):
            created = ScanTask.objects.create(
                task_name='图书第%d册' % index,
                target_path='图书第%d册' % index,
                parameter_config='[]',
                is_finished=(2 if index == 1 else 1))
            if index == 1:
                running = created
            if index in (1, 10, 50):
                with CaptureQueriesContext(connection) as queries:
                    context = ProjectListView.as_view()(
                        _req()).context_data
                    self.assertEqual(len(context['projects']), index)
                self.assertLessEqual(len(queries.captured_queries), 12)
                self.assertEqual(_writes(queries), [])
                query_counts.append(len(queries.captured_queries))
        self.assertEqual(query_counts[0], query_counts[-1])
        page1 = TaskListView.as_view()(_req(p='1')).context_data
        page2 = TaskListView.as_view()(_req(p='2')).context_data
        self.assertEqual((len(page1['tasks']), len(page2['tasks'])),
                         (50, 1))
        self.assertFalse({t.pk for t in page1['tasks']}
                         & {t.pk for t in page2['tasks']})
        running_ctx = TaskListView.as_view()(
            _req(status='running')).context_data
        self.assertEqual([t.pk for t in running_ctx['tasks']], [running.pk])
        self.assertEqual(running_ctx['page'], 1)
        # 特殊字符字面量搜索
        for word in ('图书_甲', '图书%乙'):
            ScanTask.objects.create(
                task_name=word, target_path=word, parameter_config='[]',
                is_finished=1)
            found = ProjectListView.as_view()(
                _req(project_name=word)).context_data['projects']
            self.assertEqual([p.project_name for p in found], [word])
        # 组件 101 条分页
        project = Project.objects.create(project_name='组件页')
        ProjectVendors.objects.bulk_create([
            ProjectVendors(project_id=project.pk, name='书签%d' % i,
                           language='txt', hash=str(i))
            for i in range(101)])
        vendor_page = VendorListView.as_view()(
            _req(p='2')).context_data
        self.assertEqual(len(vendor_page['vendors']), 1)

    def test_detail_with_missing_rule_remains_viewable(self):
        project = Project.objects.create(project_name='缺规则')
        task = ScanTask.objects.create(
            project_id=project.pk, task_name='缺规则', target_path='缺规则',
            parameter_config='[]', is_finished=1)
        row = VulnerabilityResult.from_match(
            ('book.txt', 1, '书名'), '8888', 'php')
        row.analysis = '历史'
        row.chain = []
        persist_results(task.pk, '', [row], ChainWriter(task.pk, None))
        with patch('web.dashboard.controller.project.render',
                   side_effect=lambda request, name, data: data):
            data = ProjectDetailView.get(_req(), project.pk)
        self.assertEqual(len(data['taskresults']), 1)
        row = data['taskresults'][0]
        self.assertEqual(row.level, '未知')

    def test_project_detail_vendor_batch_chain_history_and_conflict_scope(self):
        project = Project.objects.create(project_name='组件批量', project_hash='v1')
        task = ScanTask.objects.create(
            project_id=project.pk, task_name='组件批量', target_path='组件批量',
            parameter_config='[]', is_finished=1)
        vulns = [VendorVulns.objects.create(
            vuln_id='V%d' % i, vendor_name='书库', title='漏洞%d' % i,
            description='描述', severity=1, cves='[]',
            affected_versions='1', reference='') for i in range(10)]
        bad = VendorVulns.objects.create(
            vuln_id='Vbad', vendor_name='书库', title='越界',
            description='描述', severity=999, cves='[]',
            affected_versions='1', reference='')
        result_paths = ['vendor:%d' % v.pk for v in vulns + [bad]]
        result_paths += ['vendor:bad', 'vendor:9999999']
        for i, path in enumerate(result_paths):
            ScanResultTask.objects.create(
                scan_project_id=project.pk, scan_task_id=task.pk,
                cvi_id='9999', language='php', vulfile_path=path,
                source_code='ref', result_type='组件', is_active=True)
        with patch('web.dashboard.controller.project.render',
                   side_effect=lambda request, name, data: data):
            with CaptureQueriesContext(connection) as first_queries:
                first = ProjectDetailView.get(_req(), project.pk)
            # 增加更多合法组件后详情查询次数不随结果行线性增长
            more = [VendorVulns.objects.create(
                vuln_id='M%d' % i, vendor_name='书库', title='更多%d' % i,
                description='描述', severity=1, cves='[]',
                affected_versions='1', reference='') for i in range(20)]
            for v in more:
                ScanResultTask.objects.create(
                    scan_project_id=project.pk, scan_task_id=task.pk,
                    cvi_id='9999', language='php',
                    vulfile_path='vendor:%d' % v.pk, source_code='ref',
                    result_type='组件', is_active=True)
            with CaptureQueriesContext(connection) as second_queries:
                second = ProjectDetailView.get(_req(), project.pk)
        self.assertEqual(len(first['taskresults']), len(result_paths))
        self.assertEqual(sum(
            1 for item in first['taskresults']
            if item.level == '未知'), 3)
        self.assertEqual(len(second['taskresults']), len(result_paths) + 20)
        self.assertLessEqual(len(first_queries.captured_queries), 18)
        self.assertEqual(len(first_queries.captured_queries),
                         len(second_queries.captured_queries))
        # 仅旧任务 TaintChain 证据时，最早出现计数与 task_rows 一致
        now = timezone.now()
        old = ScanTask.objects.create(
            project_id=project.pk, task_name='旧链', target_path='旧链',
            parameter_config='[]', is_finished=1,
            created_at=now - timedelta(days=2))
        new = ScanTask.objects.create(
            project_id=project.pk, task_name='新主', target_path='旧链',
            parameter_config='[]', is_finished=1,
            created_at=now - timedelta(days=1))
        chain_result = ScanResultTask.objects.create(
            scan_project_id=project.pk, scan_task_id=new.pk,
            cvi_id='9000', language='php', vulfile_path='chain.php:1',
            source_code='正文', result_type='新说明', is_active=True)
        TaintChain.objects.create(
            scan_task=old.pk, vul_result=chain_result.pk, chain_index=0,
            step_order=0, node_label='source', node_name='源',
            file_path='chain.php', lineno=1, source_code='正文')
        with patch('web.dashboard.controller.project.render',
                   side_effect=lambda request, name, data: data):
            chain_data = ProjectDetailView.get(_req(), project.pk)
        counts = {row['id']: row['results_count']
                  for row in chain_data['scan_records']}
        self.assertEqual(counts[old.pk], 1)
        self.assertEqual(counts[new.pk], 0)
        self.assertEqual(len(task_rows(old)), 1)
        # 任务项目与主行明确冲突的结果不进入两个项目
        conflict_proj = Project.objects.create(
            project_name='冲突乙', project_hash='conflict-b')
        conflict_task = ScanTask.objects.create(
            project_id=project.pk, task_name='冲突', target_path='冲突',
            parameter_config='[]', is_finished=1)
        conflict_result = ScanResultTask.objects.create(
            scan_project_id=conflict_proj.pk, scan_task_id=conflict_task.pk,
            cvi_id='7777', language='php', vulfile_path='conflict.php:1',
            source_code='冲突', result_type='冲突说明', is_active=True)
        with patch('web.dashboard.controller.project.render',
                   side_effect=lambda request, name, data: data):
            left = ProjectDetailView.get(_req(), project.pk)
            right = ProjectDetailView.get(_req(), conflict_proj.pk)
        self.assertNotIn(conflict_result.pk, [r.pk for r in left['taskresults']])
        self.assertNotIn(conflict_result.pk, [r.pk for r in right['taskresults']])
        filtered_left = VulListView.as_view()(
            _req(project_id=project.pk)).context_data['results']
        filtered_right = VulListView.as_view()(
            _req(project_id=conflict_proj.pk)).context_data['results']
        self.assertNotIn(conflict_result.pk, [r['id'] for r in filtered_left])
        self.assertNotIn(conflict_result.pk, [r['id'] for r in filtered_right])


class ArchitectureAutomationTests(TestCase):
    def test_independent_workflow_and_failure_propagation(self):
        root = Path(__file__).resolve().parents[1]
        workflow = (root / '.github' / 'workflows'
                    / 'architecture-acceptance.yml').read_text(
                        encoding='utf8')
        self.assertIn('pull_request:', workflow)
        self.assertIn('push:', workflow)
        self.assertIn('python tools/architecture_acceptance.py', workflow)
        self.assertNotIn('continue-on-error: true', workflow)
        docs = (root / 'docs' / 'nine-item-architecture-rework.md').read_text(
            encoding='utf8')
        self.assertIn('九项架构整改', docs)
        runner = importlib.import_module('tools.architecture_acceptance')
        self.assertIn('tests.test_architecture_readonly_queries',
                      runner.MODULES)
        self.assertIn('tests.test_arch8_nine_items', runner.MODULES)
        with patch.object(runner.subprocess, 'call', return_value=7):
            self.assertEqual(runner.main(), 7)
        with patch.object(runner.subprocess, 'call', return_value=0):
            self.assertEqual(runner.main(), 0)
