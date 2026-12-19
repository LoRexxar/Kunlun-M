"""任务只展示能由当前归属、原始回执或本任务链路证明的结果。"""
from collections import defaultdict

from django.db.models import Q

from web.index.models import (MULTIPLE_ANALYSES, ResultAnalysis, TaintChain,
                              get_and_check_scanresult, get_and_check_scantask_project_id)


SCOPE_NOTE = '仅列出有本任务归属证据的活跃结果。早期记录可能不完整，空列表不能证明当时没有结果。'


def task_queryset(task):
    project = task.project_id or get_and_check_scantask_project_id(task.pk)
    receipts = ResultAnalysis.objects.filter(task_id=task.pk).values('result_id')
    chains = TaintChain.objects.filter(scan_task=task.pk).order_by().values('vul_result')
    return get_and_check_scanresult(task.pk).objects.filter(
        Q(scan_task_id=task.pk) | Q(pk__in=receipts) | Q(pk__in=chains),
        scan_project_id=project, is_active=True)


def task_rows(task):
    rows = list(task_queryset(task).values())
    evidence = defaultdict(set)
    pending = set()
    for rid, text, flag in ResultAnalysis.objects.filter(task_id=task.pk).values_list(
            'result_id', 'analysis', 'is_unconfirm'):
        evidence[rid].add(text)
        if flag:
            pending.add(rid)
    for row in rows:
        rid = row['id']
        if row['scan_task_id'] != task.pk:
            # 链路仅证明归属。不能复制另一任务的说明或自动分诊。
            row['scan_task_id'] = task.pk
            row['result_type'] = '历史说明缺失'
            for key in row:
                if key.startswith('ai_'):
                    row[key] = None if key == 'ai_analyzed_at' else ''
            if not row['verification_status']:
                row['is_unconfirm'] = rid in pending if rid in evidence else None
        values = sorted(evidence[rid])
        if values:
            row['result_type'] = values[0] if len(values) == 1 else MULTIPLE_ANALYSES
        if len(values) > 1:
            row['analyses'] = values
    return rows
