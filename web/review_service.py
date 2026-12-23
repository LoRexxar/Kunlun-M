# -*- coding: utf-8 -*-
"""人工复核统一事务入口：锁定结果集合、写事件并更新当前状态。"""
from django.db import transaction
from django.utils import timezone

from web.index.models import ScanResultTask, ScanTask, result_review_eligibility
from web.verdict_ledger import audit_ledger_conflicts, record_event  # noqa: F401
from web.review_semantics import unconfirm_for_status


@transaction.atomic
def review_results(queryset, status, *, actor='', notes='', source='human',
                   mode='api', event_notes=None, update_notes=True,
                   task_scope=None):
    """单条、批量、API 与页面共用；事件写入失败时状态更新一并回滚。"""
    candidates = list(queryset.select_for_update().order_by('pk'))
    scoped_task = None
    explicit_scope = task_scope is not None
    if explicit_scope:
        scope_id = getattr(task_scope, 'pk', task_scope)
        scoped_task = ScanTask.objects.select_for_update().filter(
            pk=int(scope_id)).first()
    task_cache = {}
    if not explicit_scope:
        task_ids = {row.scan_task_id for row in candidates}
        if task_ids:
            task_cache = {
                task.pk: task for task in
                ScanTask.objects.select_for_update().filter(
                    pk__in=task_ids)}
    rows = []
    for row in candidates:
        task = scoped_task if explicit_scope else task_cache.get(
            row.scan_task_id)
        eligible, _reason = result_review_eligibility(row, task)
        if eligible and row.is_active:
            rows.append(row)
    now = timezone.now()
    handled = []
    for row in rows:
        old_status = row.verification_status or ''
        row.is_unconfirm = unconfirm_for_status('' if mode == 'page' and status == '' else status)
        if mode == 'page':
            cleared = status == ''
            row.verification_status = '' if cleared else status
            row.verified_by = '' if cleared else actor
            row.verified_at = None if cleared else now
            row.verification_notes = '' if cleared else notes
            row.save(update_fields=[
                'verification_status', 'verified_by', 'verified_at',
                'verification_notes', 'is_unconfirm'])
            new_status = '' if cleared else status
            event_source = 'undo' if cleared else source
        else:
            row.verification_status = status
            row.verified_by = actor
            row.verified_at = now
            if update_notes:
                row.verification_notes = notes
            fields = ['verification_status', 'verified_by', 'verified_at', 'is_unconfirm']
            if update_notes:
                fields.append('verification_notes')
            row.save(update_fields=fields)
            new_status = status
            event_source = source
        record_event(
            row.id, old_status, new_status, event_source, actor=actor,
            notes=(event_notes if event_notes is not None else notes), vul=row)
        handled.append(row)
    return handled


def deactivate_result(result_id, expected_task_id, expected_project_id):
    rows = ScanResultTask.objects.filter(pk=result_id)
    if rows.filter(scan_task_id=expected_task_id, scan_project_id=expected_project_id,
                   is_active=True).update(is_active=False):
        return 'ok'
    row = rows.values_list('scan_task_id','scan_project_id').first()
    if not row:
        return 'missing'
    return 'inactive' if row == (expected_task_id,expected_project_id) else 'conflict'
