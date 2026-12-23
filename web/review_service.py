# -*- coding: utf-8 -*-
"""人工复核统一事务入口：锁定结果集合、写事件并更新当前状态。"""
from django.db import transaction
from django.utils import timezone

from web.index.models import ScanResultTask, ScanTask, result_review_eligibility
from web.verdict_ledger import audit_ledger_conflicts, record_event  # noqa: F401
from web.review_semantics import unconfirm_for_status


@transaction.atomic
def review_results(queryset, status, *, actor='', notes='', source='human',
                   mode='api', event_notes=None, update_notes=True):
    """单条、批量、API 与页面共用；事件写入失败时状态更新一并回滚。"""
    candidates = list(queryset.select_for_update().order_by('pk'))
    rows = []
    for row in candidates:
        task = ScanTask.objects.filter(pk=row.scan_task_id).first()
        eligible, _reason = result_review_eligibility(row, task)
        if eligible:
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
