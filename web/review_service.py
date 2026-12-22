# -*- coding: utf-8 -*-
"""人工复核统一事务入口：锁定结果集合、写事件并更新当前状态。"""
from django.db import transaction
from django.utils import timezone

from web.index.models import ScanResultTask
from web.verdict_ledger import record_event


@transaction.atomic
def review_results(queryset, status, *, actor='', notes='', source='human',
                   mode='api', event_notes=None, update_notes=True):
    """单条、批量、API 与页面共用；事件写入失败时状态更新一并回滚。"""
    rows = list(queryset.select_for_update().order_by('pk'))
    now = timezone.now()
    handled = []
    for row in rows:
        old_status = row.verification_status or ''
        if mode == 'page':
            cleared = status == ''
            row.verification_status = '' if cleared else status
            row.verified_by = '' if cleared else actor
            row.verified_at = None if cleared else now
            row.verification_notes = '' if cleared else notes
            row.is_unconfirm = True if cleared else (status != 'tp')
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
            fields = ['verification_status', 'verified_by', 'verified_at']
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


def audit_ledger_conflicts(limit=None):
    """只读列出主表当前状态与事件回放不一致的存量，不自动覆盖人工判断。"""
    from web.verdict_ledger import fold_status
    rows = ScanResultTask.objects.filter(is_active=1).order_by('pk')
    if limit:
        rows = rows[:limit]
    out = []
    for row in rows:
        replay = fold_status(row.id)
        if replay != (row.verification_status or ''):
            out.append({
                'result_id': row.id,
                'current': row.verification_status or '',
                'replay': replay,
            })
    return out
