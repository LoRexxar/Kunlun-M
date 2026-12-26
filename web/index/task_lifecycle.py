# -*- coding: utf-8 -*-
"""任务生命周期统一服务：认领、开始、成功结算、失败结算、取消与失联回收。"""
import json
import os
import sys
import time
import uuid
from dataclasses import dataclass
from datetime import timedelta

from django.db import OperationalError, transaction
from django.utils import timezone

from web.index.models import (ScanSlot, ScanTask, current_execution_attempt,
                              publish_task_results)


@dataclass
class LifecycleResult:
    ok: bool
    outcome: str
    task_id: int = 0
    claim: str = ''
    execution_attempt: str = ''
    error: str = ''


def _release_slot_in_tx(task_id, claim=None):
    query = ScanSlot.objects.filter(task_id=int(task_id))
    if claim is not None:
        query = query.filter(claim=str(claim))
    return query.update(task_id=None, claim='')


def lock_capacity():
    from django.db import connection
    from django.db.models import F
    if connection.vendor=='sqlite':
        ScanSlot.objects.filter(slot=0).update(claim=F('claim'))
    ScanSlot.objects.select_for_update().get_or_create(slot=0)


def reconcile_slots(limit):
    from web.index.scan_dispatcher import owns_claim
    for n in range(1,limit):
        ScanSlot.objects.get_or_create(slot=n)
    active = {t.pk:t for t in ScanTask.objects.filter(
        is_finished=2,started_at__isnull=False).order_by('pk') if owns_claim(t)}
    occupied = set()
    for slot in ScanSlot.objects.exclude(task_id=None).order_by('slot'):
        task = active.get(slot.task_id)
        if task and slot.claim==_claim_marker(task.started_at):
            occupied.add(task.pk)
        elif not task and ScanTask.objects.filter(pk=slot.task_id,is_finished=2,
                                                  dispatch_attempt__gt='').exists():
            occupied.add(slot.task_id)
        else:
            ScanSlot.objects.filter(pk=slot.pk,task_id=slot.task_id,claim=slot.claim).update(
                task_id=None,claim='')
    for pk in active.keys()-occupied:
        free = ScanSlot.objects.filter(slot__lt=limit,task_id=None).order_by('slot').first()
        if not free:
            break
        ScanSlot.objects.filter(pk=free.pk,task_id=None).update(
            task_id=pk,claim=_claim_marker(active[pk].started_at))
    return len(occupied | active.keys())


def _claim_marker(started_at):
    return str(started_at.timestamp()) if started_at else ''


def _claim_matches(task, claim):
    if claim is None or task.started_at is None:
        return False
    marker = task.started_at.timestamp()
    if isinstance(claim, (int, float)):
        return abs(float(claim) - marker) <= 1e-6
    try:
        return abs(float(claim) - marker) <= 1e-6
    except (TypeError, ValueError):
        return claim == task.started_at


def _has_dispatch_claim(task):
    if task.dispatch_attempt or task.claim_expires_at:
        return True
    try:
        options = json.loads(task.options_json or '{}')
    except (TypeError, ValueError):
        return False
    return isinstance(options, dict) and options.get('_dispatch_claim') is not None


def _claim_task_once(task_id, started_at=None, options=None, max_concurrency=1):
    from Kunlun_M import settings
    task = ScanTask.objects.filter(pk=int(task_id)).first()
    if task is None:
        return LifecycleResult(False, 'not_found', int(task_id))
    if task.is_finished != 3 or task.started_at is not None or task.pid is not None:
        return LifecycleResult(False, 'not_queued', task.pk)
    started_at = started_at or timezone.now()
    try:
        options = dict(options if options is not None else json.loads(task.options_json or '{}'))
    except (TypeError, ValueError):
        options = {}
    options['_dispatch_claim'] = started_at.timestamp()
    options_json = json.dumps(options, ensure_ascii=False)
    attempt = uuid.uuid4().hex
    timeout = int(getattr(settings, 'WEB_SCAN_CLAIM_TIMEOUT_SECONDS', 600) or 600)
    expires_at = started_at + timedelta(seconds=max(1, timeout))
    marker = _claim_marker(started_at)
    try:
        with transaction.atomic():
            lock_capacity()
            if reconcile_slots(max_concurrency)>=max_concurrency:
                return LifecycleResult(False,'no_slot',task.pk)
            updated = ScanTask.objects.filter(
                pk=task.pk, is_finished=3, started_at__isnull=True,
                pid__isnull=True, options_json=task.options_json,
                target_path=task.target_path,
            ).update(
                is_finished=2, started_at=started_at, options_json=options_json,
                exit_code=None, error_message=None, dispatch_attempt=attempt,
                claim_expires_at=expires_at,
            )
            if not updated:
                return LifecycleResult(False, 'conflict', task.pk)
            try:
                claimed = False
                for index in range(max_concurrency):
                    if ScanSlot.objects.filter(
                            slot=index, task_id__isnull=True).update(
                            task_id=task.pk, claim=marker):
                        claimed = True
                        break
                if not claimed:
                    raise _NoSlot()
            except Exception:
                transaction.set_rollback(True)
                raise
    except _NoSlot:
        return LifecycleResult(False, 'no_slot', task.pk)
    task.is_finished = 2
    task.started_at = started_at
    task.options_json = options_json
    task.dispatch_attempt = attempt
    task.claim_expires_at = expires_at
    return LifecycleResult(True, 'claimed', task.pk, marker, '', '')


class _NoSlot(Exception):
    pass


def claim_task(task_id, started_at=None, options=None, max_concurrency=1):
    for attempt in range(20):
        try:
            return _claim_task_once(
                task_id, started_at=started_at, options=options,
                max_concurrency=max_concurrency)
        except OperationalError as exc:
            if 'locked' in str(exc).lower() and attempt < 19:
                time.sleep(0.02)
                continue
            raise


def start_task(task_id, *, claim=None, execution_attempt=None, pid=None,
               fields_updates=None, expected_options_json=None,
               dispatch_attempt=None):
    """开始一次执行：认领模式核对调度认领，排队模式兼容手动/控制台启动。"""
    attempt = execution_attempt or uuid.uuid4().hex
    now = timezone.now()
    fields_updates = dict(fields_updates or {})
    with transaction.atomic():
        task = ScanTask.objects.select_for_update().filter(pk=int(task_id)).first()
        if task is None:
            return LifecycleResult(False, 'not_found', int(task_id))
        if task.is_finished == 1:
            return LifecycleResult(False, 'already_done', task.pk)
        if task.is_finished in (-1, 0, 4):
            return LifecycleResult(False, 'terminal', task.pk)
        if task.execution_attempt:
            return LifecycleResult(False, 'stale_execution', task.pk)
        if claim is not None:
            expected_start = claim
            if isinstance(claim, str):
                try:
                    expected_start = float(claim)
                except ValueError:
                    expected_start = claim
            query = ScanTask.objects.filter(
                pk=task.pk, is_finished=2,
                execution_attempt='',
            )
            if isinstance(expected_start, (int, float)):
                from datetime import datetime
                from django.utils import timezone as tz
                actual = scan_task_started_timestamp(task.started_at)
                if actual != float(expected_start):
                    return LifecycleResult(False, 'stale_execution', task.pk)
            elif task.started_at != expected_start:
                return LifecycleResult(False, 'stale_execution', task.pk)
            if expected_options_json is not None and task.options_json != expected_options_json:
                return LifecycleResult(False, 'stale_execution', task.pk)
            if dispatch_attempt is not None and task.dispatch_attempt != dispatch_attempt:
                return LifecycleResult(False, 'stale_execution', task.pk)
            if pid is not None and task.pid is not None and task.pid != pid:
                return LifecycleResult(False, 'stale_execution', task.pk)
            updates = dict(
                execution_attempt=attempt, settled_execution_attempt='',
                vendor_declarations='[]', vendor_declaration_attempt='',
                pid=task.pid if task.pid is not None else pid,
            )
            updates.update(fields_updates)
            updated = query.update(**updates)
            if not updated:
                return LifecycleResult(False, 'stale_execution', task.pk)
            started_at = task.started_at
        else:
            if task.is_finished != 3 or task.started_at is not None:
                return LifecycleResult(False, 'already_started', task.pk)
            updated = ScanTask.objects.filter(
                pk=task.pk, is_finished=3, started_at__isnull=True,
            ).update(
                is_finished=2, started_at=now, finished_at=None,
                exit_code=None, error_message=None, pid=pid,
                execution_attempt=attempt, settled_execution_attempt='',
                vendor_declarations='[]', vendor_declaration_attempt='',
                **fields_updates,
            )
            if not updated:
                return LifecycleResult(False, 'conflict', task.pk)
            started_at = now
    return LifecycleResult(True, 'started', task.pk, _claim_marker(started_at), attempt)


def scan_task_started_timestamp(started_at):
    return started_at.timestamp() if started_at else None


def settle_success(task_id, execution_attempt=None, *, updates=None,
                   object_attempt=None, publish=None):
    from utils.export import deliver_task_export
    from web.graph_publication import prepare, commit
    task_id = int(task_id)
    owner = execution_attempt if execution_attempt is not None else (current_execution_attempt(task_id) or object_attempt)
    from web.write_batches import pending
    if (owner and ScanTask.objects.filter(pk=task_id, execution_attempt=owner, is_finished=2).exists()
            and pending(task_id, owner)):
        from web.index.models import TaskInputManifest
        import json
        row = TaskInputManifest.objects.filter(task_id=task_id, execution_attempt=owner,
                graph_plan__isnull=False, receipt__isnull=False).first()
        if row:
            shards = json.loads(row.receipt)['receipt']['result']['coverage']['shards']
            if sorted(s['language'] for s in shards) != json.loads(row.document)['plan']:
                from web.write_batches import BatchConflict
                raise BatchConflict('分片计划不完整')
        return LifecycleResult(False, 'batch_pending', task_id)
    sealed = prepare(task_id, owner) if owner else None
    now = timezone.now()
    with transaction.atomic():
        lock_capacity()
        task = ScanTask.objects.select_for_update().filter(pk=task_id).first()
        if task is None:
            return LifecycleResult(False, 'not_found', task_id)
        if task.is_finished == 1:
            return LifecycleResult(False, 'already_done', task_id)
        if task.is_finished not in (2, 3):
            return LifecycleResult(False, 'terminal', task_id)
        db_attempt = task.execution_attempt or ''
        if execution_attempt is None:
            context_attempt = current_execution_attempt(task_id)
            effective = context_attempt or (object_attempt or '')
        else:
            effective = execution_attempt or ''
        if db_attempt:
            if effective != db_attempt:
                return LifecycleResult(False, 'stale_execution', task_id)
            publish_attempt = db_attempt
        else:
            if effective:
                return LifecycleResult(False, 'stale_execution', task_id)
            if _has_dispatch_claim(task):
                return LifecycleResult(False, 'not_started', task_id)
            publish_attempt = ''
        if pending(task_id, publish_attempt):
            return LifecycleResult(False, 'batch_pending', task_id)
        update_fields = dict(
            is_finished=1, pid=None, finished_at=now, exit_code=0,
            execution_attempt='',
            settled_execution_attempt=publish_attempt,
        )
        if updates:
            allowed = {'exit_code', 'error_message', 'target_path',
                       'parameter_config', 'last_scan_time', 'task_name'}
            update_fields.update({k: v for k, v in updates.items() if k in allowed})
        if sealed and task.export_attempt and task.export_attempt != publish_attempt:
            update_fields.update(export_status='', export_path='', export_target_key='', export_digest='',
                                 export_pending_path='', export_attempt='', export_delivered_at=None, export_error='')
        query = ScanTask.objects.filter(pk=task_id, is_finished=task.is_finished)
        if db_attempt:
            query = query.filter(execution_attempt=db_attempt)
        else:
            query = query.filter(execution_attempt='')
        updated = query.update(**update_fields)
        if not updated:
            return LifecycleResult(False, 'conflict', task_id)
        options = {'published_groups': sealed.groups} if sealed else {}
        (publish or publish_task_results)(task_id, execution_attempt=publish_attempt, **options)
        commit(task, publish_attempt, sealed)
        started = task.started_at
        if task.dispatch_attempt or task.claim_expires_at:
            _release_slot_in_tx(task_id, _claim_marker(started))
    delivered_state = {'ok': None}

    def _deliver_after_commit():
        ok = deliver_task_export(task_id, publish_attempt or None)
        if not ok:
            ScanTask.objects.filter(pk=task_id, settled_execution_attempt=publish_attempt, is_finished=1).update(
                error_message='任务结果已保存，但导出文件交付失败，可重试导出')
        delivered_state['ok'] = ok

    transaction.on_commit(_deliver_after_commit)
    delivered = delivered_state['ok']
    if delivered is None:
        return LifecycleResult(True, 'settled', task_id,
                               _claim_marker(task.started_at), publish_attempt, '')
    if not delivered:
        return LifecycleResult(True, 'settled', task_id,
                               _claim_marker(task.started_at), publish_attempt,
                               'export_pending')
    return LifecycleResult(True, 'settled', task_id,
                           _claim_marker(task.started_at), publish_attempt, '')


def settle_failure(task_id, execution_attempt=None, *, state=0, exit_code=1,
                   error_message='', claim=None, updates=None):
    from utils.export import discard_task_export
    task_id = int(task_id)
    now = timezone.now()
    with transaction.atomic():
        lock_capacity()
        task = ScanTask.objects.select_for_update().filter(pk=task_id).first()
        if task is None:
            return LifecycleResult(False, 'not_found', task_id)
        if task.is_finished in (-1, 0, 1, 4):
            return LifecycleResult(False, 'already_terminal', task_id)
        db_attempt = task.execution_attempt or ''
        has_claim = _has_dispatch_claim(task)
        if claim is not None:
            if not has_claim or not _claim_matches(task, claim):
                return LifecycleResult(False, 'stale_claim', task_id)
        elif not db_attempt and has_claim:
            return LifecycleResult(False, 'stale_claim', task_id)
        effective = execution_attempt
        if effective is None:
            effective = current_execution_attempt(task_id)
        if db_attempt and effective is not None and (effective or '') != db_attempt:
            return LifecycleResult(False, 'stale_execution', task_id)
        if not db_attempt and effective:
            return LifecycleResult(False, 'stale_execution', task_id)
        query = ScanTask.objects.filter(
            pk=task_id, is_finished=2, started_at=task.started_at,
            options_json=task.options_json, dispatch_attempt=task.dispatch_attempt,
            pid=task.pid, execution_attempt=db_attempt)
        update_values = dict(
            is_finished=state, pid=None, finished_at=now, exit_code=exit_code,
            error_message=(error_message or '')[:2000],
            execution_attempt='',
        )
        if updates:
            allowed_updates = {
                'task_name', 'target_path', 'parameter_config',
                'last_scan_time',
            }
            update_values.update({
                key: value for key, value in updates.items()
                if key in allowed_updates})
        updated = query.update(**update_values)
        if not updated:
            return LifecycleResult(False, 'conflict', task_id)
        if task.dispatch_attempt or task.claim_expires_at:
            _release_slot_in_tx(task_id, _claim_marker(task.started_at))
        from web.write_batches import invalidate
        invalidate(task_id)
        if db_attempt:
            discard_task_export(task_id, db_attempt)
    return LifecycleResult(True, 'failed', task_id, '', db_attempt)


def cancel_task(task_id, *, reason='Cancelled by user.', signal_pid=True):
    from web.index.scan_dispatcher import owns_claim
    from utils.export import discard_task_export
    task_id = int(task_id)
    now = timezone.now()
    with transaction.atomic():
        lock_capacity()
        task = (ScanTask.objects.select_for_update()
                .filter(pk=task_id).first())
        if task is None:
            return LifecycleResult(False, 'not_found', task_id)
        if task.is_finished != 2:
            return LifecycleResult(False, 'not_running', task_id)
        if not owns_claim(task):
            return LifecycleResult(False, 'stale_claim', task_id)
        pid = task.pid
        if signal_pid and pid and pid > 0:
            try:
                os.kill(pid, 9)
            except OSError as exc:
                return LifecycleResult(False, 'signal_failed', task_id,
                                       error=str(exc))
        updated = ScanTask.objects.filter(
            pk=task_id, is_finished=2, started_at=task.started_at,
            options_json=task.options_json, dispatch_attempt=task.dispatch_attempt,
            pid=pid, execution_attempt=task.execution_attempt,
        ).update(
            is_finished=0, finished_at=now, exit_code=-1,
            error_message=reason, pid=None, execution_attempt='',
        )
        if not updated:
            return LifecycleResult(False, 'conflict', task_id)
        _release_slot_in_tx(task_id, _claim_marker(task.started_at))
        from web.write_batches import invalidate
        invalidate(task_id)
        discard_task_export(
            task_id, task.export_attempt or task.execution_attempt,
            reason='任务已取消，导出文件未交付')
    return LifecycleResult(True, 'cancelled', task_id)


def recover_task(task_id, *, now=None):
    from web.index.scan_dispatcher import owns_claim
    from Kunlun_M import settings
    from utils.export import discard_task_export
    task_id = int(task_id)
    now = now or timezone.now()
    timeout = int(getattr(settings, 'WEB_SCAN_CLAIM_TIMEOUT_SECONDS', 600) or 600)
    observed = ScanTask.objects.filter(pk=task_id).first()
    if observed is None or not owns_claim(observed):
        return LifecycleResult(False, 'not_recoverable', task_id)

    # 文件系统探测可能阻塞。只在确有失联证据时进入容量事务。
    if observed.pid is not None and observed.pid > 0:
        if not sys.platform.startswith('linux') or not os.path.isdir('/proc'):
            return LifecycleResult(False, 'not_recoverable', task_id)
        try:
            os.stat('/proc/%s' % observed.pid)
        except FileNotFoundError:
            error_message = 'Scan process exited unexpectedly (no exit code captured).'
        except OSError:
            return LifecycleResult(False, 'not_recoverable', task_id)
        else:
            return LifecycleResult(False, 'alive', task_id)
    else:
        expires = observed.claim_expires_at or observed.started_at + timedelta(seconds=timeout)
        if expires > now:
            return LifecycleResult(False, 'alive', task_id)
        error_message = 'Scan process did not start before claim expired.'

    identity = {field: getattr(observed, field) for field in (
        'pk', 'source_run_id', 'is_finished', 'started_at', 'claim_expires_at',
        'dispatch_attempt', 'execution_attempt', 'pid', 'options_json', 'export_attempt',
    )}
    with transaction.atomic():
        lock_capacity()
        task = ScanTask.objects.select_for_update().filter(pk=task_id).first()
        if task is None or any(getattr(task, key) != value for key, value in identity.items()):
            return LifecycleResult(False, 'conflict', task_id)
        updated = ScanTask.objects.filter(**identity).update(
            is_finished=0, finished_at=now, exit_code=-1,
            error_message=error_message,
            pid=None, execution_attempt='',
        )
        if not updated:
            return LifecycleResult(False, 'conflict', task_id)
        _release_slot_in_tx(task_id, _claim_marker(task.started_at))
        from web.write_batches import invalidate
        invalidate(task_id)
        discard_task_export(
            task_id, task.export_attempt or task.execution_attempt,
            reason='任务失联回收，导出文件未交付')
    return LifecycleResult(True, 'recovered', task_id)


def recover_tasks(now=None, task_id=None):
    if task_id is not None:
        return [recover_task(task_id, now=now)]
    results = []
    for task in ScanTask.objects.filter(is_finished=2).order_by('id'):
        result = recover_task(task.pk, now=now)
        if result.outcome == 'recovered':
            results.append(result)
    return results
