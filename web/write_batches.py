"""按执行和业务批号登记，事务外准备，事务内一次写入完整回执。"""
import hashlib
import json
import uuid
from functools import wraps
from django.db import transaction
from django.db.models import Max
from web.index.models import (TaskWriteBatch, TaskResultStage, lock_task,
                              _normalize_stage_params, _assert_stage_owner,
                              current_execution_attempt, publish_task_results)


def invalidate(pk):
    TaskWriteBatch.objects.filter(task_id=pk).exclude(state='PUBLISHED').update(state='CANCELLED')


def digest(rows):
    return hashlib.sha256(json.dumps(rows, sort_keys=True, default=str).encode()).hexdigest()


def pending(pk, attempt):
    batches = TaskWriteBatch.objects.filter(task_id=pk, execution_attempt=attempt)
    if batches.exclude(state__in=['READY','PUBLISHED']).exists():
        return True
    stages = TaskResultStage.objects.filter(task_id=pk, published=False)
    if stages.filter(batch=None).exists():
        return True
    stages = stages.filter(execution_attempt=attempt)
    if stages.exclude(execution_attempt=attempt, batch__state='READY', batch__task_id=pk,
                      batch__execution_attempt=attempt).exists():
        return True
    grouped = {}
    for bid, n, params, chain in stages.order_by('ordinal').values_list(
            'batch_id','ordinal','params_json','chain_json'):
        rows = grouped.setdefault(bid, [])
        if n != len(rows):
            return True
        rows.append((json.loads(params),json.loads(chain)))
    for batch in batches.filter(state='READY'):
        rows = grouped.get(batch.pk, [])
        if len(rows)!=batch.expected_rows or digest(rows)!=batch.payload_digest:
            return True
    return False


@transaction.atomic
def begin_batch(pk, producer, key, size):
    task = lock_task(pk)
    _assert_stage_owner(pk)
    attempt = task.execution_attempt or task.settled_execution_attempt or ''
    qs = TaskWriteBatch.objects.filter(task_id=pk, execution_attempt=attempt, producer=producer)
    if key is None:
        failed = qs.filter(state='FAILED').first()
        key = failed.batch_key if failed else str(qs.count())
    batch, created = qs.get_or_create(task_id=pk, execution_attempt=attempt,
        producer=producer, batch_key=str(key), defaults=dict(expected_rows=size,owner=uuid.uuid4().hex))
    if (size>=0 and batch.expected_rows != size) or (not created and batch.state in ('OPEN','CANCELLED')):
        raise RuntimeError('批次冲突')
    if batch.state=='FAILED':
        batch.state, batch.owner = 'OPEN', uuid.uuid4().hex
        batch.save(update_fields=['state','owner'])
    return batch


@transaction.atomic
def commit_batch(batch, rows):
    task = lock_task(batch.task_id)
    _assert_stage_owner(task.pk)
    cur = TaskWriteBatch.objects.select_for_update().get(pk=batch.pk)
    if (cur.owner!=batch.owner or cur.expected_rows not in (-1,len(rows)) or
            cur.execution_attempt!=(task.execution_attempt or task.settled_execution_attempt or '')):
        raise RuntimeError('批次归属冲突')
    checksum = digest(rows)
    if cur.state in ('READY','PUBLISHED') and cur.payload_digest==checksum:
        return list(cur.taskresultstage_set.order_by('ordinal'))
    if cur.state!='OPEN':
        raise RuntimeError('批次载荷冲突')
    last = TaskResultStage.objects.filter(task_id=task.pk).aggregate(n=Max('sequence'))['n'] or 0
    items = [TaskResultStage(task_id=task.pk, execution_attempt=cur.execution_attempt,
             batch=cur, ordinal=n, sequence=last+n+1, params_json=json.dumps(params,default=str),
             chain_json=json.dumps(chain,default=str)) for n,(params,chain) in enumerate(rows)]
    TaskResultStage.objects.bulk_create(items,batch_size=100)
    cur.expected_rows = len(rows)
    cur.state, cur.payload_digest = 'READY', checksum
    cur.save(update_fields=['state','payload_digest','expected_rows'])
    if task.is_finished==1:
        publish_task_results(task.pk)
    return items


def write_batch(pk, producer, key, size, prepare):
    batch = begin_batch(pk,producer,key,size)
    try:
        rows = [(_normalize_stage_params(p), chain) for p,chain in prepare()]
        return commit_batch(batch, rows)
    except BaseException:
        TaskWriteBatch.objects.filter(pk=batch.pk,owner=batch.owner,state='OPEN').update(state='FAILED')
        raise


def producing(fn):
    @wraps(fn)
    def run(target_directory, a_sid=None, *args, **kwargs):
        if not a_sid:
            return fn(target_directory,a_sid,*args,**kwargs)
        batch = begin_batch(a_sid,fn.__name__,'producer',0)
        try:
            result = fn(target_directory,a_sid,*args,**kwargs)
            commit_batch(batch,[])
            return result
        except BaseException:
            TaskWriteBatch.objects.filter(pk=batch.pk,owner=batch.owner,state='OPEN').update(state='FAILED')
            raise
    return run
