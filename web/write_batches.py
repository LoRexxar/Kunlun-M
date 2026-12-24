"""按执行和业务批号登记，事务外准备，事务内一次写入完整回执。"""

import hashlib
import json
import uuid
from functools import partial, wraps
from inspect import signature
from django.db import transaction
from django.db.models import Max
from web.index.models import (
    TaskWriteBatch,
    TaskResultStage,
    lock_task,
    _normalize_stage_params,
    _assert_stage_owner,
    publish_task_results,
)


def invalidate(pk):
    TaskWriteBatch.objects.filter(task_id=pk).exclude(state="PUBLISHED").update(state="CANCELLED")


def digest(rows):
    return hashlib.sha256(json.dumps(rows, sort_keys=True, default=str).encode()).hexdigest()


class BatchConflict(RuntimeError):
    """批次冲突不得覆盖已保存的回执。"""


def _conflict(batch, message):
    if batch.producer in ("start", "scan") or (
        batch.producer == "ordinary" and batch.batch_key.startswith("graph:")
    ):
        return BatchConflict(message)
    return RuntimeError(message)


def _check_roster(batches, roster, *, complete):
    for producer in ("scan", "ordinary"):
        rows = batches.filter(producer=producer)
        if producer == "ordinary":
            rows = rows.filter(batch_key__startswith="graph:")
        keys = set(rows.values_list("batch_key", flat=True))
        if keys - roster or (complete and keys != roster):
            raise BatchConflict("分片清单冲突，生产登记或写入与清单不符")


@transaction.atomic
def freeze_roster(pk, languages):
    task = lock_task(pk)
    _assert_stage_owner(pk, task)
    batches = TaskWriteBatch.objects.filter(task_id=pk, execution_attempt=task.execution_attempt or "")
    marker = batches.select_for_update().get(producer="start", batch_key="all", state="OPEN")
    roster = {graph_batch_key(lang) for lang in languages}
    if not roster or len(roster) != len(languages) or any(not lang or not lang.strip() for lang in languages):
        raise BatchConflict("分片清单冲突，语种为空或规范后重复")
    manifest = json.dumps(sorted(roster), ensure_ascii=False)
    if marker.shard_manifest not in ("", manifest):
        raise BatchConflict("分片清单冲突，同一执行不能增删语种")
    _check_roster(batches, roster, complete=False)
    if marker.shard_manifest == "":
        marker.shard_manifest = manifest
        marker.save(update_fields=["shard_manifest"])


def pending(pk, attempt):
    batches = TaskWriteBatch.objects.filter(task_id=pk, execution_attempt=attempt)
    if batches.exclude(state__in=["READY", "PUBLISHED"]).exists():
        return True
    for marker in batches.filter(producer="start", state="READY"):
        if not marker.shard_manifest:
            return True
        try:
            roster = json.loads(marker.shard_manifest)
            if not roster or not isinstance(roster, list) or roster != sorted(set(roster)):
                return True
            _check_roster(batches, set(roster), complete=True)
        except (BatchConflict, ValueError, TypeError):
            return True
    stages = TaskResultStage.objects.filter(task_id=pk, published=False)
    if stages.filter(batch=None).exists():
        return True
    stages = stages.filter(execution_attempt=attempt)
    if stages.exclude(
        execution_attempt=attempt,
        batch__state="READY",
        batch__task_id=pk,
        batch__execution_attempt=attempt,
    ).exists():
        return True
    grouped = {}
    for bid, n, params, chain in stages.order_by("ordinal").values_list(
        "batch_id", "ordinal", "params_json", "chain_json"
    ):
        rows = grouped.setdefault(bid, [])
        if n != len(rows):
            return True
        nodes = json.loads(chain)
        if not isinstance(nodes, list) or not all(isinstance(node, dict) for node in nodes):
            raise ValueError("暂存关联格式无效")
        rows.append((json.loads(params), nodes))
    for batch in batches.filter(state="READY"):
        rows = grouped.get(batch.pk, [])
        if len(rows) != batch.expected_rows or digest(rows) != batch.payload_digest:
            return True
    return False


@transaction.atomic
def begin_batch(pk, producer, key, size, *, marker=False):
    task = lock_task(pk)
    _assert_stage_owner(pk, task)
    attempt = task.execution_attempt or task.settled_execution_attempt or ""
    qs = TaskWriteBatch.objects.filter(task_id=pk, execution_attempt=attempt, producer=producer)
    if task.is_finished == 1 and producer not in ("single", "supplement"):
        # 已结束的生产入口只能核对旧批次。显式补录使用独立命名空间。
        if marker or producer == "scan" or (attempt and not qs.filter(batch_key=key, state="PUBLISHED").exists()):
            raise RuntimeError("执行已结算，需显式补录")
    if key is None:
        failed = qs.filter(state="FAILED").first()
        key = failed.batch_key if failed else f"auto:{qs.count()}"
    batch = qs.filter(batch_key=str(key)).first()
    if marker and producer == "start" and qs.filter(shard_manifest=None).exists():
        raise BatchConflict("旧执行缺少分片清单，重试冲突")
    created = batch is None
    if created:
        batch = TaskWriteBatch.objects.create(
            task_id=pk,
            execution_attempt=attempt,
            producer=producer,
            batch_key=str(key),
            expected_rows=size,
            # NULL 保留给旧版无清单的标记，空串表示尚未完成首次识别。
            shard_manifest="" if marker and producer == "start" else None,
            owner=uuid.uuid4().hex,
        )
    if (size >= 0 and batch.expected_rows != size) or (
        not created and batch.state in ("OPEN", "CANCELLED")
    ):
        raise _conflict(batch, "批次冲突")
    # 重试只重新认领生产标记，已有结果仍须通过完整载荷比对。
    if batch.state == "FAILED" or (marker and batch.state == "READY"):
        batch.state, batch.owner = "OPEN", uuid.uuid4().hex
        batch.save(update_fields=["state", "owner"])
    return batch


@transaction.atomic
def commit_batch(batch, rows):
    task = lock_task(batch.task_id)
    _assert_stage_owner(task.pk, task)
    cur = TaskWriteBatch.objects.select_for_update().get(pk=batch.pk)
    if (
        cur.owner != batch.owner
        or cur.expected_rows not in (-1, len(rows))
        or cur.execution_attempt != (task.execution_attempt or task.settled_execution_attempt or "")
    ):
        raise _conflict(batch, "批次归属冲突")
    checksum = digest(rows)
    if cur.state in ("READY", "PUBLISHED") and cur.payload_digest == checksum:
        return list(cur.taskresultstage_set.order_by("ordinal"))
    if cur.state != "OPEN":
        raise _conflict(batch, "批次载荷冲突")
    last = TaskResultStage.objects.filter(task_id=task.pk).aggregate(n=Max("sequence"))["n"] or 0
    items = [
        TaskResultStage(
            task_id=task.pk,
            execution_attempt=cur.execution_attempt,
            batch=cur,
            ordinal=n,
            sequence=last + n + 1,
            params_json=json.dumps(params, default=str),
            chain_json=json.dumps(chain, default=str),
        )
        for n, (params, chain) in enumerate(rows)
    ]
    if cur.producer == "single" and len(items) == 1:
        items[0].save(force_insert=True)
    else:
        TaskResultStage.objects.bulk_create(items, batch_size=100)
    cur.expected_rows = len(rows)
    cur.state, cur.payload_digest = "READY", checksum
    cur.save(update_fields=["state", "payload_digest", "expected_rows"])
    if task.is_finished == 1:
        publish_task_results(task.pk, supplement=True)
    return items


def write_batch(pk, producer, key, size, prepare):
    batch = begin_batch(pk, producer, key, size)
    try:
        rows = [(_normalize_stage_params(p), chain) for p, chain in prepare()]
        return commit_batch(batch, rows)
    except BaseException:
        _mark_failed(batch)
        raise


def graph_batch_key(language):
    """同一执行中以逻辑语种区分分片，顺序与回执临时编号不参与。"""
    languages = language if isinstance(language, (list, tuple)) else [language]
    names = sorted(str(name).strip().casefold() for name in languages if name)
    return "graph:" + json.dumps(names, ensure_ascii=False, separators=(",", ":"))


def producing(fn=None, *, group=False):
    """总调用覆盖分片间隙与回执汇总，每个语种另有独立生产标记。"""
    if fn is None:
        return partial(producing, group=group)
    params = signature(fn)

    @wraps(fn)
    def run(*args, **kwargs):
        bound = params.bind(*args, **kwargs)
        task_id = bound.arguments.get("a_sid", kwargs.get("a_sid"))
        if not task_id:
            return fn(*args, **kwargs)
        key = "all" if group else graph_batch_key(bound.arguments.get("language", kwargs.get("language")))
        batch = begin_batch(task_id, fn.__name__, key, 0, marker=True)
        try:
            result = fn(*args, **kwargs)
            if result is not False:
                commit_batch(batch, [])
                return result
        except BaseException:
            _mark_failed(batch)
            raise
        _mark_failed(batch)
        return False

    return run


def _mark_failed(batch):
    TaskWriteBatch.objects.filter(pk=batch.pk, owner=batch.owner, state="OPEN").update(state="FAILED")
