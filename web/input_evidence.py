"""受管输入只认现有执行号及生产计划。"""
import json

from django.db import transaction

from tools.input_manifest import freeze
from web.index.models import TaskInputManifest, TaskWriteBatch, current_execution_attempt
from web.write_batches import BatchConflict, lock_task


def register_input(pk, project, context, files, derived=None):
    attempt = current_execution_attempt(pk)
    if not attempt:
        raise BatchConflict('缺执行归属')
    marker = TaskWriteBatch.objects.get(task_id=pk, execution_attempt=attempt,
                                        producer='start', batch_key='all', state='OPEN')
    roster = json.loads(marker.shard_manifest)
    plan = [json.loads(item.removeprefix('graph:'))[0] for item in roster]
    doc = freeze(context, files, project, pk, attempt, plan, derived)
    with transaction.atomic():
        task = lock_task(pk)
        if (task.execution_attempt != attempt or task.project_id != project or task.is_finished != 2
                or not TaskWriteBatch.objects.filter(pk=marker.pk, state='OPEN',
                                                     shard_manifest=marker.shard_manifest).exists()):
            raise BatchConflict('清单执行归属已变化')
        row, _ = TaskInputManifest.objects.get_or_create(
            task_id=pk, execution_attempt=attempt,
            defaults=dict(manifest_id=doc['manifest_id'], plan_digest=doc['plan_digest'],
                          document=json.dumps(doc, ensure_ascii=False, sort_keys=True)))
        if row.manifest_id != doc['manifest_id'] or json.loads(row.document) != doc:
            raise BatchConflict('本次输入清单已冻结')
    context.manifest_id = row.manifest_id
    return row

