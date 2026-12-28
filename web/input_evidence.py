"""受管输入只认现有执行号及生产计划。"""
import json

from django.db import transaction

from tools.input_manifest import freeze
from web.index.models import TaskInputManifest, TaskWriteBatch, current_execution_attempt
from web.write_batches import BatchConflict, lock_task, graph_batch_key


def register_input(pk, project, context, files, derived=None, *, graph_protocol=False):
    row, _ = _register(pk, project, context, files, derived, graph_protocol)
    return row


def register_graph_input(pk, project, context, files, derived=None):
    """仅返回本次登记实际核验过的清单与摘要。"""
    return _register(pk, project, context, files, derived, True)


def _register(pk, project, context, files, derived, graph_protocol):
    digest = None
    pk = int(pk)
    attempt = current_execution_attempt(pk)
    if not attempt:
        raise BatchConflict('缺执行归属')
    marker = TaskWriteBatch.objects.get(task_id=pk, execution_attempt=attempt,
                                        producer='start', batch_key='all', state='OPEN')
    roster = json.loads(marker.shard_manifest)
    plan = [json.loads(item.removeprefix('graph:'))[0] for item in roster]
    if graph_protocol:
        from core.graph.graph_pipeline import scan_input_digest
        digest = scan_input_digest(context.target, files, context, include_empty=True)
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
        if graph_protocol and digest is None and not row.graph_plan and any(
                item.get('reason') == 'unreadable' for item in doc['files'].values()):
            # 无法签署输入摘要，只绑定本次执行以收集失败证据，不创建发布计划。
            context.publication = (task.pk, attempt, row.manifest_id, task.project_id)
        elif graph_protocol:
            from web.graph_publication import activate
            activate(row, task, context, digest)
        elif row.graph_plan:
            raise BatchConflict('执行已启用图发布协议')
    context.bind_input(doc)
    return row, digest



def record_receipt(row, receipt, target, positions=(), *, verify_parts=False):
    """随生产回执登记显式位置证明。不得从文件成功或旧结果反推位置。"""
    attempt = current_execution_attempt(row.task_id)
    if not attempt or attempt != row.execution_attempt:
        raise BatchConflict('回执归属不符')
    from tools.receipt_evidence import position_errors
    from tools.input_manifest import alias_index, applicable
    doc = json.loads(row.document)
    aliases = alias_index(doc)
    for part in receipt['result']['coverage']['shards']:
        if part['language'] == 'java':
            from tools.receipt_evidence import archive_errors
            if archive_errors(doc, part['coverage'].get('archives', {})):
                raise BatchConflict('归档凭据不符')
        files = part.get('scope_files')
        if part.get('complete') and isinstance(files, dict):
            members = {aliases.get(name) for name in files}
            if len(members) != len(files) or members != applicable(doc, part['language']):
                raise BatchConflict('scope_members: '+part['language'])
    bound = []
    for position in positions:
        entry = dict(position)
        entry.setdefault('execution_attempt', attempt)
        entry.setdefault('manifest_id', row.manifest_id)
        errors = position_errors(entry, attempt, row.manifest_id)
        if entry.get('scan_task_id') != row.task_id:
            errors.append('position.scan_task_id')
        if errors:
            raise BatchConflict(', '.join(errors))
        bound.append(entry)
    payload = json.dumps(dict(receipt=receipt, positions=bound, target=str(target)),
                         ensure_ascii=False, default=str, sort_keys=True)
    with transaction.atomic():
        task = lock_task(row.task_id)
        if task.execution_attempt != attempt or task.is_finished != 2:
            raise BatchConflict('执行已结束')
        current = TaskInputManifest.objects.select_for_update().get(pk=row.pk, execution_attempt=attempt)
        if current.manifest_id != row.manifest_id:
            raise BatchConflict('position.manifest_id')
        if verify_parts and not current.graph_plan and receipt.get('code') == 1001:
            raise BatchConflict('成功回执缺发布计划')
        if verify_parts and current.graph_plan and receipt.get('code') == 1001:
            shards = receipt['result']['coverage']['shards']
            required = {part['language'] for part in shards
                        if part['coverage'].get('graph_required') is not False
                        or part['coverage'].get('analysis_state') != 'not_required'}
            if (sorted(part['language'] for part in shards) != doc['plan']
                    or not required.issubset(json.loads(current.graph_plan)['parts'])):
                raise BatchConflict('成功回执缺必要分片')
        if current.receipt is None:
            current.receipt = payload
            current.save(update_fields=['receipt'])
        elif current.receipt != payload:
            raise BatchConflict('回执内容已变化')


def comparison_task(task_id, publication_id=None):
    from web.graph_publication import current, snapshot
    version = current(task_id, publication_id)
    if version:
        return snapshot(version)
    return staged_task(task_id)


def staged_task(task_id):
    """从已结算的执行、暂存映射与已交付文件声明生成离线核账输入。"""
    from tools.input_manifest import alias_index, location, fingerprint
    from tools.receipt_evidence import seal, HEADER, origins, language_key
    from utils.export import _normalize_vulnerabilities
    from web.index.models import ScanTask, TaskResultStage, ScanResultTask, result_identity

    task = ScanTask.objects.get(pk=task_id, is_finished=1)
    task_id = task.pk
    attempt = task.settled_execution_attempt
    record = TaskInputManifest.objects.get(task_id=task_id, execution_attempt=attempt)
    doc = json.loads(record.document)
    saved = json.loads(record.receipt)
    if doc['manifest_id'] != record.manifest_id or doc['project'] != task.project_id:
        raise ValueError('输入清单归属冲突')
    receipt = saved['receipt']
    data = receipt['result']
    raw = data['vulnerabilities']
    aliases = alias_index(doc)
    stages = TaskResultStage.objects.select_related('batch').filter(
        task_id=task_id, execution_attempt=attempt, published=True,
        batch__producer='ordinary', batch__batch_key__startswith='graph:')
    staged = {(s.batch.batch_key, s.ordinal):s for s in stages}
    published = ScanResultTask.objects.in_bulk({s.published_result_id for s in staged.values()})
    normalized = _normalize_vulnerabilities(
        [dict(r, _order=n) for n, r in enumerate(raw)], data.get('target_directory') or '')
    exports = {}
    for i, out in enumerate(normalized):
        out['target'] = saved['target']
        values = ['' if out.get(k) is None else str(out[k]) for k in HEADER]
        exports[out['_order']] = i, fingerprint('csv', values)

    rows, proof, seen = [], [], set()
    for n, (obj, origin) in enumerate(zip(raw, origins(data), strict=True)):
        lang, ordinal, digest = origin
        if language_key(lang) != language_key(obj['language']) or digest != fingerprint('raw', obj):
            raise ValueError('分片原行归属冲突')
        slot = graph_batch_key(lang), ordinal
        stage = staged.pop(slot, None)
        if not stage:
            raise ValueError('缺暂存映射')
        params = json.loads(stage.params_json)
        key, line = location(aliases, params['vulfile_path'])
        result = published[stage.published_result_id]
        path = params['vulfile_path']
        if params['cvi_id'].startswith('5'):
            path = path.rpartition(':')[0]
        expected = result_identity(task.project_id, params['cvi_id'], params['language'],
                                   path, params['source_code'], params.get('occurrence'))
        if (language_key(params['language']) != language_key(lang)
                or result.scan_project_id != task.project_id or result.vul_hash != expected
                or params['result_type'] != obj.get('analysis', '')
                or line != obj['line_number'] or key != aliases.get(obj['file_path'])):
            raise ValueError('库行或暂存身份冲突')
        rows.append(dict(params, file_id=key, scan_project_id=task.project_id,
                         version=doc['files'][key]['version'], scan_task_id=task_id, id=result.pk))
        csv_index, csv_digest = exports[n]
        proof.append(dict(producer=stage.batch.producer, batch_key=slot[0], ordinal=stage.ordinal,
                          result_id=result.pk, language=lang, raw_digest=fingerprint('raw', obj),
                          csv_index=csv_index, csv_digest=csv_digest,
                          disposition='same_identity' if result.pk in seen else 'original'))
        seen.add(result.pk)
    if staged:
        raise ValueError('回执遗漏暂存行')
    status = task.export_status
    if task.export_delivered_at and ScanTask.objects.filter(
            export_target_key=task.export_target_key, export_status='delivered',
            export_delivered_at__gte=task.export_delivered_at).exclude(pk=task_id).exists():
        status = 'superseded'
    requested = any((task.export_status, task.export_attempt, task.export_path, task.export_digest,
                     task.export_target_key, task.export_pending_path, task.export_delivered_at, task.export_error))
    export = dict(task_id=task_id, attempt=task.export_attempt, status=status, requested=requested,
                  file_sha256=task.export_digest, path=task.export_path, raw_rows=len(raw),
                  unique=len(seen), in_db=len(published), only_export=0, only_db=0)
    envelope = dict(receipt, id=task_id, attempt=attempt, manifest=doc, status='success',
                    expected_shards=doc['plan'], proof=proof, coverage=saved['positions'],
                    rows=rows, export=export)
    envelope['evidence_digest'] = seal(envelope)
    return envelope
