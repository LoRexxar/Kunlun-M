"""任务只展示能由当前归属、原始回执或本任务链路证明的结果。"""
from collections import defaultdict
import logging

from web.write_batches import BatchConflict
from web.index.models import TaskPublication

_BAD_EVIDENCE = (BatchConflict, TaskPublication.DoesNotExist, ValueError, KeyError, TypeError)


def _unavailable(task_id, version, error):
    logging.getLogger(__name__).warning('证据不可用 任务=%s 版本=%s 原因=%s',
                                        task_id, version, type(error).__name__)
    return None, None


from django.db.models import F, Q

from web.index.models import (MULTIPLE_ANALYSES, ResultAiTriage, ResultAnalysis,
                              TaintChain, get_and_check_scanresult,
                              get_scantask_project_id_readonly)


SCOPE_NOTE = ('有发布快照时按发布时成员和说明列出，is_active 为发布时状态。旧任务仅列有归属的当前活跃结果，发布时状态未知。当前状态和人工判定取自本项目，'
              '与项目当前活跃存量口径不同。早期记录可能不完整，空列表不能证明当时没有结果。')


def current_analyses(result_ids):
    """一次读取当前归属的原说明，按任务和结果配对，保留数据库中的重复回执。"""
    groups = defaultdict(set)
    receipts = ResultAnalysis.objects.filter(
        result_id__in=result_ids, task_id=F('result__scan_task_id'))
    for task, rid, text in receipts.values_list('task_id', 'result_id', 'analysis'):
        groups[task, rid].add(text)
    return {pair: sorted(values) for pair, values in groups.items()}


def analysis_fields(summary, values):
    if len(values) > 1:
        return {'result_type': MULTIPLE_ANALYSES, 'analyses': values}
    return {'result_type': values[0] if values else summary}


def task_queryset(task):
    project = task.project_id or get_scantask_project_id_readonly(task)
    receipts = ResultAnalysis.objects.filter(task_id=task.pk).values('result_id')
    chains = TaintChain.objects.filter(scan_task=task.pk).order_by().values('vul_result')
    queryset = get_and_check_scanresult(task.pk).objects.filter(
        Q(scan_task_id=task.pk) | Q(pk__in=receipts) | Q(pk__in=chains),
        is_active=True)
    if project:
        queryset = queryset.filter(
            Q(scan_project_id=project)
            | Q(scan_project_id=0) | Q(scan_project_id__isnull=True))
    return queryset


def read_task(request, pk=None):
    try:
        return _read_task(request, pk)
    except _BAD_EVIDENCE as error:
        _unavailable(pk, request.GET.get('publication_id'), error)
        return None


def _read_task(request, pk=None):
    """固定本次读取的发布，旧单条路由也能从显式版本取得任务归属。"""
    from web.index.models import ScanTask, TaskPublication
    key = request.GET.get('publication_id')
    version = None
    if key is not None:
        version = TaskPublication.objects.filter(pk=key).first()
        if pk is None:
            from web.index.models import ArchivedPublication
            choices = list(ArchivedPublication.objects.filter(source_id=key).values_list('task_id', flat=True)[:2])
            if version:
                choices.append(version.task_id)
            if len(choices) != 1:
                return None
            pk = choices[0]
        if version and str(version.task_id) != str(pk):
            version = None
    if not str(pk).isdecimal():
        return None
    task = ScanTask.objects.filter(pk=pk).first()
    if not task:
        return None
    if version:
        task.current_publication_id = version.pk
    selected = _resolve(task, version, key)
    if selected:
        task._publication = selected
    elif key is not None:
        return None
    else:
        task._legacy_read = True
    return task


def _resolve(task, version=None, key=None):
    from web.graph_publication import current, snapshot
    if hasattr(task, '_publication'):
        return task._publication
    pointer = getattr(task, 'current_publication_id', None)
    if version or (key is None and pointer):
        version = version or current(task.pk, pointer)
        data = snapshot(version)
        if version.task_id != task.pk or data['manifest']['project'] != task.project_id:
            raise BatchConflict('发布不属于本任务或项目')
        return version, data
    if not getattr(task, '_legacy_read', False):
        from core.archive_graph import history, projected
        saved = history(task)
        if saved and key in (None, saved['snapshot']['publication_id']):
            return None, projected(task, saved)
    return None


def task_chains(task, ids):
    from types import SimpleNamespace
    frozen = _resolve(task)
    if frozen:
        selected = set(ids)
        return [SimpleNamespace(**c) for c in frozen[1]['chains']
                if c['vul_result'] in selected]
    return TaintChain.objects.filter(scan_task=task.pk, vul_result__in=ids).order_by(
        'vul_result', 'chain_index', 'step_order')


def task_rows(task):
    if not hasattr(task, '_publication') and not getattr(task, 'current_publication_id', None):
        # 普通旧任务将归档存在性探测并入说明查询，空说明也能识别归档。
        evidence = _task_evidence(task, probe_archive=not getattr(task, '_legacy_read', False))
        if evidence is not None:
            return _rows(task, None, evidence)
    return _rows(task, _resolve(task))


def _rows(task, frozen, legacy=None):
    if frozen:
        from web.index.models import ScanResultTask
        version, data = frozen
        details = [dict(row) for row in data['details']]
        reviews = {pk: (status, at, actor, notes, active)
                   for pk, status, at, actor, notes, active in ScanResultTask.objects.filter(
                       pk__in=[r['id'] for r in details], scan_project_id=task.project_id
                   ).values_list('id', 'verification_status', 'verified_at', 'verified_by', 'verification_notes', 'is_active')}
        for row in details:
            status, at, actor, notes, active = reviews.get(row['id'], ('', None, '', '', None))
            if not status:
                status, at, actor, notes = '', None, '', ''
            row.update(active_at_publication=row.get('is_active'), current_is_active=active)
            row.update(verification_status=status, verified_at=at, verified_by=actor, verification_notes=notes,
                       reviewed_after_publication=at > version.created_at if at and version else None)
        return details
    rows = list(task_queryset(task).values())
    evidence, pending = legacy or _task_evidence(task)
    ai_records = _task_ai_records(task, rows)
    return [_decorate_row(row, task, evidence, pending, ai_records.get(row['id']))
            for row in rows]


def task_row(task, result_id):
    """按任务和结果编号读取一行，保持与任务列表相同的归属与说明规则。"""
    frozen = _resolve(task)
    if frozen:
        return next((r for r in _rows(task, frozen) if str(r['id']) == str(result_id)), None)
    row = task_queryset(task).filter(pk=result_id).values().first()
    if not row:
        return None
    evidence, pending = _task_evidence(task)
    ai_records = _task_ai_records(task, [row])
    return _decorate_row(row, task, evidence, pending, ai_records.get(row['id']))


def task_result_counts(task_ids, tasks=None, project_ids=None):
    """统计发布成员与当前复核。仅旧任务使用活跃归属，损坏项返回两个空值。"""
    ids = [int(x) for x in task_ids]
    if not ids:
        return {}
    from web.index.models import ScanTask, ScanResultTask, get_scantask_project_id_readonly
    if tasks is not None:
        task_map = {t.pk: t for t in tasks}
    else:
        task_map = {t.pk: t for t in ScanTask.objects.filter(pk__in=ids).only(
            'pk', 'project_id', 'current_publication_id')}
    result = {}
    publications = {tid: task.current_publication_id for tid, task in task_map.items()
                    if tid in ids and task.current_publication_id}
    from web.index.models import PublicationMembers, ArchivedPublication
    from web.graph_publication import publication_body
    versions = TaskPublication.objects.defer('evidence').in_bulk(publications.values())
    projections = PublicationMembers.objects.in_bulk(versions.keys())
    legacy = TaskPublication.objects.in_bulk(versions.keys() - projections.keys())
    members = {}
    for tid, key in publications.items():
        task = task_map[tid]
        try:
            version = versions[key]
            if version.task_id != tid:
                raise BatchConflict('统计任务不符')
            if key in projections:
                row = projections[key]
                if (row.schema != 1 or row.task_id != tid or row.project_id != task.project_id
                        or row.evidence_digest != version.evidence_digest or row.signature() != row.checksum
                        or not isinstance(row.members, list) or any(type(x) is not int for x in row.members)
                        or row.members != sorted(set(row.members))):
                    raise BatchConflict('统计投影损坏')
                members[tid] = row.members
            else:
                data = publication_body(legacy[key])
                if data['manifest']['project'] != task.project_id:
                    raise BatchConflict('旧版项目不符')
                members[tid] = {item['id'] for item in data['details']}
        except _BAD_EVIDENCE as error:
            result[tid] = _unavailable(tid, key, error)
    remaining = set(ids) - publications.keys()
    archives = ArchivedPublication.objects.in_bulk(remaining)
    for tid, archive in archives.items():
        from core.archive_graph import archive_payload
        try:
            saved = archive_payload(task_map[tid], archive)
            members[tid] = {saved['results'][str(item['id'])] for item in saved['snapshot']['details']}
        except _BAD_EVIDENCE as error:
            result[tid] = _unavailable(tid, archive.source_id, error)
    # 按本地编号分批查询，项目也必须吻合。
    all_ids = sorted({rid for group in members.values() for rid in group})
    reviews = {}
    for offset in range(0, len(all_ids), 900):
        for project, rid, status in ScanResultTask.objects.filter(
                pk__in=all_ids[offset:offset+900]).values_list('scan_project_id', 'id', 'verification_status'):
            reviews[project, rid] = status
    for tid, group in members.items():
        project = task_map[tid].project_id
        if tid in archives and any((project, rid) not in reviews for rid in group):
            result[tid] = _unavailable(tid, archives[tid].source_id, BatchConflict('归档映射'))
        else:
            result[tid] = len(group), sum(reviews.get((project, rid)) in ('tp', 'fp') for rid in group)
    ids = remaining - archives.keys()
    if not ids:
        return result
    receipts = defaultdict(set)
    for tid, rid in ResultAnalysis.objects.filter(
            task_id__in=ids).values_list('task_id', 'result_id'):
        receipts[tid].add(rid)
    chains = defaultdict(set)
    for tid, rid in TaintChain.objects.filter(
            scan_task__in=ids).values_list('scan_task', 'vul_result'):
        chains[tid].add(rid)
    evidence_ids = set()
    for values in (receipts, chains):
        for rids in values.values():
            evidence_ids.update(rids)
    rows = list(ScanResultTask.objects.filter(
        Q(scan_task_id__in=ids) | Q(pk__in=evidence_ids),
        is_active=True,
    ).values('id', 'scan_task_id', 'scan_project_id', 'verification_status'))
    for tid in ids:
        task = task_map.get(tid)
        if task is None:
            result[tid] = (0, 0)
            continue
        if project_ids is not None:
            project = project_ids.get(tid, 0)
        else:
            project = task.project_id or get_scantask_project_id_readonly(task)
        task_receipts = receipts.get(tid, set())
        task_chains = chains.get(tid, set())
        matched = set()
        verified = set()
        for row in rows:
            rid = row['id']
            if not (row['scan_task_id'] == tid or rid in task_receipts
                    or rid in task_chains):
                continue
            if project and row['scan_project_id'] not in (project, 0, None):
                continue
            matched.add(rid)
            if row['verification_status'] in ('tp', 'fp'):
                verified.add(rid)
        result[tid] = (len(matched), len(verified))
    return result


def _task_evidence(task, probe_archive=False):
    evidence = defaultdict(set)
    pending = set()
    rows = ResultAnalysis.objects.filter(task_id=task.pk).order_by().values_list(
        'result_id', 'analysis', 'is_unconfirm')
    if probe_archive:
        from django.db.models import Value, IntegerField, TextField, BooleanField
        from web.index.models import ArchivedPublication
        marker = ArchivedPublication.objects.filter(task_id=task.pk).values_list(
            Value(None, IntegerField()), Value(None, TextField()), Value(None, BooleanField()))
        rows = rows.union(marker, all=True)
    for rid, text, flag in rows:
        if probe_archive and rid is None:
            return None
        evidence[rid].add(text)
        if flag:
            pending.add(rid)
    return evidence, pending


def _task_ai_records(task, rows):
    # 当前任务的主表字段已由发布/分诊同步；仅历史任务需要按任务读取自己的判断。
    historical = [row['id'] for row in rows if row['scan_task_id'] != task.pk]
    if not historical:
        return {}
    return {record.result_id: record for record in ResultAiTriage.objects.filter(
        task_id=task.pk, result_id__in=historical)}


def _decorate_row(row, task, evidence, pending, ai_record=None):
    rid = row['id']
    row.update(active_at_publication=None, current_is_active=row.get('is_active')
               if row['scan_project_id'] == task.project_id else None)
    if row['scan_task_id'] != task.pk:
        # 链路仅证明归属。不能复制另一任务的说明或自动分诊。
        row['scan_task_id'] = task.pk
        row['result_type'] = '历史说明缺失'
        for key in row:
            if key.startswith('ai_'):
                if key in ('ai_inherited', 'ai_needs_review'):
                    row[key] = False
                elif key in ('ai_analyzed_at', 'ai_source_task_id'):
                    row[key] = None
                else:
                    row[key] = ''
        if not row['verification_status']:
            row['is_unconfirm'] = rid in pending if rid in evidence else None
    if ai_record is not None:
        row.update({
            'ai_verdict': ai_record.ai_verdict,
            'ai_confidence': ai_record.ai_confidence,
            'ai_reasoning': ai_record.ai_reasoning,
            'ai_fix': ai_record.ai_fix,
            'ai_severity_adjust': ai_record.ai_severity_adjust,
            'ai_analyzed_at': ai_record.ai_analyzed_at,
            'ai_source_task_id': ai_record.source_task_id,
            'ai_evidence_version': ai_record.evidence_version,
            'ai_inherited': ai_record.inherited,
            'ai_needs_review': ai_record.needs_review,
        })
    row.update(analysis_fields(row['result_type'], sorted(evidence[rid])))
    return row
