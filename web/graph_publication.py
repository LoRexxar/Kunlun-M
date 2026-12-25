"""图私有写入和事务发布。业务库是当前版本的唯一依据。"""
import hashlib
import pickle
import json
from pathlib import Path
import tempfile
import uuid

from django.db import transaction

from core.graph import workspace
from core.graph.graph_io import AstGraphIO
from tools.input_manifest import fingerprint, language_key
from tools.receipt_evidence import assess_shard, seal
from web.index.models import ScanTask, TaskInputManifest, TaskPublication, TaskWriteBatch
from web.write_batches import BatchConflict, graph_batch_key


def encode(value):
    return json.dumps(value, ensure_ascii=False, separators=(',', ':'), sort_keys=True)


def checksum(path):
    with open(path, 'rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def guard_standalone(pk):
    from web.index.models import current_execution_attempt
    owner = current_execution_attempt(pk)
    if owner and TaskInputManifest.objects.filter(task_id=pk, execution_attempt=owner,
                                                  graph_plan__isnull=False).exists():
        raise BatchConflict('受管执行缺少图上下文')


def current(pk, version=None):
    if version is None:
        version = ScanTask.objects.filter(pk=pk).values_list('current_publication_id', flat=True).first()
    if not version:
        return None
    return TaskPublication.objects.get(pk=version, task_id=pk)


def activate(row, task, context, files):
    from core.graph.graph_pipeline import scan_input_digest
    digest = scan_input_digest(context.target, files, context, include_empty=True)
    if not digest:
        raise BatchConflict('输入无法核验')
    if not row.graph_plan:
        plan = dict(protocol=1, previous=task.current_publication_id, publication=uuid.uuid4().hex,
                    digest=str(digest), catalog=digest.catalog, parts={})
        row.graph_plan = encode(plan)
        row.save(update_fields=['graph_plan'])
    plan = json.loads(row.graph_plan)
    if plan['digest'] != digest or encode(plan['catalog']) != encode(digest.catalog):
        raise BatchConflict('输入已变化')
    context.publication = (task.pk, row.execution_attempt, row.manifest_id, task.project_id)


def verify(graph, lang):
    from core.graph.graph_pipeline import graph_build_issue, _graph_build_version, parser_identity
    issue = graph_build_issue(graph)
    if issue:
        raise BatchConflict(issue)
    attrs = graph.attributes()
    if graph['applicable_files'] or 'build_versions' in attrs:
        if 'build_versions' not in attrs or graph['build_versions'].get(lang) != _graph_build_version(lang):
            raise BatchConflict('构图版本不兼容')
        if lang in ('python', 'php') and ('parser_identity' not in attrs or
                                         graph['parser_identity'].get(lang) != parser_identity(lang)):
            raise BatchConflict('解析环境不符')
    if 'scope_evidence' not in attrs:
        raise BatchConflict('缺范围凭据')


def read_part(ref, lang):
    io = AstGraphIO(ref['path'])
    if checksum(io.graph_path) != ref['sha256']:
        raise BatchConflict('分片摘要不符')
    graph = io.load()
    if graph is None:
        raise BatchConflict('分片不可用')
    verify(graph, lang)
    return graph


def index(version):
    path = Path(version.directory)/'publication.json'
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != version.index_digest:
        raise BatchConflict('索引损坏')
    plan = json.loads(raw)
    if plan['publication'] != version.pk or plan['manifest'] != version.manifest_id:
        raise BatchConflict('发布引用不符')
    return plan


def cached(context, language, digest):
    lang = language_key(language)
    pk, attempt, manifest, project = context.publication
    candidates = TaskPublication.objects.filter(
        task_id__in=ScanTask.objects.filter(project_id=project).values('id')).order_by('-created_at')
    for version in candidates.iterator():
        try:
            plan = index(version)
            ref = plan['parts'].get(lang)
            if ref and ref['dependency'] == digest.dependency(lang):
                graph = read_part(ref, lang)
                return graph, dict(scan_id=version.task_id, publication=version.pk, ref=ref,
                                   language=lang, file_count=graph['applicable_files'], reason=None)
        except (OSError, ValueError, BatchConflict, KeyError):
            continue
    return None, dict(reason='no_record')


def stage(context, pk, language, graph, digest, source=None):
    task, attempt, manifest, project = context.publication
    lang = language_key(language)
    if int(pk) != task or context.manifest_id != manifest:
        raise BatchConflict('任务或清单不符')
    verify(graph, lang)
    dependency = digest.dependency(lang)
    if source:
        ref = source['ref']
        if ref['dependency'] != dependency:
            raise BatchConflict('来源不符')
        ref = dict(ref, parent=source['publication'])
    else:
        root = Path(workspace.WORKSPACE_ROOT)/'private'/manifest
        root.mkdir(parents=True, exist_ok=True)
        directory = tempfile.mkdtemp(dir=root)
        io = AstGraphIO(directory)
        io.save(graph)
        ref = dict(path=directory, sha256=checksum(io.graph_path), dependency=dependency,
                   source_task=task, source_manifest=manifest,
                   payload=hashlib.sha256(pickle.dumps(graph, protocol=5)).hexdigest())
    with transaction.atomic():
        if not ScanTask.objects.select_for_update().filter(pk=task, execution_attempt=attempt, is_finished=2).exists():
            raise BatchConflict('执行已失效')
        row = TaskInputManifest.objects.select_for_update().get(manifest_id=manifest, execution_attempt=attempt)
        plan = json.loads(row.graph_plan)
        if (lang not in map(language_key, json.loads(row.document)['plan']) or digest != plan['digest']
                or encode(digest.catalog) != encode(plan['catalog'])):
            raise BatchConflict('分片不属于计划')
        prior = plan['parts'].get(lang)
        if prior:
            if prior['payload'] != ref['payload']:
                raise BatchConflict('分片内容已变化')
            return
        if row.receipt:
            raise BatchConflict('回执已固定')
        plan['parts'][lang] = ref
        row.graph_plan = encode(plan)
        row.save(update_fields=['graph_plan'])


def prepare(pk, attempt):
    row = TaskInputManifest.objects.filter(task_id=pk, execution_attempt=attempt, graph_plan__isnull=False).first()
    if not row or not ScanTask.objects.filter(pk=pk, execution_attempt=attempt, is_finished=2).exists():
        return None
    if not row.receipt:
        raise BatchConflict('缺执行回执')
    doc, plan = json.loads(row.document), json.loads(row.graph_plan)
    top = json.loads(row.receipt)['receipt']['result']['coverage']
    names = [p['language'] for p in top['shards']]
    if sorted(names) != doc['plan'] or not top['execution_complete'] or doc['rejected']:
        raise BatchConflict('分片计划不完整')
    graphs = {}
    plan.update(manifest=row.manifest_id, states={})
    for part in top['shards']:
        lang = language_key(part['language'])
        cov = part['coverage']
        state, failures, issues = assess_shard(cov, part['scope_files'], part['declarations'], managed=True)
        if state not in ('complete', 'partial') or part['coverage_state'] != state:
            raise BatchConflict(str(failures + issues))
        if cov.get('graph_required') is False and cov.get('analysis_state') == 'not_required':
            plan['states'][lang] = 'not_required'
            plan['parts'].pop(lang, None)
            continue
        if lang not in plan['parts']:
            raise BatchConflict('缺必要分片')
        graph = graphs[lang] = read_part(plan['parts'][lang], lang)
        facts = graph['scope_evidence']
        if facts['files'] != part['scope_files']:
            raise BatchConflict('分片明细不符')
        plan['states'][lang] = cov['scope']['state']
    root = Path(workspace.WORKSPACE_ROOT)/'sealed'
    root.mkdir(parents=True, exist_ok=True)
    path = Path(tempfile.mkdtemp(dir=root))
    if graphs:
        graph = AstGraphIO.merge(graphs, doc) if len(graphs)>1 else next(iter(graphs.values()))
        io = AstGraphIO(str(path))
        io.save(graph)
        plan['graph'] = checksum(io.graph_path)
        from core.graph.graph_pipeline import graph_build_issue
        if graph_build_issue(io.load()):
            raise BatchConflict('整图回读失败')
    file = path/'publication.json'
    file.write_text(encode(plan), encoding='utf8')
    return row, plan, str(path), checksum(file)


def commit(task, attempt, prepared):
    from web.input_evidence import staged_task
    if not prepared:
        if attempt and TaskInputManifest.objects.filter(task_id=task.pk, execution_attempt=attempt,
                                                        graph_plan__isnull=False).exists():
            raise BatchConflict('发布未封存')
        return
    row, plan, path, digest = prepared
    marker = TaskWriteBatch.objects.get(task_id=task.pk, execution_attempt=attempt, producer='start', batch_key='all')
    if (not TaskInputManifest.objects.select_for_update().filter(
            pk=row.pk, execution_attempt=attempt, graph_plan=row.graph_plan, receipt=row.receipt,
            document=row.document, manifest_id=row.manifest_id, plan_digest=row.plan_digest).exists()
            or sorted(graph_batch_key(x) for x in json.loads(row.document)['plan']) != json.loads(marker.shard_manifest)):
        raise BatchConflict('封存后计划变化')
    data = staged_task(task.pk)
    data['publication_id'] = plan['publication']
    body = encode(data)
    version = TaskPublication.objects.create(publication_id=plan['publication'], task_id=task.pk,
        execution_attempt=attempt, manifest_id=row.manifest_id, plan_digest=row.plan_digest,
        directory=path, index_digest=digest, evidence=body, evidence_digest=fingerprint('publication', data))
    if not ScanTask.objects.filter(pk=task.pk, current_publication_id=plan['previous'],
                                   settled_execution_attempt=attempt).update(current_publication_id=version.pk):
        raise BatchConflict('当前版本已变更')
    transaction.on_commit(lambda: register_index(version), robust=True)


def register_index(version):
    import sqlite3
    # 仅登记候选，不覆盖旧 scans，不参与当前版本选择。
    with sqlite3.connect(workspace.get_workspace_db()) as db:
        db.execute('CREATE TABLE IF NOT EXISTS published_graphs (publication TEXT PRIMARY KEY, task INTEGER, digest TEXT)')
        db.execute('INSERT OR IGNORE INTO published_graphs VALUES (?,?,?)',
                   (version.pk, version.task_id, version.index_digest))
    db.close()


def snapshot(version):
    data = json.loads(version.evidence)
    if fingerprint('publication', data) != version.evidence_digest:
        raise BatchConflict('发布明细损坏')
    task = ScanTask.objects.get(pk=version.task_id)
    export = data['export']
    if task.export_attempt == version.execution_attempt:
        export.update(status=task.export_status, file_sha256=task.export_digest, path=task.export_path)
    data['evidence_digest'] = seal(data)
    return data
