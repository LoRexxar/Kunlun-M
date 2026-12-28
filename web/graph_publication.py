"""图私有写入和事务发布。业务库是当前版本的唯一依据。"""
import gzip
import logging
import hashlib
import pickle
import json
from pathlib import Path
import uuid
import zlib
from typing import NamedTuple

from django.core.files import locks
from django.db import transaction

from core.graph import workspace
from core.graph.graph_io import AstGraphIO
from tools.input_manifest import fingerprint, language_key
from tools.receipt_evidence import assess_shard, audit, seal, scope_errors, scope_state
from web.index.models import ScanTask, TaskInputManifest, TaskPublication, TaskWriteBatch
from web.write_batches import BatchConflict, graph_batch_key


def encode(value):
    return json.dumps(value, ensure_ascii=False, separators=(',', ':'), sort_keys=True)


def checksum(path):
    with open(path, 'rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def guard_standalone(pk):
    from django.db import connection
    from web.index.models import ArchivedPublication
    tables = connection.introspection.table_names()
    if ArchivedPublication._meta.db_table in tables and ArchivedPublication.objects.filter(task_id=pk).exists():
        raise BatchConflict('归档图只允许历史读取')
    if (TaskPublication._meta.db_table in tables
            and TaskInputManifest.objects.filter(task_id=pk, graph_plan__isnull=False).exists()):
        raise BatchConflict('受管执行缺少图上下文')


def current(pk, version=None):
    if version is None:
        version = ScanTask.objects.filter(pk=pk).values_list('current_publication_id', flat=True).first()
    if not version:
        return None
    return TaskPublication.objects.get(pk=version, task_id=pk)


def activate(row, task, context, digest):
    if not digest:
        raise BatchConflict('输入无法核验')
    if not row.graph_plan:
        plan = dict(protocol=1, previous=task.current_publication_id, publication=uuid.uuid4().hex,
                    digest=str(digest), catalog=digest.catalog, paths=list(digest.catalog), parts={})
        row.graph_plan = encode(plan)
        row.save(update_fields=['graph_plan'])
    plan = json.loads(row.graph_plan)
    if plan['digest'] != digest or encode(plan['catalog']) != encode(digest.catalog):
        raise BatchConflict('输入已变化')
    context.publication = (task.pk, row.execution_attempt, row.manifest_id, task.project_id)


def verify(graph, lang):
    from core.graph.graph_pipeline import graph_build_issue
    issue = graph_build_issue(graph)
    if issue:
        raise BatchConflict(issue)
    _check_environment(graph, lang)


def _check_environment(graph, lang):
    from core.graph.graph_pipeline import _graph_build_version, parser_identity
    attrs = graph.attributes()
    if graph['applicable_files'] or 'build_versions' in attrs:
        if 'build_versions' not in attrs or graph['build_versions'].get(lang) != _graph_build_version(lang):
            raise BatchConflict('构图版本不兼容')
        if lang in ('python', 'php') and ('parser_identity' not in attrs or
                                         graph['parser_identity'].get(lang) != parser_identity(lang)):
            raise BatchConflict('解析环境不符')
    if 'scope_evidence' not in attrs:
        raise BatchConflict('缺范围凭据')
    facts = graph['scope_evidence']
    if (scope_errors(dict(facts, state=scope_state(facts)), facts.get('files'))
            or facts['selected'] != graph['applicable_files']
            or facts['failed'] != graph['incomplete_files']):
        raise BatchConflict('处理单元不符')
    if lang == 'php':
        from core.graph.graph_pipeline import _PHP_OUTPUT_VERSION
        if ('php_output_version' not in attrs or graph['php_output_version'] != _PHP_OUTPUT_VERSION
                or 'php_incomplete_files' not in attrs or graph['php_incomplete_files'] != 0):
            raise BatchConflict('PHP 分片不兼容')


def read_part(ref, lang):
    io = AstGraphIO(ref['path'])
    if Path(io.index_path).exists() or checksum(io.graph_path) != ref['sha256']:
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
    if not isinstance(plan, dict) or not isinstance(plan.get('parts'), dict):
        raise BatchConflict('发布索引格式不符')
    if (plan['publication'] != version.pk or plan['manifest'] != version.manifest_id
            or plan['attempt'] != version.execution_attempt or plan['plan_digest'] != version.plan_digest
            or plan['task'] != version.task_id or plan.get('protocol') != 1):
        raise BatchConflict('发布引用不符')
    return plan


class _VerifiedPart(NamedTuple):
    owner: tuple
    publication: str
    index_digest: str
    digest: str
    dependency: str
    payload: str
    metadata: str


def _sources(project):
    """按发布所绑定的原清单取来源，兼容还没有成员投影的发布。"""
    from django.db.models import OuterRef, Subquery
    manifests = TaskInputManifest.objects.filter(
        manifest_id=OuterRef('manifest_id'), task_id=OuterRef('task_id'),
        execution_attempt=OuterRef('execution_attempt'), plan_digest=OuterRef('plan_digest'))
    return TaskPublication.objects.filter(
        task_id__in=ScanTask.objects.filter(project_id=project).values('id')
    ).defer('evidence').annotate(source_doc=Subquery(manifests.values('document')[:1]))


def _check_manifest(raw, project, owner):
    try:
        # 紧凑存储还原为数据库文本，避免 JSON 字节入口自动剥离字节顺序标记。
        if isinstance(raw, bytes):
            raw = raw.decode('utf-8')
        doc = json.loads(raw)
        declared = doc.pop('manifest_id')
        if (declared == owner.manifest_id == fingerprint('manifest', doc)
                and doc['project'] == project and doc['task'] == owner.task_id
                and doc['attempt'] == owner.execution_attempt and doc['plan_digest'] == owner.plan_digest):
            return
    except (ValueError, TypeError, KeyError, AttributeError):
        pass
    raise BatchConflict('来源清单归属不符')


def _origin(project, key):
    version = _sources(project).filter(pk=key).first()
    if not version:
        raise BatchConflict('来源版本失效')
    _check_manifest(version.source_doc, project, version)
    return version


def _materialized(project, version, lang, ref, lookup=None):
    """引用只追到首次物化的发布，最近一次采用者并不拥有原件。"""
    key = ref['source_task'], ref['source_manifest']
    if key == (version.task_id, version.manifest_id):
        if 'parent' in ref:
            raise BatchConflict('原件不能引用父版')
        return version
    if not ref.get('parent'):
        raise BatchConflict('分片缺少来源')
    if lookup is None:
        original = _sources(project).filter(task_id=key[0], manifest_id=key[1],
                                             source_doc__isnull=False).first()
    else:
        original = lookup(key)
    if not original:
        raise BatchConflict('原件发布失效')
    _check_manifest(original.source_doc, project, original)
    base = index(original)['parts'].get(lang)
    if (not base or 'parent' in base or
            any(base[k] != ref[k] for k in ('source_task', 'source_manifest', 'path',
                                             'sha256', 'dependency', 'payload'))):
        raise BatchConflict('原件与分片不符')
    return original


def _parents(project, lang, ref):
    parent = _origin(project, ref['parent'])
    try:
        base = index(parent)['parts'].get(lang)
        if not base or dict(base, parent=parent.pk) != ref:
            raise BatchConflict('来源分片变化')
        return parent, _materialized(project, parent, lang, base)
    except (OSError, KeyError, TypeError, ValueError) as exc:
        raise BatchConflict('来源分片无法核实') from exc


class _Candidate(NamedTuple):
    pk: str
    task_id: int
    manifest_id: str
    execution_attempt: str
    plan_digest: str
    directory: str
    index_digest: str
    created_at: object
    source_doc: object


def _candidate_rows(project):
    from django.db import connection
    rows = _sources(project).order_by('-created_at')
    if connection.vendor != 'sqlite':
        yield from rows.values_list(*_Candidate._fields, named=True).iterator(chunk_size=2)
        return

    # SQLite 先对窄列排序，再按唯一清单号读取正文。OFFSET 0 阻止子查询
    # 展平，否则排序器会同时复制所有历史正文。所有查询参数仍交给驱动绑定。
    narrow = rows.values_list('publication_id', *_Candidate._fields[1:-1])
    sql, params = narrow.query.sql_with_params()
    table = connection.ops.quote_name(TaskInputManifest._meta.db_table)
    statement = f"""SELECT p.*, (SELECT CAST(m.document AS BLOB) FROM {table} m
        WHERE m.manifest_id=p.manifest_id AND m.task_id=p.task_id
        AND m.execution_attempt=p.execution_attempt AND m.plan_digest=p.plan_digest)
        FROM ({sql} LIMIT -1 OFFSET 0) p"""
    with connection.cursor() as cursor:
        cursor.execute(statement, params)
        while batch := cursor.fetchmany(2):
            for row in batch:
                created = connection.ops.convert_datetimefield_value(row[-2], None, connection)
                yield _Candidate(*row[:-2], created, row[-1])


def _candidate_stream(project):
    """共用一条有序游标，向前查原件时仍保留中途经过的候选。"""
    cursor = _candidate_rows(project)
    history = []
    by_owner = {}
    # 仅以第一份清单为共享字典，避免为不同内容积累无界的块索引。
    blocks = {}

    def pack(raw):
        chunks = tuple(raw[i:i+4096] for i in range(0, len(raw), 4096))
        if not blocks:
            blocks.update((b, b) for b in chunks)
            return chunks
        shared = tuple(blocks.get(b, b) for b in chunks)
        if sum(len(b) for b in chunks if b in blocks) < len(raw) // 2:
            return zlib.compress(raw, 1)
        return shared

    def advance():
        row = next(cursor, None)
        if row is None:
            return None
        raw = row.source_doc
        if raw is not None:
            # 未轮到的候选仍须能完整验签。共享完全相同的块，差异较大时改用无损压缩。
            if isinstance(raw, str):
                raw = raw.encode('utf8')
            row = row._replace(source_doc=pack(raw))
            by_owner[row.task_id, row.manifest_id] = row
        history.append(row)
        return row

    def restore(row):
        doc = row.source_doc
        if doc is None:
            return row
        raw = zlib.decompress(doc) if isinstance(doc, bytes) else b''.join(doc)
        return row._replace(source_doc=raw)

    def lookup(key):
        while key not in by_owner:
            if advance() is None:
                return None
        return restore(by_owner[key])

    def ordered():
        pos = 0
        while pos < len(history) or advance() is not None:
            yield restore(history[pos])
            pos += 1

    return ordered(), lookup


def cached(context, language, digest, *, approve=None):
    from core.graph.graph_pipeline import script_scope_matches
    lang = language_key(language)
    context.verified_parts.pop(lang, None)
    if not hasattr(digest, 'dependency'):
        return None, dict(reason='scope_or_inputs_changed')
    pk, attempt, manifest, project = context.publication
    candidates, lookup = _candidate_stream(project)
    dependency = None
    for version in candidates:
        try:
            _check_manifest(version.source_doc, project, version)
            plan = index(version)
            ref = plan['parts'].get(lang)
            if ref is None:
                continue
            if not isinstance(ref, dict) or not isinstance(ref.get('path'), str):
                raise BatchConflict('分片索引格式不符')
            if dependency is None:
                dependency = digest.dependency(lang)
            if ref['dependency'] == dependency:
                _materialized(project, version, lang, ref, lookup)
                graph = read_part(ref, lang)
                if not script_scope_matches(graph, {lang}, digest):
                    continue
                metadata = checksum(AstGraphIO(ref['path']).meta_path)
            else:
                continue
        except (OSError, ValueError, BatchConflict, KeyError, TypeError, EOFError, pickle.UnpicklingError) as exc:
            logging.getLogger(__name__).warning('跳过损坏候选 版本=%s 原因=%s', version.pk, type(exc).__name__)
            continue
        if approve is not None:
            # 只给选择器提供提示字段，绝不提前交出图或可变引用。
            summary = dict(scan_id=version.task_id, node_count=graph.vcount(),
                           edge_count=graph.ecount(), created_at=version.created_at)
            if not approve(summary):
                context.verified_parts.pop(lang, None)
                return None, dict(reason='user_declined')
        graph['input_catalog'] = digest.catalog
        # 只保留最近一次通过结构校验的投影摘要，不保留图、可变引用或目录。
        context.verified_parts[lang] = _VerifiedPart(
            context.publication, version.pk, version.index_digest, str(digest), dependency,
            _payload(graph), metadata)
        return graph, dict(scan_id=version.task_id, publication=version.pk, ref=ref,
                           node_count=graph.vcount(), edge_count=graph.ecount(), created_at=version.created_at,
                           language=lang, file_count=graph['applicable_files'], reason=None)
    return None, dict(reason='no_record')


def _payload(graph, *, storage=False):
    if storage:
        value = graph
    else:
        # igraph 构图时列的插入顺序可能依赖进程哈希种子。仅规范列顺序，
        # 保留所有行、有向多重边的顺序、属性值、图类型和附加状态。
        constructor, args, *state = graph.__reduce__()
        nodes, edges, directed, attrs, vertices, relations = args
        value = (constructor, nodes, edges, directed, attrs,
                 sorted(vertices.items()), sorted(relations.items()), state)
    return hashlib.sha256(pickle.dumps(value, protocol=5)).hexdigest()


def _same_value(left, right):
    """只接纳图协议中的值类型，字典键也区分整数和布尔值。"""
    kind = type(left)
    if kind is not type(right):
        return False
    if kind in (str, bytes, int, bool, type(None)):
        return left == right
    if kind is float:
        return left.hex() == right.hex() and left == right
    if kind in (list, tuple):
        return len(left) == len(right) and all(_same_value(a, b) for a, b in zip(left, right))
    if kind is dict and len(left) == len(right):
        keys = {k: k for k in right}
        return all(k in keys and _same_value(k, keys[k]) and _same_value(v, right[k])
                   for k, v in left.items())
    return False


def _check_values(stored, graph):
    # 序列化保留共享引用，摘要不同仍可能仅是反序列化改变了对象分配。
    ctor, *values = stored.__reduce__()
    other, *received = graph.__reduce__()
    try:
        if ctor is other and _same_value(values, received):
            return
    except RecursionError as exc:
        raise BatchConflict('分片包含无法核验的嵌套值') from exc
    raise BatchConflict('分片内容已变化')


def _private_part(root, owner, lang, graph, dependency, payload):
    # 每个持有范围只有一个位置。中断时无完整元数据的图仍属未登记草稿。
    task, attempt, manifest, _ = owner
    directory = root/'private'/manifest/fingerprint('slot', [task, attempt, manifest, lang])
    directory.mkdir(parents=True, exist_ok=True)
    io = AstGraphIO(str(directory))
    claim = directory/'claim'
    if Path(io.index_path).exists():
        raise BatchConflict('私有目录冲突')
    raw = _payload(graph, storage=True)
    metadata = io.get_meta()
    if metadata is None and Path(io.meta_path).exists():
        raise BatchConflict('私有分片元数据损坏')
    if Path(io.graph_path).exists():
        identity = claim.read_text('ascii').splitlines() if claim.exists() else []
        if len(identity) not in (1, 2):
            raise BatchConflict('草稿认领不完整')
        # 半写无完整原件可比，仅允许已认领载荷重试。旧认领只有原始摘要。
        if metadata is None and identity[0] != (raw if len(identity) == 1 else payload):
            raise BatchConflict('未登记分片内容冲突')
    elif metadata is not None:
        raise BatchConflict('私有分片文件缺失')
    if metadata is None:
        claim.write_text(payload + '\n' + raw, encoding='ascii')
        io.save(graph)
    else:
        # 保存后登记失败。先核实原始序列化载荷和存储完整性，禁止覆盖。
        raw = identity[-1]
        with gzip.open(io.graph_path, 'rb') as stream:
            if hashlib.file_digest(stream, 'sha256').hexdigest() != raw:
                raise BatchConflict('私有分片载荷不符')
        stored = io.load()
        if stored is None:
            raise BatchConflict('私有分片不可用')
        verify(stored, lang)
        _check_values(stored, graph)
    return dict(path=str(directory), sha256=checksum(io.graph_path), dependency=dependency,
                source_task=task, source_manifest=manifest, payload=raw)


def _source_reference(context, source, lang, digest, dependency, payload, graph):
    proof = context.verified_parts.get(lang)
    if (not proof or proof.owner != context.publication or proof.publication != source.get('publication')
            or source.get('language') != lang or proof.digest != digest or proof.dependency != dependency):
        raise BatchConflict('来源或提交内容不符')
    project = proof.owner[3]
    origin = _origin(project, proof.publication)
    if origin.task_id != source.get('scan_id') or origin.index_digest != proof.index_digest:
        raise BatchConflict('来源版本失效')
    try:
        original = index(origin)['parts'].get(lang)
        if not original or source.get('ref') != original or original['dependency'] != dependency:
            raise BatchConflict('来源版本冲突')
        io = AstGraphIO(original['path'])
        if (Path(io.index_path).exists() or checksum(io.graph_path) != original['sha256']
                or checksum(io.meta_path) != proof.metadata):
            raise BatchConflict('来源文件已变更')
        if proof.payload != payload:
            stored = read_part(original, lang)
            stored['input_catalog'] = digest.catalog
            _check_values(stored, graph)
    except (OSError, ValueError, KeyError) as exc:
        raise BatchConflict('来源不可用') from exc
    return dict(original, parent=origin.pk)


def stage(context, pk, language, graph, digest, source=None):
    from web.index.models import current_execution_attempt
    if context.closed or not context.publication:
        raise BatchConflict('执行已失效')
    owner = context.publication
    task, attempt, manifest, project = owner
    lang = language_key(language)
    dependency = digest.dependency(lang)
    if 'input_catalog' in graph.attributes() and graph['input_catalog'] != digest.catalog:
        if encode(graph['input_catalog']) != encode(digest.catalog):
            raise BatchConflict('图目录不符')
    ref = None
    if source is not None:
        # 先比较收到的完整投影，不能先覆盖已被改动或移除的属性。
        payload = _payload(graph)
        ref = _source_reference(context, source, lang, digest, dependency, payload, graph)
        _check_environment(graph, lang)
    else:
        verify(graph, lang)
        graph['input_catalog'] = digest.catalog
        payload = _payload(graph)

    def checked(lock=False):
        tasks, rows = ScanTask.objects, TaskInputManifest.objects
        if lock:
            tasks, rows = tasks.select_for_update(), rows.select_for_update()
        if (context.closed or context.publication != owner or current_execution_attempt(task) != attempt
                or int(pk) != task or context.manifest_id != manifest
                or not tasks.filter(pk=task, project_id=project, execution_attempt=attempt, is_finished=2).exists()):
            raise BatchConflict('执行已失效')
        row = rows.filter(task_id=task, manifest_id=manifest, execution_attempt=attempt).first()
        if not row or not row.graph_plan:
            raise BatchConflict('清单不存在')
        _check_manifest(row.document, project, row)
        plan, doc = json.loads(row.graph_plan), json.loads(row.document)
        if (plan.get('protocol') != 1 or lang not in map(language_key, doc['plan'])
                or digest != plan['digest'] or list(digest.catalog) != plan['paths']
                or encode(digest.catalog) != encode(plan['catalog'])):
            raise BatchConflict('分片不属于计划')
        prior = plan['parts'].get(lang)
        for candidate in (prior, ref):
            if candidate and candidate.get('parent'):
                _parents(project, lang, candidate)
        if prior:
            if prior['dependency'] != dependency:
                raise BatchConflict('分片内容已变化')
        elif row.receipt:
            raise BatchConflict('回执已固定')
        return row, plan, prior

    def replay(plan, prior):
        # 引用中的 payload 属于原始存储，只有本次投影可以跨来源比较。
        stored = read_part(prior, lang)
        expected = plan.get('submissions', {}).get(lang)
        if expected != payload:
            # 旧计划或不同共享布局都按实际原件的当前目录投影比较。
            stored['input_catalog'] = digest.catalog
            _check_values(stored, graph)

    def register(row, plan, part):
        plan.setdefault('submissions', {})[lang] = payload
        plan['parts'][lang] = part
        row.graph_plan = encode(plan)
        row.save(update_fields=['graph_plan'])

    if ref is None:
        _, initial, prior = checked()
        if prior:
            replay(initial, prior)
            return
    # 同一清单共享一个计划字段。用文件排他锁跨进程串行认领，进程退出自动释放。
    # 先取文件锁再复核，图写入期间不持有数据库事务。
    root = Path(workspace.WORKSPACE_ROOT)
    guard = root/'locks'/manifest
    guard.parent.mkdir(parents=True, exist_ok=True)
    with guard.open('ab') as stream:
        if not locks.lock(stream, locks.LOCK_EX):
            raise BatchConflict('无法认领图分片')
        if ref is not None:
            # 只登记已核验的引用，不写私有图。重放读回在事务外完成。
            with transaction.atomic():
                row, plan, prior = checked(lock=True)
                if not prior:
                    register(row, plan, ref)
                    return
            replay(plan, prior)
            return
        _, plan, prior = checked()
        if plan['publication'] != initial['publication']:
            raise BatchConflict('发布计划已替换')
        if prior:
            replay(plan, prior)
            return
        ref = _private_part(root, owner, lang, graph, dependency, payload)
        with transaction.atomic():
            row, final, prior = checked(lock=True)
            if final != plan:
                raise BatchConflict('发布计划已改变')
            register(row, final, ref)


class PreparedPublication(NamedTuple):
    manifest: TaskInputManifest
    plan: dict
    path: str
    digest: str
    stamps: dict
    groups: list
    projection: dict
    sources: dict


def project_chains(row, graphs, maps, doc):
    """只投影本次有编号的步骤，事务内再核对原始载荷。"""
    from tools.input_manifest import alias_index
    from web.index.models import TaskResultStage
    aliases = alias_index(doc)
    parts = {graph_batch_key(x): language_key(x) for x in doc['plan']}
    projection = {}
    stages = TaskResultStage.objects.filter(task_id=row.task_id, execution_attempt=row.execution_attempt,
                                           batch__producer='ordinary').select_related('batch')
    for stage in stages:
        lang = parts.get(stage.batch.batch_key)
        mapped = []
        for node in json.loads(stage.chain_json or '[]'):
            local = node.get('vid')
            if local is None:
                mapped.append(None)
                continue
            if lang not in maps or type(local) is not int or not 0 <= local < len(maps[lang]):
                raise BatchConflict('关联顶点不属于分片')
            graph = graphs[lang]
            path = graph['file_nodes'].get(local) or graph.vs[local].attributes().get('file_path')
            if not aliases.get(path) or aliases.get(path) != aliases.get(node.get('file_path')):
                raise BatchConflict('关联文件与分片不符')
            mapped.append(maps[lang][local])
        if mapped:
            projection[stage.pk] = (stage.chain_json, lang, mapped)
    return projection


def scope_members(doc, files):
    """按冻结清单定位回执，不允许同一实体通过两个名字重复声明。"""
    from tools.input_manifest import alias_index
    aliases = alias_index(doc)
    declared = {}
    for path, item in files.items():
        key = aliases.get(path)
        if not key:
            raise BatchConflict('分片文件不在清单或名称不唯一')
        entry = doc['files'][key]
        physical = entry['physical']
        if physical in declared or (item['status'] == 'success' and item.get('digest') != entry['version']):
            raise BatchConflict('分片文件重复或版本不符')
        declared[physical] = {'reason': None, **item}
    return declared


def _file_stamp(name, *, optional=False):
    try:
        stat = Path(name).stat()
    except FileNotFoundError as exc:
        if optional:
            return None
        raise BatchConflict('封存文件缺失') from exc
    except OSError as exc:
        raise BatchConflict('封存文件不可核实') from exc
    return stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns


def _check_stamps(stamps):
    for name, expected in stamps.items():
        if _file_stamp(name, optional=expected is None) != expected:
            raise BatchConflict('封存文件发生变化')


def prepare(pk, attempt):
    row = TaskInputManifest.objects.filter(task_id=pk, execution_attempt=attempt, graph_plan__isnull=False).first()
    if not row or not ScanTask.objects.filter(pk=pk, execution_attempt=attempt, is_finished=2).exists():
        return None
    if not row.receipt:
        raise BatchConflict('缺执行回执')
    doc, plan = json.loads(row.document), json.loads(row.graph_plan)
    plan.pop('submissions', None)
    top = json.loads(row.receipt)['receipt']['result']['coverage']
    names = [p['language'] for p in top['shards']]
    if sorted(names) != doc['plan'] or not top['execution_complete'] or doc['rejected']:
        raise BatchConflict('分片计划不完整')
    graphs = {}
    stamps = {}
    sources = {}
    unsigned = dict(doc)
    unsigned.pop('manifest_id')
    if (fingerprint('manifest',unsigned) != row.manifest_id or doc['attempt'] != attempt
            or doc['task'] != pk or plan.get('protocol') != 1 or doc['plan_digest'] != row.plan_digest):
        raise BatchConflict('清单或执行身份不符')
    plan.update(manifest=row.manifest_id, states={}, task=pk, attempt=attempt, plan_digest=row.plan_digest)
    for part in top['shards']:
        lang = language_key(part['language'])
        cov = part['coverage']
        if part['language'] == 'java':
            from tools.receipt_evidence import archive_errors
            if archive_errors(doc, part['coverage'].get('archives', {})):
                raise BatchConflict('归档凭据不符')
        state, failures, issues = assess_shard(cov, part['scope_files'], part['declarations'], managed=True, language=lang)
        if state not in ('complete', 'partial') or part['coverage_state'] != state:
            raise BatchConflict(str(failures + issues))
        if cov.get('graph_required') is False and cov.get('analysis_state') == 'not_required':
            plan['states'][lang] = 'not_required'
            plan['parts'].pop(lang, None)
            continue
        if lang not in plan['parts']:
            raise BatchConflict('缺必要分片')
        from core.graph.graph_pipeline import InputDigest
        ref = plan['parts'][lang]
        catalog = {name: plan['catalog'][name] for name in plan['paths']}
        if ref['dependency'] != InputDigest(plan['digest'], catalog).dependency(lang):
            raise BatchConflict('封存依赖变化')
        if ref.get('parent'):
            for source in _parents(doc['project'], lang, ref):
                sources[source.pk] = source
        elif ref.get('source_task') != pk or ref.get('source_manifest') != row.manifest_id:
            raise BatchConflict('私有来源归属不符')
        io = AstGraphIO(ref['path'])
        original = {io.graph_path: _file_stamp(io.graph_path),
                    io.meta_path: _file_stamp(io.meta_path), io.index_path: None}
        _check_stamps(original)
        graph = graphs[lang] = read_part(ref, lang)
        _check_stamps(original)
        stamps.update(original)
        graph['input_catalog'] = plan['catalog']
        ref.update(statistics={k:v for k,v in graph['scope_evidence'].items() if k!='files'},
                   versions=graph['build_versions'] if 'build_versions' in graph.attributes() else {},
                   parsers=graph['parser_identity'] if 'parser_identity' in graph.attributes() else {})
        if lang == 'java' and cov.get('archives', {}) != (
                graph['archives'] if 'archives' in graph.attributes() else {}):
            raise BatchConflict('图与归档交付不符')
        facts = graph['scope_evidence']
        declared = scope_members(doc, part['scope_files'])
        versions = {entry['physical']:entry['version'] for entry in doc['files'].values()}
        if any(path not in versions or (entry['status']=='success' and entry['digest'] != versions[path])
               for path, entry in facts['files'].items()):
            raise BatchConflict('实际来源版本不符')
        if facts['files'] != declared:
            raise BatchConflict('分片明细不符')
        plan['states'][lang] = cov['scope']['state']
    root = Path(workspace.WORKSPACE_ROOT)/'sealed'
    root.mkdir(parents=True, exist_ok=True)
    graph = None
    maps = {}
    if graphs:
        if len(graphs) == 1:
            lang, graph = next(iter(graphs.items()))
            maps[lang] = range(graph.vcount())
        else:
            graph = AstGraphIO.merge(graphs, doc, maps)
        graph['input_catalog'] = plan['catalog']
        graph['directory_files'] = len(doc['files'])
        plan['size'] = dict(node_count=graph.vcount(), edge_count=graph.ecount())
    projection = project_chains(row, graphs, maps, doc)
    slot = fingerprint('seal', [pk, attempt, row.manifest_id, plan['publication']])
    path = root/slot
    file = path/'publication.json'
    guards = root.parent/'seal-guards'
    guards.mkdir(exist_ok=True)
    claim, done = guards/(slot+'.claim'), guards/(slot+'.done')
    signature = fingerprint('seal-input', [row.document, row.graph_plan, row.receipt, plan])
    with (guards/(slot+'.lock')).open('ab') as stream:
        if not locks.lock(stream, locks.LOCK_EX):
            raise BatchConflict('封存认领失败')
        if not ScanTask.objects.filter(pk=pk, execution_attempt=attempt, is_finished=2).exists():
            return None
        if (not ScanTask.objects.filter(pk=pk, current_publication_id=plan['previous']).exists()
                or TaskPublication.objects.filter(pk=plan['publication']).exists()
                or not TaskInputManifest.objects.filter(pk=row.pk, graph_plan=row.graph_plan,
                    receipt=row.receipt, document=row.document, execution_attempt=attempt).exists()):
            raise BatchConflict('封存计划已改变')
        if not claim.exists() and not path.exists() and not done.exists():
            claim.write_text(signature, encoding='ascii')
        if not claim.exists() or claim.read_text('ascii') != signature:
            raise BatchConflict('封存输入冲突')
        if done.exists() and not file.is_file():
            raise BatchConflict('封存索引缺失')
        path.mkdir(exist_ok=True)
        io = AstGraphIO(str(path))
        if done.exists() and graph is not None and not all(
                Path(name).is_file() for name in (io.graph_path, io.meta_path)):
            raise BatchConflict('封存整图缺件')
        if Path(io.index_path).exists():
            raise BatchConflict('封存目录冲突')
        if graph is not None:
            from core.graph.graph_pipeline import graph_build_issue
            if not done.exists() and not Path(io.meta_path).exists():
                io.save(graph)
            if not done.exists():
                stored = io.load()
                if stored is None or graph_build_issue(stored):
                    raise BatchConflict('整图回读失败')
                _check_values(stored, graph)
            plan['graph'] = checksum(io.graph_path)
            plan['meta'] = checksum(io.meta_path)
        elif Path(io.graph_path).exists() or Path(io.meta_path).exists():
            raise BatchConflict('无需图的封存目录含图')
        expected = encode(plan)
        if not done.exists():
            file.write_text(expected, encoding='utf8')
            done.write_text(fingerprint('sealed', [signature, checksum(file)]), encoding='ascii')
        if (file.read_bytes() != expected.encode('utf8')
                or done.read_text('ascii') != fingerprint('sealed', [signature, checksum(file)])):
            raise BatchConflict('封存完成凭据不符')
    stamps.update({str(p): _file_stamp(p) for p in (*path.iterdir(), claim, done)})
    stamps[io.index_path] = None
    return PreparedPublication(row, plan, str(path), checksum(file), stamps, [], projection, sources)


def commit(task, attempt, prepared):
    from web.input_evidence import staged_task
    if not prepared:
        if task.current_publication_id:
            raise BatchConflict('已发布任务不能退回旧协议')
        if attempt and TaskInputManifest.objects.filter(task_id=task.pk, execution_attempt=attempt,
                                                        graph_plan__isnull=False).exists():
            raise BatchConflict('发布未封存')
        return
    row, plan, path, digest, stamps, groups, projection, sources = prepared
    marker = TaskWriteBatch.objects.get(task_id=task.pk, execution_attempt=attempt, producer='start', batch_key='all')
    if (not TaskInputManifest.objects.select_for_update().filter(
            pk=row.pk, execution_attempt=attempt, graph_plan=row.graph_plan, receipt=row.receipt,
            document=row.document, manifest_id=row.manifest_id, plan_digest=row.plan_digest).exists()
            or sorted(graph_batch_key(x) for x in json.loads(row.document)['plan']) != json.loads(marker.shard_manifest)):
        raise BatchConflict('封存后计划变化')
    data = staged_task(task.pk)
    errors = audit(data)
    if errors:
        raise BatchConflict(str(errors))
    from django.core.serializers.json import DjangoJSONEncoder
    from web.index.models import ScanResultTask
    from web.task_results import analysis_fields
    data['publication_id'] = plan['publication']
    by_id = {}
    for item in data['rows']:
        by_id.setdefault(item['id'], set()).add(item['result_type'])
    details = list(ScanResultTask.objects.filter(pk__in=by_id).order_by('id').values())
    for detail in details:
        detail.update(analysis_fields(detail['result_type'], sorted(by_id[detail['id']])))
        detail.update(scan_task_id=task.pk, publication_id=plan['publication'])
    data["chain_protocol"] = 1
    data["delivery_protocol"] = 1
    chains = []
    proof = {(p['producer'], p['batch_key'], p['ordinal']): p for p in data['proof']}
    for stage, written in groups:
        batch = stage.batch
        origin = proof.pop((batch.producer, batch.batch_key, stage.ordinal), None)
        if (stage.task_id != task.pk or stage.execution_attempt != attempt
                or batch.task_id != task.pk or batch.execution_attempt != attempt
                or not origin or origin['result_id'] != stage.published_result_id):
            raise BatchConflict('关联暂存归属不符')
        payload, lang, mapped = projection.pop(stage.pk, (None, None, []))
        if payload != stage.chain_json or len(mapped) != len(written) or lang != language_key(origin['language']):
            raise BatchConflict('封存关联发生变化')
        for step, node in enumerate(written):
            if node.vul_result != stage.published_result_id or node.step_order != step:
                raise BatchConflict('关联步骤不符')
            item = {f.attname: f.value_from_object(node) for f in node._meta.concrete_fields}
            item.update(shard=lang, local_vid=node.vid, vid=mapped[step],
                        stage_id=stage.pk, batch_id=batch.pk, batch_key=batch.batch_key,
                        execution_attempt=attempt, ordinal=stage.ordinal)
            chains.append(item)
    if projection:
        raise BatchConflict('关联未发布')
    data['details'], data['chains'] = json.loads(json.dumps([details, chains], cls=DjangoJSONEncoder))
    body = encode(data)
    version = TaskPublication.objects.create(publication_id=plan['publication'], task_id=task.pk,
        execution_attempt=attempt, manifest_id=row.manifest_id, plan_digest=row.plan_digest,
        directory=path, index_digest=digest, evidence=body, evidence_digest=fingerprint('publication', data))
    from web.index.models import PublicationMembers
    fields = dict(publication_id=version.pk, task_id=task.pk, project_id=task.project_id,
                  evidence_digest=version.evidence_digest, members=sorted({item['id'] for item in details}))
    PublicationMembers.objects.create(**fields, checksum=PublicationMembers(**fields).signature())
    if data['export']['requested']:
        from web.index.models import PublicationDelivery
        if task.export_attempt != attempt or not task.export_target_key:
            raise BatchConflict('导出不属于当前执行')
        PublicationDelivery.objects.create(publication=version, target_key=task.export_target_key,
            path=task.export_path, digest=task.export_digest, status='pending')
    # 事务外已核实原件及封存件，此处只比较属性与应缺失的索引。
    if json.loads(row.document)['project'] != task.project_id:
        raise BatchConflict('发布项目变化')
    for source in sources.values():
        if not _sources(task.project_id).filter(
                pk=source.pk, task_id=source.task_id, execution_attempt=source.execution_attempt,
                manifest_id=source.manifest_id, index_digest=source.index_digest,
                source_doc=source.source_doc).exists():
            raise BatchConflict('提交时来源归属改变')
    _check_stamps(stamps)
    if not ScanTask.objects.filter(pk=task.pk, current_publication_id=plan['previous'],
                                   settled_execution_attempt=attempt).update(current_publication_id=version.pk):
        raise BatchConflict('当前版本已变更')
    transaction.on_commit(lambda: register_index(version), robust=True)


def register_index(version):
    import sqlite3
    # 仅登记候选，不覆盖旧 scans，不参与当前版本选择。
    Path(workspace.WORKSPACE_ROOT).mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(workspace.get_workspace_db()) as db:
        db.execute('CREATE TABLE IF NOT EXISTS published_graphs (publication TEXT PRIMARY KEY, task INTEGER, digest TEXT)')
        db.execute('INSERT OR IGNORE INTO published_graphs VALUES (?,?,?)',
                   (version.pk, version.task_id, version.index_digest))
    db.close()


def publication_body(version):
    data = json.loads(version.evidence)
    if (fingerprint('publication', data) != version.evidence_digest
            or data['publication_id'] != version.pk or data['id'] != version.task_id
            or data['attempt'] != version.execution_attempt or data['manifest']['manifest_id'] != version.manifest_id):
        raise BatchConflict('发布明细损坏')
    return data


def snapshot(version):
    data = publication_body(version)
    if data.get('chain_protocol') != 1:
        for item in data['chains']:
            item['local_vid'], item['vid'] = item.get('vid'), None
    from web.index.models import PublicationDelivery
    export = data['export']
    delivery = PublicationDelivery.objects.filter(publication=version).first() if export['requested'] else None
    if delivery:
        if (delivery.digest != export['file_sha256'] or delivery.path != export['path']
                or version.execution_attempt != export['attempt'] or version.task_id != export['task_id']):
            raise BatchConflict('交付凭据不符')
        export.update(delivery_status=delivery.status, target_key=delivery.target_key,
                      delivered_at=delivery.delivered_at.isoformat() if delivery.delivered_at else None,
                      status=delivery.status)
        if delivery.superseded:
            export['status'] = 'superseded'
        elif delivery.status == 'delivered':
            try:
                if checksum(delivery.path) != delivery.digest:
                    export['status'] = 'mismatch'
            except OSError:
                export['status'] = 'missing'
    elif data.get('delivery_protocol') != 1:
        legacy_delivery(version, export)
    data['evidence_digest'] = seal(data)
    return data


def legacy_delivery(version, export):
    task = ScanTask.objects.get(pk=version.task_id)
    if (task.export_attempt == version.execution_attempt and task.export_digest == export['file_sha256']
            and task.export_path == export['path']):
        export.update(status=task.export_status, file_sha256=task.export_digest, path=task.export_path)
        if task.export_delivered_at and ScanTask.objects.filter(
                export_target_key=task.export_target_key, export_status='delivered',
                export_delivered_at__gte=task.export_delivered_at).exclude(pk=task.pk).exists():
            export['status'] = 'superseded'


def verified_graph(version):
    """目录和会话在给定的正式版本上核对同一组文件。"""
    plan = index(version)
    if plan.get('graph'):
        io = AstGraphIO(version.directory)
        if (checksum(io.graph_path) != plan['graph'] or checksum(io.meta_path) != plan['meta']
                or Path(io.index_path).exists()):
            raise BatchConflict('当前图损坏')
    elif plan['parts']:
        raise BatchConflict('缺少整图声明')
    return plan


def resolve(pk):
    """有受管记录时只能读取业务库指向的整版。独立解释器允许无任务表。"""
    from django.db import connection
    from core.graph.sqlite_index import ScanRecord
    if TaskPublication._meta.db_table in connection.introspection.table_names():
        version = current(pk)
        if version:
            plan = verified_graph(version)
            if not plan.get('graph'):
                raise BatchConflict('本次未要求图')
            return version.directory, version.pk, ','.join(sorted(plan['parts']))
        from web.index.models import ArchivedPublication
        if ArchivedPublication._meta.db_table in connection.introspection.table_names():
            task = ScanTask.objects.filter(pk=pk).first()
            from core.archive_graph import history, restored_plan, states
            saved = history(task) if task else None
            if saved:
                data = saved['snapshot']
                if all(v == 'not_required' for v in states(data).values()):
                    raise BatchConflict('本次未要求图')
                path = workspace.get_scan_dir(pk)
                plan = restored_plan(path, data, saved['files'])
                return path, data['publication_id'], ','.join(sorted(plan['parts']))
        if TaskInputManifest.objects.filter(task_id=pk, graph_plan__isnull=False).exists():
            raise BatchConflict('尚无已提交版本')
    path = workspace.get_scan_dir(pk)
    io = AstGraphIO(path)
    if not io.exists():
        raise FileNotFoundError(f'Graph not found for scan {pk}')
    info = ScanRecord(workspace.get_workspace_db()).get_by_id(pk)
    return path, io.generation(), info['language'] if info else 'php'
