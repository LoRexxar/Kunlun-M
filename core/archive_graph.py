"""受管归档只读校验。只认包内整图，不访问来源机器上的分片。"""
import gzip
import hashlib
import io
import json
import pickle
from pathlib import Path

from tools.input_manifest import alias_index, fingerprint, language_key
from tools.receipt_evidence import seal, scope_errors

FILES = {'publication.json', 'meta.json', 'graph.pkz'}


def require(condition, what):
    if not condition:
        raise ValueError('归档发布不一致 ' + what)


class _GraphReader(pickle.Unpickler):
    def find_class(self, module, name):
        require((module, name) == ('igraph', 'Graph'), '图类型')
        from igraph import Graph
        return Graph


def states(snapshot):
    return {language_key(s['language']): (s['coverage']['scope']['state']
            if s['coverage'].get('graph_required', True) else 'not_required')
            for s in snapshot['result']['coverage']['shards']}


def validate_snapshot(data, task, project):
    doc = data['manifest']
    require(data['id'] == doc['task'] == task and doc['project'] == project
            and data['attempt'] == doc['attempt'] and data['attempt'] and data['publication_id']
            and doc['manifest_id'] == fingerprint('manifest', {k:v for k,v in doc.items() if k != 'manifest_id'})
            and doc['plan_digest'] == fingerprint('plan', doc['plan'])
            and sorted(states(data)) == sorted(doc['plan'])
            and data['evidence_digest'] == seal(data), '任务、计划或执行')
    ids = {r['id'] for r in data['rows']}
    require(ids == {r['id'] for r in data['details']} == {r['result_id'] for r in data['proof']}
            and len(ids) == len(data['details']), '明细')
    for item in data['details']:
        require(item['publication_id'] == data['publication_id'] and item['scan_task_id'] == task
                and item['scan_project_id'] == project, '结果归属')
    for row in data['chains']:
        require(row['scan_task'] == task and row['execution_attempt'] == data['attempt']
                and row['vul_result'] in ids, '关联')


def check_graph(data, blobs):
    doc = data['manifest']
    plan = json.loads(blobs['publication.json'])
    from web.graph_publication import scope_members
    expected = states(data)
    receipts = {language_key(r['language']):r for r in data['result']['coverage']['shards']}
    parts = plan['parts']
    require(plan['protocol'] == 1 and plan['task'] == data['id']
            and plan['publication'] == data['publication_id'] and plan['attempt'] == data['attempt']
            and plan['manifest'] == doc['manifest_id'] and plan['plan_digest'] == doc['plan_digest']
            and plan['states'] == expected and set(parts) == {k for k,v in expected.items() if v != 'not_required'},
            '图版本或分片')
    raw = blobs['graph.pkz']
    meta = json.loads(blobs['meta.json'])
    require(plan['graph'] == hashlib.sha256(raw).hexdigest()
            and plan['meta'] == hashlib.sha256(blobs['meta.json']).hexdigest()
            and meta['file_size'] == len(raw) and meta['content_hash'] == hashlib.md5(raw).hexdigest(), '整图摘要')
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as stream:
        graph = _GraphReader(stream).load()
    size = dict(node_count=graph.vcount(), edge_count=graph.ecount())
    require(size == plan['size'] and all(meta[k] == v for k,v in size.items())
            and graph.is_directed() and graph['directory_files'] == len(doc['files'])
            and json.loads(json.dumps(graph['input_catalog'])) == plan['catalog'], '图规模或目录')
    attrs = {k:graph[k] for k in graph.attributes()}
    shards = attrs.get('shard_attributes', {next(iter(parts)):attrs})
    require(set(shards) == set(parts), '语种')
    for field, key in [('build_versions', 'versions'), ('parser_identity', 'parsers')]:
        require(attrs.get(field, {}) == {k:v for r in parts.values() for k,v in r[key].items()}, field)
    require(set(plan['catalog']) == {x['physical'] for x in doc['files'].values()}, '目录身份')
    versions = {x['physical']:x['version'] for x in doc['files'].values()}
    for lang, part in parts.items():
        rec = shards[lang]
        scope = rec['scope_evidence']
        for path, item in scope['files'].items():
            require(path in versions and (item['status'] != 'success' or versions[path] == item['digest']), '文件版本')
        require(rec.get('build_versions', {}) == part['versions']
                and rec.get('parser_identity', {}) == part['parsers']
                and {k:v for k,v in scope.items() if k != 'files'} == part['statistics']
                and not scope_errors(dict(scope, state=expected[lang]), scope['files'])
                and type(scope['directory']) is int and scope['directory'] >= 0
                and scope['files'] == scope_members(doc, receipts[lang]['scope_files'])
                and all(receipts[lang]['coverage']['scope'].get(k, v) == v
                        for k, v in part['statistics'].items())
                and rec['applicable_files'] == scope['selected']
                and all(item.get('reason') for item in scope['files'].values()
                        if item['status'] == 'skipped'), '分片覆盖或版本')
    require(graph['applicable_files'] == sum(r['applicable_files'] for r in shards.values()), '适用数')
    if len(parts) > 1:
        totals = {k:sum(part['statistics'][k] for part in parts.values())
                  for k in ('candidate', 'selected', 'skipped', 'success', 'failed', 'directory')}
        totals['files'] = {k:r['scope_evidence']['files'] for k,r in shards.items()}
        require(graph['scope_evidence'] == totals, '整图覆盖')
    aliases = alias_index(doc)
    for item in data['chains']:
        vid = item.get('vid')
        require(vid is None or (type(vid) is int and 0 <= vid < size['node_count']), '关联顶点')
        if vid is not None:
            path = graph['file_nodes'].get(vid) or graph.vs[vid].attributes().get('file_path')
            require(item['shard'] in parts and aliases.get(path)
                    and aliases[path] == aliases.get(item['file_path']), '关联文件')
    return plan


def publication_origin(data):
    return dict(project=data['manifest']['project'], task=data['id'],
                publication=data['publication_id'], snapshot=fingerprint('archive-snapshot', data))


def check_origins(task_id, origins):
    """缺口可以来自不同的包，但同一任务只承接一个可证明的发布。"""
    identities = {(r.get('project'), r.get('task'), r.get('publication'),
                   r.get('snapshot')) for r in origins}
    if len(identities) > 1:
        raise ValueError(f'归档任务 {task_id} 发布来源冲突，不能无损处理')


def check_import_sources(meta, sections, plans, missing):
    from web.index.models import ArchivedGraphGap
    from web.graph_publication import current, snapshot
    for decision, summary in plans:
        task = decision.get('local_task')
        if not task:
            continue
        sid = str(summary['old_task_id'])
        data = sections.get('publications.json', {}).get(sid)
        ref = references(meta, sid, data) if data else meta.get('publication_sources', {}).get(sid)
        origins = list(meta.get('graph_gaps', {}).get(sid, []))
        if ref:
            origins.append(dict(project=ref['project'], task=ref['task'],
                                publication=ref.get('publication'), snapshot=ref.get('digest')))
        if not origins:
            if f'workspace/{sid}/db/publications.json' not in missing:
                continue
            origins.append({})
        origins.extend(json.loads(r.origin) for r in ArchivedGraphGap.objects.filter(
            task_id=task.pk, project_id=task.project_id, repaired_by=''))
        saved = history(task)
        if saved:
            origins.append(publication_origin(saved['snapshot']))
        if task.current_publication_id:
            origins.append(publication_origin(snapshot(current(task.pk, task.current_publication_id))))
        check_origins(task.pk, origins)


def inspect_archive(tar, meta, sections):
    tasks = {str(t['id']):t for t in sections['scantasks.json']}
    versions = sections.get('publications.json', {})
    require(isinstance(versions, dict) and versions.keys() <= tasks.keys(), '任务清单')
    refs = meta.get('publication_sources', {})
    require(refs.keys() <= tasks.keys() and len(refs) == meta.get('publication_count', len(refs)),
            '发布来源范围')
    if 'publication_count' in meta:
        require(versions.keys() <= refs.keys(), '缺少发布来源')
    results = {r['id']:r for r in sections.get('results.json', [])}
    members = {m.name for m in tar if m.isfile() and m.name.startswith('workspace/')}
    missing = set(meta.get('missing_graph_files') or [])
    gaps = meta.get('graph_gaps', {})
    require(gaps.keys() <= tasks.keys(), '缺件任务')
    for sid, task in tasks.items():
        prefix = 'workspace/' + sid + '/'
        names = {p[len(prefix):] for p in members if p.startswith(prefix)}
        items = [x for x in meta.get('workspace_files') or [] if str(x['scan_id']) == sid]
        declared = {x['path']:x for x in items}
        if sid in gaps:
            require(not names and not items and sid not in versions and sid not in refs
                    and gaps[sid], '缺件任务混入实物')
            check_origins(sid, gaps[sid])
            for gap in gaps[sid]:
                require(gap['missing'] and gap['archive'] and gap['task'] and gap['project']
                        and set(gap['missing']) <= FILES | {'db/publications.json'}, '缺件成员')
                missing.update(prefix+leaf for leaf in gap['missing'])
            continue
        if sid in refs and sid not in versions:
            missing.add(prefix+'db/publications.json')
            continue
        if sid not in versions:
            if 'publication.json' in names or 'publication.json' in declared:
                missing.add(prefix+'db/publications.json')
            missing.update(prefix+leaf for leaf in declared.keys()-names)
            continue
        data = versions[sid]
        ref = references(meta, sid, data)
        validate_snapshot(data, ref['task'], ref['project'])
        mapping = ref['results']
        require(ref == source_map(data, task['id'], meta['project_id'], mapping)
                and set(mapping) == {str(d['id']) for d in data['details']}
                and len(set(mapping.values())) == len(mapping), '来源映射')
        if sid not in refs:
            require(data['id'] == task['id'] and data['manifest']['project'] == meta['project_id'], '原始来源')
        for detail in data['details']:
            local = results.get(mapping[str(detail['id'])])
            require(local and all(local[k] == detail[k] for k in ('cvi_id','language','source_code','vulfile_path')),
                    '结果内容')
        require(not task.get('settled_execution_attempt') or task['settled_execution_attempt'] == data['attempt'],
                '执行号')
        required = FILES if any(v != 'not_required' for v in states(data).values()) else set()
        require(len(items) == len(declared) and (names | declared.keys()) <= required, '图格式冲突')
        blobs = {}
        for leaf in required:
            item = declared.get(leaf)
            if leaf not in names or not item or not item.get('sha256') or item.get('size') is None:
                missing.add(prefix+leaf)
                continue
            blob = tar.extractfile(prefix+leaf).read()
            require(len(blob) == item['size'] and hashlib.sha256(blob).hexdigest() == item['sha256'], leaf)
            blobs[leaf] = blob
        if blobs.keys() == FILES:
            check_graph(data, blobs)
    return sorted(missing)


def restored_plan(directory, data, items):
    root = Path(directory)
    require({p.name for p in root.iterdir()} == FILES, '落盘目录')
    blobs = {leaf:(root/leaf).read_bytes() for leaf in FILES}
    for item in items:
        require(hashlib.sha256(blobs[item['path']]).hexdigest() == item['sha256'], '落盘摘要')
    return check_graph(data, blobs)

def source_map(data, task_id, project_id, results):
    return dict(task=data['id'], project=data['manifest']['project'], publication=data['publication_id'],
                target_task=task_id, target_project=project_id, results=results,
                digest=fingerprint('archive-snapshot', data))


def references(meta, sid, data):
    # 没有重映射表的第一版归档，源编号就是包内编号。
    original = {str(d['id']):d['id'] for d in data['details']}
    return meta.get('publication_sources', {}).get(sid, source_map(data, int(sid), meta['project_id'], original))


def record(meta, sections, scan_map, result_map, project, excluded, digest):
    from web.index.models import ArchivedPublication, ScanTask
    for sid, data in sections.get('publications.json', {}).items():
        if int(sid) in excluded:
            continue
        pk = scan_map[int(sid)]
        task = ScanTask.objects.get(pk=pk, project_id=project)
        require(not task.current_publication_id and not task.execution_attempt, '本地任务已有发布或正在执行')
        mapping = {k:result_map[v] for k,v in references(meta, sid, data)['results'].items()}
        payload = dict(snapshot=data, results=mapping,
                       files=[x for x in meta['workspace_files'] if str(x['scan_id']) == sid])
        raw = json.dumps(payload, ensure_ascii=False, sort_keys=True)
        row, created = ArchivedPublication.objects.get_or_create(task_id=pk, defaults=dict(
            project_id=project, source_id=data['publication_id'], archive_digest=digest, payload=raw,
            checksum=fingerprint('archived-publication', [pk, project, digest, raw])))
        if not created:
            prior = history(task)
            require(prior and prior['snapshot'] == data and prior['results'] == mapping, '既有归档冲突')


def history(task):
    from web.index.models import ArchivedPublication, ScanResultTask
    row = ArchivedPublication.objects.filter(task_id=task.pk).first()
    if not row:
        return None
    payload = archive_payload(task, row)
    ids = set(payload['results'].values())
    require(ScanResultTask.objects.filter(pk__in=ids, scan_project_id=task.project_id).count() == len(ids),
            '本地映射')
    return payload


def archive_payload(task, row):
    require(task.project_id == row.project_id and row.checksum == fingerprint(
        'archived-publication', [task.pk, task.project_id, row.archive_digest, row.payload]), '历史归属')
    payload = json.loads(row.payload)
    data = payload['snapshot']
    require(row.source_id == data['publication_id'], '历史版本')
    return payload


def projected(task, payload):
    """只转换详情读者使用的编号，不改变源快照或本机发布指针。"""
    from copy import deepcopy
    data = deepcopy(payload['snapshot'])
    mapping = payload['results']
    for item in data['details']:
        item.update(id=mapping[str(item['id'])], scan_task_id=task.pk, scan_project_id=task.project_id)
    for chain in data['chains']:
        chain.update(scan_task=task.pk, vul_result=mapping[str(chain['vul_result'])])
    return data


def retain_gaps(meta, sections, scan_map, project, missing, digest, conflicts):
    from web.index.models import ArchivedGraphGap, ArchivedPublication
    for old, pk in scan_map.items():
        if old in conflicts:
            continue
        sid = str(old)
        prefix = 'workspace/' + sid + '/'
        leaves = sorted({p[len(prefix):] for p in missing if p.startswith(prefix)})
        data = sections.get('publications.json', {}).get(sid)
        ref = meta.get('publication_sources', {}).get(sid)
        if data:
            ref = references(meta, sid, data)
        gaps = meta.get('graph_gaps', {}).get(sid)
        if not gaps and leaves and (ref or 'db/publications.json' in leaves):
            ref = ref or {}
            gaps = [dict(project=ref.get('project', meta['project_id']), task=ref.get('task', old),
                         publication=ref.get('publication'), snapshot=ref.get('digest'),
                         archive=digest, missing=leaves, reason='归档成员缺失')]
        if gaps:
            from web.index.models import ScanTask
            task = ScanTask.objects.get(pk=pk, project_id=project)
            saved = history(task)
            if saved or task.current_publication_id:
                if saved:
                    check_origins(pk, [*gaps, publication_origin(saved['snapshot'])])
                continue
            for gap in gaps:
                ArchivedGraphGap.objects.get_or_create(
                    task_id=pk, project_id=project, identity=fingerprint('graph-gap', gap),
                    defaults=dict(origin=json.dumps(gap, ensure_ascii=False, sort_keys=True)))
        elif data and ArchivedPublication.objects.filter(task_id=pk, project_id=project).exists():
            pending = ArchivedGraphGap.objects.filter(task_id=pk, project_id=project, repaired_by='')
            check_origins(pk, [publication_origin(data), *(json.loads(row.origin) for row in pending)])
            pending.update(repaired_by=digest)
