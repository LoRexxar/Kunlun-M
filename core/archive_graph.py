"""受管归档只读校验。只认包内整图，不访问来源机器上的分片。"""
import gzip
import hashlib
import io
import json
import pickle
from pathlib import Path

from tools.input_manifest import fingerprint, language_key
from tools.receipt_evidence import seal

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
    expected = states(data)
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
                and rec['applicable_files'] == scope['candidate'], '分片覆盖或版本')
    require(graph['applicable_files'] == sum(r['applicable_files'] for r in shards.values()), '适用数')
    if len(parts) > 1:
        totals = {k:sum(part['statistics'][k] for part in parts.values())
                  for k in ('candidate', 'selected', 'skipped', 'success', 'failed', 'directory')}
        totals['files'] = {k:r['scope_evidence']['files'] for k,r in shards.items()}
        require(graph['scope_evidence'] == totals, '整图覆盖')
    for item in data['chains']:
        vid = item.get('vid')
        require(vid is None or (type(vid) is int and 0 <= vid < size['node_count']), '关联顶点')
    return plan


def inspect_archive(tar, meta, sections):
    tasks = {str(t['id']):t for t in sections['scantasks.json']}
    versions = sections.get('publications.json', {})
    require(isinstance(versions, dict) and versions.keys() <= tasks.keys(), '任务清单')
    members = {m.name for m in tar if m.isfile() and m.name.startswith('workspace/')}
    missing = set(meta.get('missing_graph_files') or [])
    for sid, task in tasks.items():
        prefix = 'workspace/' + sid + '/'
        names = {p[len(prefix):] for p in members if p.startswith(prefix)}
        items = [x for x in meta.get('workspace_files') or [] if str(x['scan_id']) == sid]
        declared = {x['path']:x for x in items}
        if sid not in versions:
            if 'publication.json' in names or 'publication.json' in declared:
                missing.add(prefix+'db/publications.json')
            continue
        data = versions[sid]
        validate_snapshot(data, task['id'], meta['project_id'])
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
