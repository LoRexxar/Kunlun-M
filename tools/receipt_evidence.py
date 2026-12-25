"""只校验交付事实，不需要 Django、数据库或项目原文。"""
import csv
import hashlib
import io
import json
from collections import Counter
from pathlib import Path

if __package__:
    from .input_manifest import alias_index, applicable, language_key, fingerprint, location, file_key
else:
    from input_manifest import alias_index, applicable, language_key, fingerprint, location, file_key


HEADER = ('target', 'analysis', 'chain', 'code_content', 'commit_author', 'file_path',
          'id', 'indirect_map', 'is_unconfirm', 'language', 'line_number', 'location',
          'relative_file', 'rule_name', 'severity')


def signals(**layers):
    """执行拒绝与覆盖冲突分开，保留最初声明的字段路径。"""
    failed, conflicts = [], []
    for level, data in layers.items():
        for field in ('error', 'timeout', 'timed_out', 'cancelled'):
            if data.get(field):
                failed.append(level+'.'+field)
        if data.get('status', 'success') != 'success':
            failed.append(level+'.status')
        if data.get('execution_complete', True) is not True:
            failed.append(level+'.execution_complete')
        state = data.get('analysis_state')
        scope = data.get('scope')
        empty = (type(data.get('applicable_files')) is int and data['applicable_files'] == 0
                 and (not isinstance(scope, dict) or scope.get('selected') == 0))
        optional = state == 'not_required' and data.get('graph_required') is False
        if state in ('failed', 'timeout', 'cancelled'):
            failed.append(level+'.analysis_state')
        elif ('analysis_state' in data and state != 'finished' and not optional
              and not (state == 'skipped' and empty)):
            conflicts.append(level+'.analysis_state')
        for field in ('pb_budget_tripped', 'analysis_warnings'):
            if data.get(field):
                conflicts.append(level+'.'+field)
        if not optional or data.get('complete') is False:
            for field in ('graph_issue', 'incomplete_files', 'php_incomplete_files'):
                if data.get(field):
                    conflicts.append(level+'.'+field)
            if data.get('edges_complete') is False:
                conflicts.append(level+'.edges_complete')
    return failed, conflicts


def faults(**layers):
    failed, conflicts = signals(**layers)
    return failed + conflicts


def scope_errors(scope, files):
    if not isinstance(scope, dict) or not isinstance(files, dict):
        return ['scope_files']
    if not all(isinstance(v, dict) and v.get('status') in ('success', 'skipped', 'failed')
               for v in files.values()):
        return ['file_status']
    counts = Counter(v['status'] for v in files.values())
    counts.update(candidate=len(files), selected=len(files)-counts['skipped'])
    errors = [k for k in ('candidate', 'selected', 'success', 'skipped', 'failed')
              if type(scope.get(k)) is not int or scope[k] != counts[k]]
    state = ('failed' if counts['failed'] else 'empty' if not files else
             'skipped' if not counts['selected'] else 'partial' if counts['skipped'] else 'full')
    if scope.get('state') != state:
        errors.append('scope_state')
    if counts['failed']:
        errors.append('failed_file')
    return errors


def shard_errors(language, result, rows):
    if not isinstance(language, str) or not language.strip():
        return ['shard.language']
    producer = language_key(language)
    errors = []
    for path, obj in [('result', result), *[(f'rows[{i}]', r) for i, r in enumerate(rows)]]:
        declared = obj.get('language', language)
        if not isinstance(declared, str) or language_key(declared) != producer:
            errors.append(path+'.language')
    return errors


def origins(result):
    for part in result['coverage']['shards']:
        for ordinal, digest in enumerate(part['raw_digests']):
            yield part['language'], ordinal, digest


def audit(task):
    result = task.get('result')
    if not isinstance(result, dict):
        return ['result']
    top = result.get('coverage')
    if not isinstance(top, dict) or not isinstance(top.get('shards'), list):
        return ['shards']
    errors = faults(task=task, result=result, coverage=top)
    raw = result.get('vulnerabilities')
    if not isinstance(raw, list) or any(not isinstance(r, dict) for r in raw):
        return ['raw_rows']
    names, merged = [], []
    partial = False
    for part in top['shards']:
        if not isinstance(part, dict) or not isinstance(part.get('coverage'), dict):
            return ['shard']
        cov = part['coverage']
        lang = part.get('language')
        names.append(lang)
        errors.extend(faults(shard=part, coverage=cov))
        scope = cov.get('scope')
        errors.extend(scope_errors(scope, part.get('scope_files')))
        limited = isinstance(scope, dict) and scope.get('state') in ('partial', 'skipped')
        partial |= limited
        if (part.get('complete') is not True or cov.get('complete') is not (not limited)
                or part.get('coverage_state') != ('partial' if limited else 'complete')
                or part.get('code') != 1001 or (limited and cov.get('execution_complete') is not True)):
            errors.append('shard_state')
        rows = part.get('raw_digests')
        if (type(part.get('count')) is not int or not isinstance(rows, list)
                or len(rows) != part['count'] or not all(isinstance(x, str) for x in rows)):
            errors.append('count')
        else:
            start = len(merged)
            merged.extend(rows)
            declared = {'language': part.get('declared_language', lang)}
            errors.extend(shard_errors(lang, declared, raw[start:len(merged)]))
    if len(merged) == len(raw) and not errors:
        for (lang, ordinal, digest), ref in zip(origins(result), task['proof'], strict=True):
            if (lang, ordinal, digest) != (ref['language'], ref['ordinal'], ref['raw_digest']):
                errors.append('shard_origin')
    if merged != [fingerprint('raw', r) for r in raw]:
        errors.append('raw_order')
    if (not names or not all(isinstance(n, str) and n for n in names)
            or len(names) != len(set(names)) or result.get('language') != ','.join(names)
            or sorted(names) != task.get('expected_shards')):
        errors.append('plan')
    if (task.get('code') != 1001 or task.get('status') != 'success'
            or top.get('execution_complete') is not True or top.get('complete') is not (not partial)
            or top.get('coverage_state') != ('partial' if partial else 'complete')
            or len(names) == 1 and top.get('scope') != top['shards'][0]['coverage'].get('scope')):
        errors.append('aggregate_state')
    return errors


def comparable(row, manifest, index):
    """对外位置保持原值，比较副本只用项目内路径。"""
    if row['scan_project_id'] != manifest['project'] or row.get('truncated'):
        raise ValueError('project_or_display')
    key, line = location(index, row['vulfile_path'])
    if row.get('file_id', key) != key or language_key(row['language']) not in {language_key(n) for n in manifest['plan']}:
        raise ValueError('file_id')
    lang = next(n for n in manifest['plan'] if language_key(n) == language_key(row['language']))
    return dict(row, language=lang, file_id=key, vulfile_path=f"{lang}/{key}:{line}")


def delivery(task):
    """复核封存清单、实际 CSV、暂存原序号到库行的映射。"""
    doc, proof, export = task['manifest'], task['proof'], task['export']
    if (doc['protocol'] != 1 or doc['task'] != task['id'] or not doc['attempt']
            or task['attempt'] != doc['attempt']
            or task.get('execution_attempt', task['attempt']) != task['attempt'] or export['attempt'] != doc['attempt']
            or export['task_id'] != task['id'] or export['status'] != 'delivered'
            or doc['rejected']
            or doc['plan_digest'] != fingerprint('plan', doc['plan'])
            or doc['manifest_id'] != fingerprint('manifest', {k:v for k,v in doc.items() if k != 'manifest_id'})):
        raise ValueError('execution_manifest')
    index = alias_index(doc)
    if task['evidence_digest'] != seal(task):
        raise ValueError('delivery_binding')
    path = Path(export['path'])
    if not path.is_file():
        raise ValueError('missing_csv')
    content = path.read_bytes()
    if hashlib.sha256(content).hexdigest() != export['file_sha256']:
        raise ValueError('csv_hash')
    stream = csv.reader(io.StringIO(content.decode('utf-8-sig'), newline=''), strict=True)
    if tuple(next(stream, [])) != HEADER:
        raise ValueError('csv_header')
    actual = list(stream)
    raw = task['result']['vulnerabilities']
    if not (len(actual) == len(raw) == len(proof) == len(task['rows']) == export['raw_rows']):
        raise ValueError('delivery_count')
    pairs = {}
    ordinals = Counter()
    offsets = set()
    for obj, row, ref in zip(raw, task['rows'], proof):
        lang = ref['language']
        pos = ref['csv_index']
        if (type(ref['ordinal']) is not int or ref['ordinal'] < 0
                or type(ref['result_id']) is not int or type(pos) is not int or not 0 <= pos < len(actual) or pos in offsets
                or ref['ordinal'] != ordinals[lang] or language_key(obj['language']) != language_key(lang)
                or ref['producer'] != 'ordinary'
                or ref['batch_key'] != 'graph:' + json.dumps([lang.casefold()], ensure_ascii=False)
                or ref['result_id'] != row['id'] or row['scan_task_id'] != task['id']
                or ref['raw_digest'] != fingerprint('raw', obj)
                or ref['csv_digest'] != fingerprint('csv', actual[pos])):
            raise ValueError('row_mapping')
        offsets.add(pos)
        ordinals[lang] += 1
        key, line = location(index, row['vulfile_path'])
        fields = dict(zip(HEADER, actual[pos], strict=True))
        if (fields['analysis'] != str(obj.get('analysis') or '') or index.get(obj['file_path']) != key or obj['line_number'] != line
                or str(obj['id']) != row['cvi_id'] or obj['code_content'] != row['source_code']
                or language_key(row['language']) != language_key(lang) or row['version'] != doc['files'][key]['version']
                or not row['version'] or doc['files'][key]['reason']
                or any(fields[k] != str(obj[k]) for k in ('id','file_path','line_number','language','code_content'))):
            raise ValueError('row_identity')
        signature = fingerprint('identity', [key, line, row['source_code'], lang, row['cvi_id'], row.get('occurrence')])
        if ref['disposition'] != ('same_identity' if signature in pairs else 'original'):
            raise ValueError('deduplication')
        if pairs.setdefault(signature, row['id']) != row['id']:
            raise ValueError('result_id')
    if len(set(pairs.values())) != len(pairs) or len(pairs) != export['in_db']:
        raise ValueError('identity_collision')
    return index


def seal(task):
    return fingerprint('delivery', [task['manifest']['manifest_id'], task['result'],
                                    task['rows'], task['export'], task['proof'], task['coverage']])



def position_errors(entry, attempt, manifest_id):
    expected = dict(execution_attempt=attempt, manifest_id=manifest_id)
    if 'attempt' in entry:
        expected['attempt'] = attempt
    return ['position.'+field for field, value in expected.items() if entry.get(field) != value]


def prepare(snapshot, tasks):
    """不改变导入的原件。只在同一项目、同一份清单有唯一路径证据时转换。"""
    from copy import deepcopy
    tasks = deepcopy(tasks)
    registered = {}
    for task in tasks:
        task['_level'] = '旧摘要'
        reasons = task['_problems'] = []
        task['_executed'] = False
        task['_scope'] = 'unknown'
        if 'manifest' not in task and 'proof' not in task:
            # 历史库行仍可作为正向证据，摘要不能替代本次交付。
            reasons.append('缺实际交付')
            continue
        try:
            doc = task['manifest']
            index = delivery(task)
            reasons.extend(audit(task))
            if task['expected_shards'] != doc['plan']:
                reasons.append('manifest_plan')
            task['_executed'] = not reasons
            task['_level'] = '实际交付'
            task['_scope'] = task['result']['coverage'].get('coverage_state', 'unknown')
            task['rows'] = [comparable(r, doc, index) for r in task['rows']]
            registered.setdefault(doc['project'], []).append((doc, index))
            accepted = []
            for entry in task['coverage']:
                if entry.get('processed') is not True or entry.get('scan_task_id') != task['id']:
                    continue
                conflicts = position_errors(entry, doc['attempt'], doc['manifest_id'])
                if conflicts:
                    reasons.extend(conflicts)
                    continue
                record = comparable(entry, doc, index)
                source = doc['files'][record['file_id']]
                if not source['reason'] and source['version'] and source['version'] == entry['version']:
                    accepted.append(record)
            task['coverage'] = accepted
            for part in task['result']['coverage']['shards']:
                mapped = {}
                for path, fact in part['scope_files'].items():
                    key = index.get(path)
                    if not key or key in mapped:
                        reasons.append('scope_alias')
                        continue
                    record = doc['files'][key]
                    if fact.get('status') == 'success' and (
                            not record['version'] or record['reason'] or record['version'] != fact.get('digest')):
                        reasons.append('scope_version')
                    mapped[key] = fact
                if mapped.keys() != applicable(doc, part['language']):
                    reasons.append('scope_members')
                part['scope_files'] = {part['language']+'/'+k:v for k,v in mapped.items()}
        except (ValueError, KeyError, IndexError, TypeError, AttributeError, OSError, csv.Error) as exc:
            reasons.append(str(exc) or '交付冲突')
            task.update(rows=[], coverage=[], export=None, result={})
            task['_level'] = '交付未证'
    result = []
    for row in snapshot:
        choices = {}
        for doc, index in registered.get(row.get('scan_project_id'), []):
            try:
                name = row['vulfile_path'].rpartition(':')[0]
                if name not in index and row.get('logical_path'):
                    key = file_key(doc['project'], row['logical_path'])
                    if key not in doc['files'] or row.get('file_id') != key:
                        continue
                    item = comparable(row, doc, {name:key})
                else:
                    item = comparable(row, doc, index)
            except (ValueError, KeyError, AttributeError):
                continue
            choices[item['file_id']] = item
        if len(choices) == 1:
            result.append(next(iter(choices.values())))
        elif len(choices) > 1 or row.get('truncated'):
            result.append(dict(row, source_code=None, sha256=None))
        else:
            result.append(row)
    return result, tasks
