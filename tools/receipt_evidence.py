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
        file_only = (isinstance(scope, dict) and scope.get('file_only') is True
                     and data.get('graph') == 'nonempty' and data.get('edges_complete') is True
                     and data.get('applicable_files') == scope.get('selected') == scope.get('success'))
        optional = state == 'not_required' and data.get('graph_required') is False
        if state in ('failed', 'timeout', 'cancelled'):
            failed.append(level+'.analysis_state')
        elif ('analysis_state' in data and state != 'finished' and not optional
              and not (state == 'skipped' and (empty or file_only))):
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


SCOPE_COUNTS = ('candidate', 'selected', 'success', 'skipped', 'failed')


def scope_state(counts):
    return ('failed' if counts['failed'] else 'empty' if not counts['candidate'] else
            'skipped' if not counts['selected'] else 'partial' if counts['skipped'] else 'full')


def processing_scope(parts, plan=None):
    """只累计已通过逐片明细核对的处理单元。同一文件在不同语种各计一次。"""
    if not parts:
        return None
    totals = dict.fromkeys(SCOPE_COUNTS, 0)
    seen = set()
    for part in parts:
        language = part.get('language')
        if not isinstance(language, str) or not language.strip() or language_key(language) in seen:
            return None
        seen.add(language_key(language))
        scope = part['coverage'].get('scope')
        if (part.get('complete') is not True or part.get('coverage_state') not in ('complete', 'partial')
                or scope_errors(scope, part.get('scope_files'))):
            return None
        for key in SCOPE_COUNTS:
            totals[key] += scope[key]
    if plan is not None and sorted(part['language'] for part in parts) != plan:
        return None
    return dict(totals, state=scope_state(totals))


def scope_errors(scope, files):
    if not isinstance(scope, dict) or not isinstance(files, dict):
        return ['scope_files']
    if not all(isinstance(v, dict) and v.get('status') in ('success', 'skipped', 'failed')
               for v in files.values()):
        return ['file_status']
    counts = Counter(v['status'] for v in files.values())
    counts.update(candidate=len(files), selected=len(files)-counts['skipped'])
    errors = [k for k in SCOPE_COUNTS
              if type(scope.get(k)) is not int or scope[k] != counts[k]]
    if scope.get('state') != scope_state(counts):
        errors.append('scope_state')
    if counts['failed']:
        errors.append('failed_file')
    if any(item.get('diagnostics') or item.get('edge_failure') for item in files.values()):
        errors.append('file_quality')
    return errors


def declarations(**layers):
    """保留聚合后会被覆盖的原声明，不带入行或文件正文。"""
    fields = ('complete', 'coverage_state', 'applicable_files', 'incomplete_files',
              'execution_complete', 'status', 'timeout', 'timed_out', 'cancelled',
              'analysis_state', 'graph_required', 'edges_complete', 'graph_issue',
              'analysis_warnings', 'error', 'pb_budget_tripped', 'php_incomplete_files')
    return {name: {k: data[k] for k in fields if k in data} for name, data in layers.items()}


def declaration_errors(layers, scope, partial, *, aggregate_part=False):
    """原始声明表示覆盖。已汇总的分片 complete 单独表示执行。"""
    errors = []
    for level, data in layers.items():
        required = {'coverage_state': 'partial' if partial else 'complete',
                    'complete': True if aggregate_part else not partial}
        for key, expected in required.items():
            if key in data and (type(data[key]) is not type(expected) or data[key] != expected):
                errors.append(f'{level}.{key}={data[key]!r}')
        for key, count in [('applicable_files', 'selected'), ('incomplete_files', 'failed')]:
            value = data.get(key)
            if value is None:
                continue
            if (type(value) is not int or value < 0
                    or isinstance(scope, dict) and value != scope.get(count)):
                actual = scope.get(count) if isinstance(scope, dict) else None
                errors.append(f'{level}.{key}={value!r}，实计={actual!r}')
    return errors


def archive_binding(row, item):
    return fingerprint('class-entry', [row['version'], row['tool'], item['path'],
                       item['source_digest'], item['declaration'], item['digest']])


def archive_delivered(row):
    """只接受可从类条目逐一复核的完成、空包或受限覆盖。"""
    if not isinstance(row, dict) or not row.get('version') or row.get('errors') != []:
        return False
    entries, outputs = row.get('entries'), row.get('outputs')
    if not isinstance(entries, list) or not isinstance(outputs, list):
        return False
    if not entries:
        return not outputs and row.get('status') == 'empty' and row.get('reason') == 'no_classes'
    seen, classes, delivered, partial = set(), set(), set(), False
    for item in entries:
        if not isinstance(item, dict) or not isinstance(item.get('path'), str) or item['path'] in seen:
            return False
        seen.add(item['path'])
        if item.get('status') == 'skipped' and item.get('reason') == 'nested_archive':
            partial = True
        elif (item.get('status') == 'success' and isinstance(item.get('output'), str)
              and item.get('digest') and row.get('code') == 0 and row.get('tool')):
            name = item.get('declaration')
            if (not isinstance(name, str) or not name or name in classes
                    or not item.get('source_digest') or item.get('binding') != archive_binding(row, item)):
                return False
            if row.get('single'):
                if len(entries) != 1 or item['source_digest'] != row['version']:
                    return False
            elif item['path'].removeprefix('BOOT-INF/classes/') != name+'.class':
                return False
            classes.add(name)
            delivered.add(item['output'])
        else:
            return False
    return (row.get('status') == ('partial' if partial else 'success')
            and len(outputs) == len(delivered) and all(isinstance(x, str) for x in outputs)
            and set(outputs) == delivered)


def archive_errors(doc, archives):
    """以冻结的原件与派生清单为准，不能用源码计数替代归档交付。"""
    if not isinstance(archives, dict) or archives != doc.get('archives', {}):
        return ['archive_inventory']
    files = {r['physical']: r for r in doc['files'].values() if r.get('physical')}
    expected = {path for path in files if path.lower().endswith(('.jar','.class'))}
    if expected != set(archives):
        return ['archive_members']
    for path, row in archives.items():
        if not isinstance(row, dict) or row.get('version') != files[path]['version']:
            return ['archive_version']
        if row.get('status') != 'failed' and not archive_delivered(row):
            return ['archive_delivery']
        outputs = {name:r for name,r in files.items() if r.get('derived',{}).get('source') == path}
        if set(row['outputs']) != set(outputs):
            return ['archive_outputs']
        for entry in row['entries']:
            if entry['status'] != 'success':
                continue
            unit = outputs.get(entry['output'], {})
            if entry['digest'] != unit.get('version'):
                return ['archive_digest']
            if unit.get('derived', {}).get('classes', {}).get(entry['declaration']) != entry['binding']:
                return ['archive_binding']
    return []


def assess_shard(raw, files, declared, *, managed=False, language=None):
    """聚合与离线回读共用原始证据，仅对有逐文件依据的策略跳过承认部分覆盖。"""
    coverage = raw if isinstance(raw, dict) else {}
    layers = dict(declared, coverage=coverage)
    failed, conflicts = signals(**layers)
    scope = coverage.get('scope')
    limited = isinstance(scope, dict) and scope.get('state') in ('partial', 'skipped')
    archives = coverage.get('archives', {})
    if not isinstance(archives, dict) or not all(map(archive_delivered, archives.values())):
        failed.append('archive_incomplete')
    elif any(v['status']=='partial' for v in archives.values()):
        limited = True
    partial = limited and coverage.get('execution_complete') is True and coverage.get('complete') is False
    conflicts.extend(declaration_errors(layers, scope, partial))
    if managed or scope is not None or files is not None:
        conflicts.extend(scope_errors(scope, files))
        if language and language_key(language) in {
                'javascript', 'typescript', 'c', 'cpp', 'csharp', 'ruby', 'go', 'kotlin', 'lua', 'rust'}:
            for result in files.values() if isinstance(files, dict) else ():
                # 纯范围计数协议没有图声明。实际构图回执和有快照的文件须逐一证明解析质量。
                if not isinstance(result, dict) or ('graph' not in coverage and 'digest' not in result):
                    continue
                if result.get('status') == 'success' and (
                        result.get('language') != language_key(language) or result.get('diagnostics')
                        or not result.get('parser_version') or result['parser_version'] == 'unverified'):
                    failed.append('parser_unverified')
                    break
    if not isinstance(raw, dict):
        failed.append('coverage')
    if coverage.get('complete') is False and not partial:
        failed.append('coverage.complete=False')
    if failed:
        return 'incomplete', failed, conflicts
    if conflicts:
        return 'conflict', [], conflicts
    if 'complete' not in coverage:
        return 'unknown', [], ['coverage.complete 缺失']
    if partial:
        return 'partial', [], ['策略跳过']
    if limited:
        return 'conflict', [], ['scope_incomplete']
    return 'complete', [], []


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
        if lang == 'java' and len(top['shards']) == 1 and top.get('archives') != cov.get('archives'):
            errors.append('archive_aggregate')
        if lang == 'java' and task.get('manifest'):
            errors.extend(archive_errors(task['manifest'], cov.get('archives',{})))
        errors.extend(faults(shard=part))
        state, failed, reasons = assess_shard(cov, part.get('scope_files'),
                                             part.get('declarations', {}), managed=True, language=lang)
        limited = state == 'partial'
        partial |= limited
        if state not in ('complete', 'partial'):
            errors.extend(f'{lang}.{reason}' for reason in failed + reasons)
        errors.extend(declaration_errors({'part':part}, cov.get('scope'), limited, aggregate_part=True))
        if (part.get('complete') is not True or part.get('coverage_state') != state
                or part.get('code') != 1001):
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
    layers = dict(task=task, result=result, top=top)
    totals = processing_scope(top['shards'], task.get('expected_shards', []))
    errors.extend(declaration_errors(layers, totals, partial))
    if totals is None:
        errors.append('shards.scope 未能核实处理单元')
    else:
        for level, data in layers.items():
            # 单片透传的旧图属性用 None 表示无图计数。新总计只有缺键表示省略。
            if level != 'top' or len(names) != 1:
                for field, key in (('applicable_files', 'selected'), ('incomplete_files', 'failed')):
                    if field in data and data[field] is None:
                        errors.append(f'{level}.{field}=None，实计={totals[key]}')
            if 'scope' not in data:
                continue
            declared = data['scope']
            if not isinstance(declared, dict):
                errors.append(f'{level}.scope={declared!r}，实计={totals!r}')
                continue
            for key, actual in totals.items():
                if key in declared and (type(declared[key]) is not type(actual) or declared[key] != actual):
                    errors.append(f'{level}.scope.{key}={declared[key]!r}，实计={actual!r}')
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


def verified_manifest(task):
    doc = task['manifest']
    if (doc['protocol'] != 1 or doc['task'] != task['id'] or not doc['attempt']
            or task['attempt'] != doc['attempt']
            or task.get('execution_attempt', task['attempt']) != task['attempt']
            or doc['rejected']
            or doc['plan_digest'] != fingerprint('plan', doc['plan'])
            or doc['manifest_id'] != fingerprint('manifest', {k:v for k,v in doc.items() if k != 'manifest_id'})):
        raise ValueError('execution_manifest')
    index = alias_index(doc)
    if task['evidence_digest'] != seal(task):
        raise ValueError('delivery_binding')
    return index


DELIVERY_ERRORS = {
    'no_export': '无导出', 'missing_csv': '实物缺失', 'pending': '待重试',
    'wrong_owner': '归属冲突', 'csv_hash': '实物摘要不符', 'csv_header': '表头不符',
    'delivery_count': '交付行数不符', 'csv_rows': '已写错行',
}


def delivery(task, index):
    """按执行核对真实文件与行映射，返回有独立行差异的分片。"""
    doc, proof, export = task['manifest'], task['proof'], task['export']
    if export is None:
        raise ValueError('no_export')
    if not isinstance(export, dict) or export.get('task_id') != task['id']:
        raise ValueError('wrong_owner')
    # 旧版没有 requested，只有所有归属和交付字段均明确为空时才可兼容。
    empty = all(export.get(field) == '' for field in ('attempt', 'path', 'status', 'file_sha256'))
    if empty and export.get('requested', False) is False:
        raise ValueError('no_export')
    if export.get('requested', True) is not True:
        raise ValueError('wrong_owner')
    if (export.get('attempt') != doc['attempt'] or export.get('task_id') != task['id']
            or export.get('status') == 'superseded'):
        raise ValueError('wrong_owner')
    if export.get('status') != 'delivered':
        raise ValueError('pending' if export.get('status') in ('pending', 'failed') else 'wrong_owner')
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
    mismatches = set()
    for obj, row, ref in zip(raw, task['rows'], proof):
        lang = ref['language']
        pos = ref['csv_index']
        if (type(ref['ordinal']) is not int or ref['ordinal'] < 0
                or type(ref['result_id']) is not int or type(pos) is not int or not 0 <= pos < len(actual) or pos in offsets
                or ref['ordinal'] != ordinals[lang] or language_key(obj['language']) != language_key(lang)
                or ref['producer'] != 'ordinary'
                or ref['batch_key'] != 'graph:' + json.dumps([lang.casefold()], ensure_ascii=False)
                or ref['result_id'] != row['id'] or row['scan_task_id'] != task['id']
                or ref['raw_digest'] != fingerprint('raw', obj)):
            raise ValueError('row_mapping')
        offsets.add(pos)
        ordinals[lang] += 1
        key, line = location(index, row['vulfile_path'])
        fields = dict(zip(HEADER, actual[pos], strict=True))
        if (index.get(obj['file_path']) != key or obj['line_number'] != line
                or str(obj['id']) != row['cvi_id'] or obj['code_content'] != row['source_code']
                or language_key(row['language']) != language_key(lang) or row['version'] != doc['files'][key]['version']
                or not row['version'] or doc['files'][key]['reason']):
            raise ValueError('row_identity')
        if (ref['csv_digest'] != fingerprint('csv', actual[pos]) or len(actual[pos]) != len(HEADER)
                or fields['analysis'] != str(obj.get('analysis') or '')
                or any(fields[k] != str(obj[k]) for k in ('id','file_path','line_number','language','code_content'))):
            mismatches.add(lang)
        signature = fingerprint('identity', [key, line, row['source_code'], lang, row['cvi_id'], row.get('occurrence')])
        if ref['disposition'] != ('same_identity' if signature in pairs else 'original'):
            raise ValueError('deduplication')
        if pairs.setdefault(signature, row['id']) != row['id']:
            raise ValueError('result_id')
    if len(set(pairs.values())) != len(pairs) or len(pairs) != export['in_db']:
        raise ValueError('identity_collision')
    return mismatches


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
        task.pop('_delivery', None)
        task.pop('_disputed', None)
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
            index = verified_manifest(task)
            reasons.extend(audit(task))
            if task['expected_shards'] != doc['plan']:
                reasons.append('manifest_plan')
            result = task['result']
            top = result['coverage']
            task['_executed'] = (task.get('code') == 1001 and top.get('execution_complete') is True
                                 and not signals(task=task, result=result, coverage=top)[0]
                                 and all(p.get('code') == 1001 and p.get('complete') is True
                                         and not signals(shard=p, coverage=p['coverage'])[0]
                                         for p in top['shards']))
            task['_level'] = '实际交付'
            task['_scope'] = top.get('coverage_state', 'unknown') if not reasons else 'unknown'
            registered.setdefault(doc['project'], []).append((doc, index))
            unanalyzed = {part['language'] for part in top['shards']
                          if part['coverage'].get('analysis_state') == 'skipped'}
            accepted = []
            for entry in task['coverage']:
                if entry.get('processed') is not True or entry.get('scan_task_id') != task['id']:
                    continue
                conflicts = position_errors(entry, doc['attempt'], doc['manifest_id'])
                if conflicts:
                    reasons.extend(conflicts)
                    continue
                record = comparable(entry, doc, index)
                if record['language'] in unanalyzed:
                    continue
                source = doc['files'][record['file_id']]
                if not source['reason'] and source['version'] and source['version'] == entry['version']:
                    accepted.append(record)
            task['coverage'] = accepted
            for part in task['result']['coverage']['shards']:
                files = part.get('scope_files')
                if not isinstance(files, dict) or any(not isinstance(fact, dict) for fact in files.values()):
                    reasons.append(f"{part['language']}.scope_files")
                    task['_scope'] = 'unknown'
                    part['scope_files'] = {}
                    continue
                mapped = {}
                for path, fact in files.items():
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
                if any(e.startswith('scope_') for e in reasons):
                    task['_scope'] = 'unknown'
                part['scope_files'] = {part['language']+'/'+k:v for k,v in mapped.items()}
            disputed = delivery(task, index)
            task['rows'] = [comparable(r, doc, index) for r in task['rows']]
            if disputed:
                reasons.append('csv_rows')
                task['_delivery'] = DELIVERY_ERRORS['csv_rows']
                task['_disputed'] = disputed
                task['_level'] = '部分行冲突'
        except (ValueError, KeyError, IndexError, TypeError, AttributeError, OSError, csv.Error) as exc:
            reasons.append(str(exc) or '交付冲突')
            task['_delivery'] = DELIVERY_ERRORS.get(str(exc), '凭据不符')
            task.update(rows=[], coverage=[])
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
