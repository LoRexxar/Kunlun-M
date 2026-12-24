"""归档专用的身份还原与缺项账。这里的证据不参与运行期写权限判断。"""
import hashlib
import json
import re

from web.index.models import (
    ArchivedReceiptIssue, ArchivedResultIdentity, ArchivedResultReceipt,
    ScanResultTask, TaskResultStage, display_source, result_identity,
)


def _delta(text, path, occurrence):
    # 只带走展示列无法表达的差量。换行位置以折叠后的字符下标计。
    breaks = []
    removed = 0

    def fold(match):
        nonlocal removed
        breaks.append([match.start() - removed, match.group()])
        removed += len(match.group()) - 1
        return ' '

    flat = re.sub(r'\r?\n', fold, text)
    start = len(flat) - len(flat.lstrip())
    data = dict(leading=flat[:start], tail=flat[start + len(display_source(text)):],
                breaks=breaks, path_tail=path[200:], occurrence=occurrence)
    return {key: val for key, val in data.items() if val not in ('', [], None)}


def _inputs(row):
    code, path = row.get('source_code') or '', row.get('vulfile_path') or ''
    if 'identity_proof' not in row:
        return code, path, None
    proof = row['identity_proof']
    if not isinstance(proof, dict) or not proof:
        raise ValueError('身份差量无效')
    try:
        chars = list(proof.get('leading', '') + code + proof.get('tail', ''))
        for pos, sep in proof.get('breaks', []):
            if type(pos) is not int or pos < 0 or chars[pos] != ' ' or sep not in ('\n', '\r\n'):
                raise ValueError('身份换行位置无效')
            chars[pos] = sep
        original = ''.join(chars)
        location = path + proof.get('path_tail', '')
        occurrence = proof.get('occurrence')
        if (display_source(original) != code or location[:200] != path
                or _delta(original, location, occurrence) != proof):
            raise ValueError('身份差量与展示不符')
        return original, location, occurrence
    except (IndexError, TypeError) as exc:
        raise ValueError('身份差量格式错误') from exc


def result_key(row, pid):
    code, path, occurrence = _inputs(row)
    return result_identity(pid, row.get('cvi_id', ''), row.get('language', ''), path, code, occurrence)


def exact_result(row, pid):
    if 'identity_origin' in row:
        return False
    code = row.get('source_code') or ''
    return (row.get('vul_hash') == result_key(row, pid)
            and ('identity_proof' in row or
                 (code == display_source(code) and len(row.get('vulfile_path') or '') <= 200)))


def _digest(data):
    return hashlib.sha256(json.dumps(data, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def origin(meta, row):
    return row.get('identity_origin') or {
        'project_hash': meta['project_hash'], 'project_id': meta['project_id'],
        'result_id': row['id'], 'vul_hash': row.get('vul_hash') or '',
    }


def isolated_key(pid, source):
    return _digest(['isolated', pid, source])[:32]


def validate_identity(meta, row):
    pid = meta['project_id']
    if 'identity_proof' in row and (row.get('scan_project_id') != pid or not exact_result(row, pid)):
        raise ValueError('归档身份差量无法复算原结果')
    if 'identity_origin' in row:
        src = row['identity_origin']
        if (not isinstance(src, dict) or set(src) != {'project_hash', 'project_id', 'result_id', 'vul_hash'}
                or row.get('vul_hash') != isolated_key(pid, src)):
            raise ValueError('归档隔离来源与结果不符')


def _stage_proof(row, params, pid):
    if not isinstance(params, dict) or row['scan_project_id'] != pid:
        return None
    rule = str(params.get('cvi_id', ''))
    if rule != row['cvi_id'] or params.get('language') != row['language']:
        return None
    code, path = params.get('source_code') or '', params.get('vulfile_path') or ''
    if not isinstance(code, str) or not isinstance(path, str):
        return None
    base, sep, line = path.rpartition(':')
    if rule.startswith('5') and sep and line.isdigit():
        path = base
    if display_source(code) != row['source_code'] or path[:200] != row['vulfile_path']:
        return None
    proof = _delta(code, path, params.get('occurrence'))
    if proof and exact_result(dict(row, identity_proof=proof), pid):
        return proof
    return None


def _run(task):
    value = task.source_run_id if task else ''
    return value if not value or value.startswith(('run:', 'legacy:')) else 'run:' + value


def issue(meta, tid, run, rid, result, reason):
    item = dict(section='receipts', project_hash=meta['project_hash'], project_id=meta['project_id'],
                task_id=tid, source_run_key=run or '', result_id=rid,
                vul_hash=result.get('vul_hash') if result else None)
    item['issue_key'] = _digest(item)
    item['reason'] = reason
    return item


def inherited(meta):
    for item in meta.get('scope_issues') or []:
        if not isinstance(item, dict) or item.get('section') != 'receipts':
            continue
        data = dict(item)
        if 'issue_key' not in data:
            # 旧版只有异常行编号，不足以靠目标库的同号记录核销。
            data['issue_key'] = _digest([meta['project_hash'], meta['project_id'], data])
        key = data['issue_key']
        if not isinstance(key, str) or not re.fullmatch('[0-9a-f]{64}', key) or not data.get('reason'):
            raise ValueError('历史缺项编号或原因无效')
        if 'source_run_key' in data:
            identity = {k: v for k, v in data.items() if k not in ('issue_key', 'reason')}
            if _digest(identity) != key:
                raise ValueError('历史缺项来源不一致')
        yield data


def ledger(pid, incoming, verified, *, apply=False):
    """按原始来源合并，只有本次确已映射的同一对可以补证。"""
    pending = {x['issue_key']: x for x in incoming}
    if not pid:
        return list(pending.values())
    history = ArchivedReceiptIssue.objects.filter(project_id=pid)
    if apply:
        for key, detail in pending.items():
            history.get_or_create(project_id=pid, issue_key=key,
                                  defaults={'detail': json.dumps(detail, ensure_ascii=False)})
        history.filter(issue_key__in=verified, resolved=False).update(resolved=True)
    for entry in history:
        if entry.resolved or entry.issue_key in verified:
            pending.pop(entry.issue_key, None)
        else:
            pending[entry.issue_key] = json.loads(entry.detail)
    return list(pending.values())


def export_receipts(project, tasks, rows, issues):
    pid = project.pk
    meta = dict(project_id=pid, project_hash=project.project_hash)
    by_task = {t.pk: t for t in tasks}
    results = {r['id']: r for r in rows}
    for item in ArchivedResultIdentity.objects.filter(project_id=pid, result_id__in=results):
        row = results[item.result_id]
        try:
            evidence = json.loads(item.evidence)
            if not isinstance(evidence, dict) or set(evidence) not in ({'identity_proof'}, {'identity_origin'}):
                continue
            validate_identity(meta, dict(row, **evidence))
        except ValueError:
            continue
        row.update(evidence)
    pairs = set()
    stages = TaskResultStage.objects.filter(task_id__in=by_task, published=True)
    for tid, rid, params in stages.values_list('task_id', 'published_result_id', 'params_json').iterator():
        pairs.add((tid, rid))
        row = results.get(rid)
        if not row or exact_result(row, pid) or by_task[tid].project_id != pid:
            continue
        try:
            proof = _stage_proof(row, json.loads(params), pid)
        except (ValueError, TypeError):
            proof = None
        if proof:
            row['identity_proof'] = proof
    pairs.update(ArchivedResultReceipt.objects.filter(project_id=pid).values_list('task_id', 'result_id'))
    valid, gaps = [], []
    for tid, rid in pairs:
        row = results.get(rid)
        if tid not in by_task or not row:
            reason = '历史配对无法在项目内重导'
        elif not exact_result(row, pid):
            reason = '结果身份证据不足'
        else:
            valid.append((tid, rid))
            continue
        gaps.append(issue(meta, tid, _run(by_task.get(tid)), rid, row, reason))
    for row in rows:
        if not exact_result(row, pid):
            issues.append(dict(section='results', result_id=row['id'], reason='结果身份缺少可复算的发布证据'))
    issues.extend(ledger(pid, gaps, set()))
    return [dict(task_id=tid, result_id=rid) for tid, rid in sorted(valid)]


def store_identities(meta, rows, mapping, pid):
    for row in rows:
        local_id = mapping.get(row['id'])
        if not local_id:
            continue
        if not exact_result(row, meta['project_id']):
            data = {'identity_origin': origin(meta, row)}
        elif 'identity_proof' in row:
            data = {'identity_proof': row['identity_proof']}
        else:
            continue
        ArchivedResultIdentity.objects.update_or_create(
            project_id=pid, result_id=local_id, defaults={'evidence': json.dumps(data, ensure_ascii=False)})


def restore_isolated(meta, row, pid, owner, key):
    """已补足源身份且唯一映射到原宿主时，只修复隔离摘要，原人工字段留在原行。"""
    source = origin(meta, row)
    local = ScanResultTask.objects.select_for_update().filter(scan_project_id=pid)
    old_key = isolated_key(pid, source)
    candidates = list(local.filter(vul_hash=old_key, scan_task_id=owner)[:2])
    if len(candidates) != 1 or local.filter(vul_hash=key).exists():
        return
    item = candidates[0]
    if any(getattr(item, k) != row.get(k) for k in ('cvi_id', 'language', 'source_code', 'vulfile_path')):
        return
    saved = ArchivedResultIdentity.objects.filter(project_id=pid, result_id=item.pk).first()
    if saved and json.loads(saved.evidence).get('identity_origin') == source:
        local.filter(pk=item.pk, vul_hash=old_key).update(vul_hash=key)


def reuse_proofs(meta, sections, pid):
    """重放缺证原包时只采纳能同时复算本地和来源摘要的已验证差量。"""
    rows = {r.get('vul_hash'): r for r in sections.get('results.json') or []
            if 'identity_origin' not in r and not exact_result(r, meta['project_id'])}
    if not rows:
        return
    local = ScanResultTask.objects.filter(scan_project_id=pid).values(
        'id', 'cvi_id', 'language', 'source_code', 'vulfile_path', 'vul_hash')
    items = {r['id']: r for r in local}
    for entry in ArchivedResultIdentity.objects.filter(project_id=pid):
        proof = json.loads(entry.evidence).get('identity_proof')
        if not proof or entry.result_id not in items:
            continue
        item = dict(items[entry.result_id], identity_proof=proof)
        if not exact_result(item, pid):
            continue
        row = rows.get(result_key(item, meta['project_id']))
        if row and all(row.get(k) == item[k] for k in ('cvi_id', 'language', 'source_code', 'vulfile_path')):
            row['identity_proof'] = proof
