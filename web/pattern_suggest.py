# -*- coding: utf-8 -*-
"""模式判例建议（P3）：基于判定历史给未判定漏洞生成"同类判例"建议。

三级匹配（由强到弱）：
  exact  — 同规则 + 同源码模式指纹，多数方至少 2 条
  module — 同规则 + 同源码模式 + 同模块目录（前两级路径），≥2 条一致
  rule   — 同规则整体结论倾向（样本 ≥10 且一致率 ≥90%）

只读、不落库：suggestion 不写 verification_status，仅供界面展示与一键采纳。
"""
import hashlib
import re
from collections import Counter, defaultdict

_STALE = ('TP', 'tp', 'stale')


def _norm_pattern(code):
    """源码模式指纹：变量名/字面量/数字/空白归一。"""
    c = re.sub(r"'[^']*'|\"[^\"]*\"", 'STR', code or '')
    c = re.sub(r'\$\w+', '$V', c)
    c = re.sub(r'\b\d+\b', 'N', c)
    c = re.sub(r'\s+', ' ', c).strip()
    return hashlib.md5(c.encode()).hexdigest()


def _module_of(path):
    parts = (path or '').split('/')
    return '/'.join(parts[:2])


def build_suggestion_index():
    """仅为界面提取判例。按追加顺序倒序读取，撤销前的旧状态不再贡献票数。"""
    from django.db.models import Q
    from web.index.models import ScanResultTask, VerdictEvent

    votes = valid_votes()
    ids = {e['vul_id'] for e in votes}
    meta = ScanResultTask.objects.only('id', 'vulfile_path', 'source_code').in_bulk(ids)
    return _vote_index(votes, meta)


def all_vote_events(pattern_hash=None, cvi_id=None):
    from web.index.models import VerdictEvent
    query = VerdictEvent.objects.all()
    if pattern_hash is not None:
        query = query.filter(pattern_hash=pattern_hash)
    if cvi_id is not None:
        query = query.filter(cvi_id=cvi_id)
    return (query.order_by('-id')
            .values('id', 'vul_id', 'cvi_id', 'pattern_hash', 'new_status',
                    'origin_key',
                    'source', 'actor', 'notes', 'created_at'))


_VOTE_FIELDS = ('id', 'vul_id', 'cvi_id', 'pattern_hash', 'new_status',
                'origin_key', 'source', 'actor', 'notes', 'created_at')


def _vote_rows(queryset):
    return list(queryset.order_by('-id').values(*_VOTE_FIELDS))


def related_vote_events(vul_ids, origin_keys=()):
    """定向加载候选结果及其同源/原判结果的全部后续事件（索引查询）。"""
    from web.index.models import VerdictEvent
    collected = {}
    seen_vuls = set()
    seen_origins = set()

    def load_vuls(ids):
        ids = {int(i) for i in ids if i is not None}
        new = ids - seen_vuls
        if not new:
            return []
        seen_vuls.update(new)
        rows = _vote_rows(VerdictEvent.objects.filter(vul_id__in=new))
        for row in rows:
            collected[row['id']] = row
        return rows

    def load_origins(origins):
        origins = {origin for origin in origins if origin}
        new = origins - seen_origins
        if not new:
            return []
        seen_origins.update(new)
        rows = _vote_rows(VerdictEvent.objects.filter(origin_key__in=new))
        for row in rows:
            collected[row['id']] = row
        return rows

    initial = load_vuls(vul_ids)
    pending_origins = set(origin_keys) | {
        row.get('origin_key') for row in initial if row.get('origin_key')}
    for _round in range(2):
        origin_rows = load_origins(pending_origins)
        discovered = {row['vul_id'] for row in origin_rows}
        if not discovered:
            break
        more_vuls = load_vuls(discovered)
        pending_origins |= {
            row.get('origin_key') for row in more_vuls if row.get('origin_key')}
    return sorted(collected.values(), key=lambda row: row['id'], reverse=True)


def pattern_vote_events(pattern_hash, cvi_id):
    """只加载匹配指纹及对应结果/同源后续撤销事件，避免全表扫描。"""
    from web.index.models import VerdictEvent
    seed = _vote_rows(VerdictEvent.objects.filter(
        cvi_id=cvi_id, pattern_hash=pattern_hash))
    if not seed:
        return []
    return related_vote_events(
        {row['vul_id'] for row in seed},
        {row.get('origin_key') for row in seed if row.get('origin_key')})


def valid_votes(events=None):
    from web.index.models import ScanResultTask
    rows = list(events) if events is not None else list(all_vote_events())
    ordered = sorted(rows, key=lambda item: item.get('id') or 0)
    canonical_event = {}
    for event in ordered:
        origin = event.get('origin_key') or ''
        if origin and origin not in canonical_event:
            canonical_event[origin] = event
    actor_latest = {}
    overall_latest = {}
    for event in ordered:
        if event.get('source') in ('migration', 'inherit-rescan'):
            continue
        actor_latest[(event['vul_id'], event.get('actor') or '')] = event
        overall_latest[event['vul_id']] = event
    canonical_ids = {event['vul_id'] for event in canonical_event.values()}
    origin_results = (ScanResultTask.objects.only(
        'id', 'verification_status', 'is_active')
        .in_bulk(canonical_ids) if canonical_ids else {})
    origin_invalid = set()
    for origin, original in canonical_event.items():
        vul_id = original['vul_id']
        actor = original.get('actor') or ''
        original_id = original.get('id')
        latest = actor_latest.get((vul_id, actor))
        if latest is not None and original_id is not None and latest.get('id') != original_id:
            origin_invalid.add(origin)
            continue
        latest_overall = overall_latest.get(vul_id)
        if latest_overall is not None and latest_overall.get('source') == 'undo':
            origin_invalid.add(origin)
            continue
        result = origin_results.get(vul_id)
        if result is not None and (
                not result.is_active
                or (result.verification_status or '')
                not in ('', original.get('new_status') or '')):
            origin_invalid.add(origin)
    return list(_votes(rows, origin_invalid=origin_invalid))


def _votes(events, origin_invalid=None):
    """输入按事件号倒序，撤销和复制事件均不能作为独立判定。"""
    origin_invalid = origin_invalid or set()
    revoked_vuls = set()
    revoked_keys = set()
    seen = set()
    seen_origins = set()
    for event in events:
        source = event.get('source')
        if source in ('migration', 'inherit-rescan'):
            continue
        origin = event.get('origin_key') or ''
        if origin:
            if origin in origin_invalid:
                continue
            if origin in seen_origins:
                continue
            seen_origins.add(origin)
        vul = event['vul_id']
        actor = event.get('actor') or ''
        key = (vul, actor)
        if source == 'undo':
            revoked_vuls.add(vul)
            continue
        if event.get('new_status') not in ('tp', 'fp'):
            revoked_keys.add(key)
            continue
        if vul in revoked_vuls or key in revoked_keys or key in seen:
            continue
        seen.add(key)
        yield event


def _vote_index(votes, meta):
    exact = defaultdict(list)
    module = defaultdict(list)
    rule_stat = defaultdict(Counter)
    for e in votes:
        v = meta.get(e['vul_id'])
        rule = e['cvi_id']
        rule_stat[rule][e['new_status']] += 1
        pat = e['pattern_hash']
        if not pat and v and v.source_code:
            pat = _norm_pattern(v.source_code)
        if not pat:
            continue
        exact[rule, pat].append(e)
        if v and v.vulfile_path:
            module[rule, pat, _module_of(v.vulfile_path)].append(e)

    def _consistent(store, min_n=2):
        out = {}
        for k, group in store.items():
            c = Counter(e['new_status'] for e in group)
            verdict, n = c.most_common(1)[0]
            if n >= min_n:
                item = {'verdict': verdict, 'n': n}
                minor_n = sum(c.values()) - n
                if minor_n * 5 >= n + minor_n:  # 少数派 >=20% → 争议态
                    minor = [e for e in group if e['new_status'] != verdict][:3]
                    item.update(status='contested', minor_n=minor_n, recent_minor=[
                        {'vul_id': e['vul_id'], 'actor': e['actor'], 'notes': (e['notes'] or '')[:120],
                         'at': e['created_at'].strftime('%m-%d %H:%M')} for e in minor])
                else:
                    item['status'] = 'solid'
                out[k] = item
        return out

    rule_tilt = {}
    for svid, c in rule_stat.items():
        total = sum(c.values())
        if total >= 10:
            verdict, n = c.most_common(1)[0]
            if n * 10 >= total * 9:  # ≥90% 一致
                rule_tilt[svid] = {'verdict': verdict, 'n': n, 'total': total}

    return {
        'exact': _consistent(exact),
        'module': _consistent(module),
        'rule': rule_tilt,
    }


def suggest_for(v, index):
    """返回 suggestion dict 或 None。强→弱：exact > module > rule。"""
    pat = _norm_pattern(v.source_code)
    k1 = (v.cvi_id, pat)
    if k1 in index['exact']:
        d = index['exact'][k1]
        if d.get('status') == 'contested':
            return {'level': 'exact', 'verdict': d['verdict'], 'n': d['n'],
                    'contested': True, 'minor_n': d.get('minor_n', 0),
                    'recent_minor': d.get('recent_minor') or [],
                    'reason': '同模式判定有争议：%d 例 %s vs %d 例反方——请按本项目上下文复核' % (
                        d['n'], d['verdict'].upper(), d.get('minor_n', 0))}
        return {'level': 'exact', 'verdict': d['verdict'], 'n': d['n'],
                'reason': '同规则同代码模式已有 %d 条历史判定' % d['n']}
    k2 = (v.cvi_id, pat, _module_of(v.vulfile_path))
    if k2 in index['module']:
        d = index['module'][k2]
        return {'level': 'module', 'verdict': d['verdict'], 'n': d['n'],
                'reason': '同模块同模式已有 %d 条历史判定' % d['n']}
    if v.cvi_id in index['rule']:
        d = index['rule'][v.cvi_id]
        return {'level': 'rule', 'verdict': d['verdict'], 'n': d['n'],
                'reason': '该规则 %d 条历史判定中有 %d 条为 %s' % (
                    d['total'], d['n'], 'FP' if d['verdict'] == 'fp' else 'TP')}
    return None


def rule_credibility():
    """规则级可信度（结论回馈扫描呈现侧）：
    - fp-heavy: 历史 ≥10 例且 ≥90% 人工判 FP → 该规则新结果大概率误报，优先级沉底
    - tp-heavy: 历史 ≥10 例且 ≥90% 人工判 TP → 高价值规则，优先级置顶
    - 否则 neutral
    返回 {svid: (tier, fp_ratio, n)}；tier: 0=tp-heavy 1=neutral 2=fp-heavy
    """
    from web.index.models import ScanResultTask
    stat = defaultdict(Counter)
    qs = (ScanResultTask.objects.filter(is_active=1)
          .exclude(verification_status='')
          .exclude(verification_status__in=_STALE)
          .values_list('cvi_id', 'verification_status'))
    for svid, vs in qs:
        v = vs.lower()
        if v in ('tp', 'fp'):
            stat[svid][v] += 1
    out = {}
    for svid, c in stat.items():
        total = sum(c.values())
        if total < 10:
            out[svid] = (1, None, total)
            continue
        fp_ratio = c['fp'] / total
        if fp_ratio >= 0.9:
            out[svid] = (2, fp_ratio, total)
        elif fp_ratio <= 0.1:
            out[svid] = (0, fp_ratio, total)
        else:
            out[svid] = (1, fp_ratio, total)
    return out
