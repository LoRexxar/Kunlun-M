# -*- coding: utf-8 -*-
"""AI 分诊管线：扫描产出后自动批量分析漏洞，结论入库，界面直接消费。

设计要点：
- 后台线程池执行（不阻塞扫描/请求），逐条写入 ScanResultTask.ai_* 字段
- 队列表驱动：AiTriageQueue 记录待分析项目，幂等（同项目重复入队只跑一次）
- 报告缓存：ProjectAiReport 按"活跃漏洞 id 集合指纹"失效
- 输入质量（P1）：链行放宽到 40x160，触发码上下文 2000，规则描述 600
- 判例 few-shot（P2）：检索同规则人工已判定案例注入 prompt
- 聚类去重（P4）：同 (规则,文件) 簇共享一次 AI 判定，命中同簇直接复用
"""
import json
import logging
import re
import threading
import uuid
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor

from django.utils import timezone

logger = logging.getLogger(__name__)

_executor = None
_executor_lock = threading.Lock()


def _get_executor():
    global _executor
    with _executor_lock:
        if _executor is None or _executor._shutdown:
            _executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix="ai-triage")
        return _executor


def _rule_desc(rule_desc, limit=600):
    d = (rule_desc or "").strip()
    return d[:limit] if d else "（规则库无描述）"


def few_shot_examples(cvi_id, exclude_id=None, project_id=None, limit=4,
                      source_code=''):
    """P2(账本版): 判例先验从 VerdictEvent 账本取（多轮判定每轮都是经验）。
    同项目判例优先；若当前模式在账本中是 contested（少数派>=20%），
    同时注入争议提示与双方理由，禁止 AI 把有争议模式当作一致口径照搬。
    """
    from web.index.models import ScanResultTask
    from web.verdict_ledger import pattern_verdict_mix
    from web.pattern_suggest import _norm_pattern, related_vote_events, valid_votes
    from web.review_semantics import evidence_label, is_human_evidence

    # 争议感知：当前源码模式若已知且有争议，先给出提示段
    pat = _norm_pattern(source_code) if source_code else ''
    contested_note = ''
    if pat:
        mix = pattern_verdict_mix(pat, cvi_id)
        if mix.get('status') == 'contested':
            minor_lines = ''.join(
                '\n    - 反方 #%s %s: %s' % (m['vul_id'], m['actor'], (m['notes'] or '')[:100])
                for m in (mix.get('recent_minor_events') or []))
            contested_note = (
                "【模式争议警告】当前代码模式在历史上存在分歧：%d 例判 %s，%d 例判反方。"
                "两方理由都在下方判例中，请依据本项目上下文独立判断，不要默认跟随多数。%s" % (
                    mix['major_n'], mix['major'].upper(), mix['minor_n'], minor_lines))

    fields = ('id', 'source_code', 'verification_status',
              'verification_notes', 'vulfile_path')
    base = (ScanResultTask.objects.filter(
        is_active=1, cvi_id=cvi_id,
        verification_status__in=('fp', 'tp', 'FP', 'TP'))
        .exclude(source_code='').order_by('-verified_at'))
    if exclude_id:
        base = base.exclude(id=exclude_id)
    raw = []
    if project_id:
        same_rows = list(base.filter(scan_project_id=project_id).values(*fields)[:limit * 4])
        raw.extend((r, True) for r in same_rows)
        base = base.exclude(id__in=[r['id'] for r in same_rows])
    raw.extend((r, False) for r in list(base.values(*fields)[:limit * 4]))
    candidate_by_id = {}
    for row, _same in raw:
        candidate_by_id.setdefault(row['id'], row)

    events = related_vote_events(candidate_by_id.keys()) if candidate_by_id else []
    valid_events = valid_votes(events) if events else []
    event_vuls = {event['vul_id'] for event in events}
    origin_first = {}
    for event in sorted(events, key=lambda item: item.get('id') or 0):
        origin = event.get('origin_key') or ''
        if origin and origin not in origin_first:
            origin_first[origin] = event['vul_id']
    valid_by_rep = {}
    for event in valid_events:
        origin = event.get('origin_key') or ''
        canonical = origin_first.get(origin)
        representative = (canonical if canonical in candidate_by_id
                          else event['vul_id'])
        if representative in candidate_by_id:
            valid_by_rep[representative] = event
    effective = {}
    for result_id, row in candidate_by_id.items():
        if result_id in valid_by_rep:
            row = dict(row)
            row['verification_status'] = valid_by_rep[result_id]['new_status']
            effective[result_id] = row
        elif result_id not in event_vuls:
            # 没有任何事件的旧记录沿用原兼容约定。
            effective[result_id] = dict(row)
    rows = []
    seen_ids = set()
    for row, same_project in raw:
        if row['id'] in effective and row['id'] not in seen_ids:
            seen_ids.add(row['id'])
            rows.append((effective[row['id']], same_project))
            if len(rows) >= limit:
                break
    if not rows and not contested_note:
        return ""
    lines = ["历史人工判例（你方审计团队的真实结论）："]
    if contested_note:
        lines.append(contested_note)
    if any(sp for _, sp in rows):
        lines.append("【同项目判例】反映该项目自身的审计口径，为最高优先级依据，判定必须与其一致。")
    if any(not sp for _, sp in rows):
        lines.append("【其他项目判例】仅供了解判定风格；不同项目安全基线不同，不得直接照搬到本项目。")
    for r, same_proj in rows:
        if not is_human_evidence(r['verification_status']):
            continue
        verdict_cn = evidence_label(r['verification_status'])
        note = (r['verification_notes'] or '').strip()
        tag = "同项目" if same_proj else "其他项目"
        lines.append(
            "- [%s] %s\n  代码: %s\n  人工结论: %s%s" % (
                tag, r['vulfile_path'],
                (r['source_code'] or '')[:160],
                verdict_cn,
                ("\n  人工备注: " + note[:160]) if note else ""))
    return "\n".join(lines)


def vul_prompt(vul, chain_text, rule_desc, precedents=""):
    # P1: 链放宽 40 行 x160 字符；触发码 2000；规则描述 600
    chain_lines = [l for l in (chain_text or "").split("\n") if l][:40]
    chain_short = "\n".join(l[:160] for l in chain_lines) or "（无链数据）"
    parts = [
        "漏洞信息：",
        "- 规则: %s (%s) — %s" % (vul.cvi_id, vul.result_type, _rule_desc(rule_desc)),
        "- 语言: %s" % vul.language,
        "- 文件: %s" % vul.vulfile_path,
        "- 触发代码（含上下文）:",
        "```",
        (vul.source_code or "")[:2000],
        "```",
        "",
        "传播链（入口→sink，含每步代码）:",
        chain_short,
    ]
    if precedents:
        parts.append("\n" + precedents)
    parts.append("\n请给出 JSON 判定。reasoning 控制在 150 字以内。")
    return "\n".join(parts)


def analyze_vul_object(vul, chain_text, rule_desc):
    """分析单条漏洞并写回 ai_* 字段，返回 (ok, verdict)。供管线与单条接口共用。"""
    from web.dashboard.controller.ai import VUL_SYSTEM_PROMPT
    from web.utils_ai import chat_json
    from web.index.models import result_ai_evidence_version, save_ai_verdict
    request_task = int(vul.scan_task_id)
    request_evidence = result_ai_evidence_version(vul, task_id=request_task)

    precedents = few_shot_examples(vul.cvi_id, exclude_id=vul.id,
                                   project_id=getattr(vul, "scan_project_id", None),
                                   source_code=vul.source_code or '')
    data = chat_json(
        [{"role": "system", "content": VUL_SYSTEM_PROMPT},
         {"role": "user", "content": vul_prompt(vul, chain_text, rule_desc, precedents)}],
        temperature=0.2, max_tokens=8192, timeout=240)

    verdict = (data.get("verdict") or "").lower()
    if verdict not in ("tp", "fp", "uncertain"):
        verdict = "uncertain"
    conf = (data.get("confidence") or "").lower()
    if conf not in ("high", "medium", "low"):
        conf = "medium"
    sev = (data.get("severity_adjust") or "").lower()
    if sev not in ("up", "keep", "down"):
        sev = "keep"

    save_ai_verdict(vul, verdict, conf, (data.get("reasoning") or "")[:4000],
                    (data.get("fix") or "")[:2000], sev,
                    expected_task_id=request_task,
                    expected_evidence_version=request_evidence)
    return getattr(vul, '_ai_write_status', '') in ('saved', 'history'), verdict


def _pattern_hash(code):
    """源码模式指纹：去字符串字面量/变量名/数字/空白后取 md5——同模式代码同键。"""
    import hashlib
    c = re.sub(r"'[^']*'|\"[^\"]*\"", 'STR', code or '')
    c = re.sub(r'\$\w+', '$V', c)
    c = re.sub(r'\b\d+\b', 'N', c)
    c = re.sub(r'\s+', ' ', c).strip()
    return hashlib.md5(c.encode()).hexdigest()


def _cluster_vuls(vuls):
    """P4: 按 (cvi_id, 源码模式) 聚簇——同规则同代码模式归为一簇，共享一次 AI 判定。

    实测 1153 条待分诊可压到 ~114 次 API 调用（90% 压缩）。
    """
    clusters = defaultdict(list)
    for v in vuls:
        clusters[(v.cvi_id, _pattern_hash(v.source_code))].append(v)
    return clusters


def _cluster_representative_prompt(vul, chain_text, rule_desc, member_count):
    precedents = few_shot_examples(vul.cvi_id, exclude_id=vul.id,
                                   source_code=vul.source_code or '')
    base = vul_prompt(vul, chain_text, rule_desc, precedents)
    ctx = ("\n\n【簇信息】同文件同规则还有 %d 条结构相同的发现（相同 vul_hash 模式）。"
           "请对这一簇统一判定，输出同上 JSON；reasoning 需说明该模式的共性依据。"
           % max(0, member_count - 1))
    return base + ctx


def _triage_project_inner(project_id, cap=60):
    """对一个项目的未分析漏洞做批量 AI 分诊（判例 few-shot + 簇共享判定）。"""
    from web.index.models import (Rules, ScanResultTask,
                                  save_inherited_ai_verdict,
                                  triage_claim_active, renew_triage_lease,
                                  record_triage_progress)
    from web.result_chains import chain_map
    from django.db.models import Q

    vuls = list(ScanResultTask.objects.filter(
        Q(ai_verdict='') | Q(ai_needs_review=True),
        scan_project_id=project_id, is_active=1)[:cap])
    if not vuls:
        return 0

    svids = {v.cvi_id for v in vuls}
    rule_map = {r.svid: r.description for r in
                Rules.objects.filter(svid__in=svids).only('svid', 'description')}

    chain_rows = chain_map(vuls)
    chain_text = defaultdict(list)
    for v in vuls:
        for node in chain_rows.get((v.scan_task_id, v.id), []):
            chain_text[v.id].append(
                "#%s %s %s %s:%s  %s" % (
                    node['chain_index'], node['type'], node.get('content') or '',
                    node['path'],
                    node['lineno'], (node.get('source') or '')[:160]))

    def chain_of(v):
        return "\n".join(chain_text.get(v.id, []))

    ok_count = 0
    consecutive_failures = 0
    seen_hash_verdicts = {}  # vul_hash -> (verdict, reasoning 摘要)：同 hash 直接复用，不再调 API

    clusters = _cluster_vuls(vuls)
    stop_all = False
    for (cvi_id, fpath), members in clusters.items():
        if stop_all or consecutive_failures >= 3:
            logger.warning("AI triage circuit-break: %d consecutive failures", consecutive_failures)
            break

        # 簇内按 vul_hash 分组：每组只让 AI 判一次
        hash_groups = defaultdict(list)
        for m in members:
            hash_groups[m.vul_hash or ('#%d' % m.id)].append(m)

        rep_done_hashes = set()
        for h, group in hash_groups.items():
            if stop_all or consecutive_failures >= 3:
                break
            if not triage_claim_active():
                stop_all = True
                break
            rep = group[0]
            if h in seen_hash_verdicts:
                source = seen_hash_verdicts[h]
                saved_any = False
                for m in group:
                    save_inherited_ai_verdict(m, source, inherited=True)
                    if getattr(m, '_ai_write_status', '') == 'saved':
                        ok_count += 1
                        saved_any = True
                        record_triage_progress(1)
                if not triage_claim_active() or (saved_any and not renew_triage_lease()):
                    stop_all = True
                    break
                continue
            try:
                saved, verdict = analyze_vul_object(
                    rep, chain_of(rep), rule_map.get(cvi_id, "")) \
                    if len(group) == 1 else \
                    _analyze_cluster(rep, chain_of(rep), rule_map.get(cvi_id, ""), len(group))
                if saved:
                    seen_hash_verdicts[h] = rep
                    rep_done_hashes.add(h)
                    ok_count += 1
                    record_triage_progress(1)
                    # 同 hash 其余成员直接继承
                    for m in group[1:]:
                        save_inherited_ai_verdict(m, rep, inherited=True)
                        if getattr(m, '_ai_write_status', '') == 'saved':
                            ok_count += 1
                            record_triage_progress(1)
                consecutive_failures = 0
                if not triage_claim_active() or not renew_triage_lease():
                    stop_all = True
                    break
            except Exception as e:
                consecutive_failures += 1
                logger.warning("AI triage failed for vul %s (cluster %s/%s): %s",
                               rep.id, cvi_id, fpath, e)
    return ok_count


def _analyze_cluster(vul, chain_text, rule_desc, member_count):
    """簇代表分析：用簇增强 prompt，判定写回代表，其余成员由调用方继承。"""
    from web.dashboard.controller.ai import VUL_SYSTEM_PROMPT
    from web.utils_ai import chat_json
    from web.index.models import result_ai_evidence_version, save_ai_verdict
    request_task = int(vul.scan_task_id)
    request_evidence = result_ai_evidence_version(vul, task_id=request_task)

    precedents = few_shot_examples(vul.cvi_id, exclude_id=vul.id,
                                   project_id=getattr(vul, "scan_project_id", None),
                                   source_code=vul.source_code or '')
    prompt = _cluster_representative_prompt(vul, chain_text, rule_desc, member_count)
    data = chat_json(
        [{"role": "system", "content": VUL_SYSTEM_PROMPT},
         {"role": "user", "content": prompt}],
        temperature=0.2, max_tokens=8192, timeout=240)

    verdict = (data.get("verdict") or "").lower()
    if verdict not in ("tp", "fp", "uncertain"):
        verdict = "uncertain"
    conf = (data.get("confidence") or "").lower()
    if conf not in ("high", "medium", "low"):
        conf = "medium"
    sev = (data.get("severity_adjust") or "").lower()
    if sev not in ("up", "keep", "down"):
        sev = "keep"

    save_ai_verdict(vul, verdict, conf, (data.get("reasoning") or "")[:4000],
                    (data.get("fix") or "")[:2000], sev,
                    expected_task_id=request_task,
                    expected_evidence_version=request_evidence)
    return getattr(vul, '_ai_write_status', '') in ('saved', 'history'), verdict


def _pending_triage_rows(project_id):
    from web.index.models import ScanResultTask
    from django.db.models import Q
    return ScanResultTask.objects.filter(
        Q(ai_verdict='') | Q(ai_needs_review=True),
        scan_project_id=project_id, is_active=1).order_by('pk')


def _pending_triage_snapshot(project_id):
    """按待办结果的任务与当前完整证据生成队列版本键。"""
    import hashlib
    from web.index.models import result_ai_evidence_versions_batch
    pending = []
    first_task = None
    from web.index.models import ScanResultTask
    rows = list(ScanResultTask.objects.filter(
        scan_project_id=project_id, is_active=1).order_by('pk'))
    versions = result_ai_evidence_versions_batch(rows)
    for row in rows:
        if row.ai_verdict and not row.ai_needs_review:
            continue
        task_id = int(row.scan_task_id)
        evidence = versions.get(int(row.id), '')
        pending.append([int(row.id), task_id, evidence])
        if first_task is None:
            first_task = task_id
    if not pending:
        return None, 0, None
    identity = [[int(row.id), int(row.scan_task_id),
                 versions.get(int(row.id), '')] for row in rows]
    key = hashlib.sha256(json.dumps(
        identity, ensure_ascii=False, sort_keys=True).encode('utf-8')).hexdigest()[:64]
    return key, len(pending), first_task


_TRIAGE_LEASE_SECONDS = 300
_TRIAGE_RETRY_LIMIT = 3
_TRIAGE_RETRY_DELAY = 60


def _claim_triage_job(project_id, job_id, job_key):
    from django.db import transaction
    from datetime import timedelta
    from django.utils import timezone
    from web.index.models import AiTriageQueue as Q

    now = timezone.now()
    with transaction.atomic():
        row = Q.objects.select_for_update().filter(pk=job_id, project_id=project_id).first()
        if not row:
            return None
        if job_key and row.job_key != job_key:
            return None
        if row.status == "pending":
            if row.owner_token and row.lease_expires_at and row.lease_expires_at > now:
                return None
        elif row.status == "running":
            lease_active = (row.lease_expires_at is not None
                            and row.lease_expires_at > now)
            if lease_active:
                return None
        elif row.status == "error":
            if int(row.attempts or 0) >= _TRIAGE_RETRY_LIMIT:
                return None
            due = (row.next_retry_at is not None and row.next_retry_at <= now)
            if not due:
                return None
        else:
            return None
        owner = uuid.uuid4().hex
        row.owner_token = owner
        row.lease_expires_at = now + timedelta(seconds=_TRIAGE_LEASE_SECONDS)
        row.last_attempt_at = now
        row.next_retry_at = None
        row.status = "running"
        row.error = ""
        row.updated_at = now
        row.save(update_fields=["status", "attempts", "error", "owner_token",
                                "lease_expires_at", "last_attempt_at",
                                "next_retry_at", "updated_at"])
    return row.id, row.job_key, owner


def _run_triage_job(project_id, job_id=None, job_key=None):
    from django.db import transaction
    from datetime import timedelta
    from django.utils import timezone
    from web.index.models import AiTriageQueue as Q
    from web.index.models import set_triage_owner, reset_triage_owner

    if job_id is None:
        row = Q.objects.filter(
            project_id=project_id, status__in=("pending", "running")).order_by('id').first()
        if not row:
            return
        job_id, job_key = row.id, row.job_key
    claim = _claim_triage_job(project_id, job_id, job_key)
    if not claim:
        return
    job_id, job_key, owner = claim
    start_processed = int(
        Q.objects.filter(pk=job_id).values_list('processed', flat=True).first() or 0)
    owner_context = set_triage_owner(job_id, owner)

    total = 0
    error = ""
    fatal = None
    try:
        for _batch in range(20):
            now = timezone.now()
            current = (Q.objects.filter(pk=job_id)
                       .values_list('owner_token', 'status', 'lease_expires_at').first())
            if (not current or current[0] != owner or current[1] != 'running'
                    or current[2] is None or current[2] <= now):
                error = "执行租约已失效"
                break
            pending_before = _pending_triage_rows(project_id).count()
            if pending_before == 0:
                break
            n = _triage_project_inner(project_id)
            total += int(n or 0)
            now = timezone.now()
            current = (Q.objects.filter(pk=job_id)
                       .values_list('owner_token', 'status', 'lease_expires_at').first())
            if (not current or current[0] != owner or current[1] != 'running'
                    or current[2] is None or current[2] <= now):
                error = "执行租约已失效"
                break
            pending_after = _pending_triage_rows(project_id).count()
            if pending_after == 0:
                break
            if not n or int(n) <= 0 or pending_after >= pending_before:
                error = "分诊批次未推进剩余待办"
                break
        else:
            error = "分诊批次达到上限，仍有待办"
    except Exception as e:
        error = str(e)[:500] or type(e).__name__
        logger.warning("AI triage failed for project %s: %s", project_id, e)
    except BaseException as e:
        error = str(e)[:500]
        if not error:
            error = type(e).__name__
        fatal = e
        logger.warning("AI triage failed for project %s: %s", project_id, e)

    try:
        completed = False
        with transaction.atomic():
            now = timezone.now()
            row = Q.objects.select_for_update().filter(pk=job_id).first()
            if row and (not job_key or not row.job_key or row.job_key == job_key) and (
                    row.owner_token == owner and row.status == "running"
                    and row.lease_expires_at is not None
                    and row.lease_expires_at > now):
                remaining = _pending_triage_rows(project_id).count()
                row.processed = total
                row.processed = max(int(row.processed or 0),
                                    start_processed + int(total or 0))
                if error or remaining:
                    row.status = "error"
                    row.error = error or "仍有待处理结果"
                    if int(row.attempts or 0) < _TRIAGE_RETRY_LIMIT:
                        row.next_retry_at = now + timedelta(seconds=_TRIAGE_RETRY_DELAY)
                    else:
                        row.next_retry_at = None
                else:
                    row.status = "done"
                    row.error = ""
                    row.next_retry_at = None
                row.lease_expires_at = None
                row.updated_at = now
                row.save(update_fields=["status", "processed", "error",
                                        "lease_expires_at", "next_retry_at", "updated_at"])
                completed = True
    finally:
        reset_triage_owner(owner_context)
    if not completed:
        if fatal is not None:
            raise fatal
        return
    if fatal is not None:
        raise fatal


def enqueue_project_triage(project_id):
    """扫描完成后调用：按任务与证据版本入队；同版本幂等，新证据可再次执行。"""
    from django.db import transaction
    from datetime import timedelta
    from django.utils import timezone
    from web.index.models import AiTriageQueue

    key, pending_count, task_id = _pending_triage_snapshot(project_id)
    if key is None:
        row = AiTriageQueue.objects.filter(project_id=project_id).order_by('-id').first()
        if row is not None:
            row._triage_submitted = False
        return row
    with transaction.atomic():
        row = (AiTriageQueue.objects.select_for_update()
               .filter(project_id=project_id).order_by('id').first())
        submit = False
        now = timezone.now()
        if row is None:
            row = AiTriageQueue.objects.create(
                project_id=project_id, job_key=key, task_id=task_id,
                evidence_version=key, status="pending", attempts=1,
                updated_at=now)
            submit = True
        elif row.job_key != key:
            row.job_key = key
            row.task_id = task_id
            row.evidence_version = key
            row.status = "pending"
            row.processed = 0
            row.error = ""
            row.attempts = 1
            row.owner_token = ""
            row.lease_expires_at = None
            row.next_retry_at = None
            row.updated_at = now
            row.save()
            submit = True
        else:
            retry_stale = row.updated_at is None or row.updated_at <= now - timedelta(
                seconds=_TRIAGE_RETRY_DELAY)
            if row.status == "pending" and retry_stale:
                if int(row.attempts or 0) >= _TRIAGE_RETRY_LIMIT:
                    row.status = "error"
                    row.error = "提交或执行前恢复重试已达上限"
                    row.owner_token = ""
                    row.lease_expires_at = None
                    row.next_retry_at = None
                    row.updated_at = now
                    row.save(update_fields=["status", "error", "owner_token",
                                            "lease_expires_at", "next_retry_at",
                                            "updated_at"])
                    submit = False
                else:
                    row.attempts = int(row.attempts or 0) + 1
                    row.owner_token = ""
                    row.lease_expires_at = None
                    row.next_retry_at = None
                    row.updated_at = now
                    row.save(update_fields=["attempts", "owner_token",
                                            "lease_expires_at", "next_retry_at",
                                            "updated_at"])
                    submit = True
            elif row.status == "running":
                lease_expired = (
                    row.lease_expires_at is None or row.lease_expires_at <= now
                    or not row.owner_token)
                if lease_expired:
                    if int(row.attempts or 0) >= _TRIAGE_RETRY_LIMIT:
                        row.status = "error"
                        row.error = "执行中连续中断，重试已达上限"
                        row.owner_token = ""
                        row.lease_expires_at = None
                        row.next_retry_at = None
                        row.updated_at = now
                        row.save(update_fields=["status", "error", "owner_token",
                                                "lease_expires_at", "next_retry_at",
                                                "updated_at"])
                    else:
                        row.status = "pending"
                        row.attempts = int(row.attempts or 0) + 1
                        row.owner_token = ""
                        row.lease_expires_at = None
                        row.next_retry_at = None
                        row.updated_at = now
                        row.save(update_fields=["status", "attempts", "owner_token",
                                                "lease_expires_at", "next_retry_at",
                                                "updated_at"])
                        submit = True
            elif row.status == "error":
                due = (retry_stale or (row.next_retry_at is not None
                                       and row.next_retry_at <= now))
                if int(row.attempts or 0) < _TRIAGE_RETRY_LIMIT and due:
                    row.status = "pending"
                    row.attempts = int(row.attempts or 0) + 1
                    row.owner_token = ""
                    row.lease_expires_at = None
                    row.next_retry_at = None
                    row.updated_at = now
                    row.save(update_fields=["status", "attempts", "owner_token",
                                            "lease_expires_at", "next_retry_at",
                                            "updated_at"])
                    submit = True
    if submit:
        pid, jid, job_key = project_id, row.id, key
        try:
            _get_executor().submit(lambda: _run_triage_job(pid, jid, job_key))
        except Exception as exc:
            AiTriageQueue.objects.filter(pk=jid).update(
                error=("提交失败: %s" % exc)[:500],
                next_retry_at=timezone.now() + timedelta(seconds=_TRIAGE_RETRY_DELAY),
                updated_at=timezone.now())
            raise
    row._triage_submitted = bool(submit)
    return row


def recover_triage_jobs():
    """定期恢复入口：检查未交付、租约过期或可重试的分诊作业。"""
    from web.index.models import AiTriageQueue
    from django.db.models import Q
    projects = list(AiTriageQueue.objects.filter(
        Q(status='pending') | Q(status='running') | Q(status='error')
    ).values_list('project_id', flat=True).distinct())
    recovered = []
    for project_id in projects:
        try:
            row = enqueue_project_triage(project_id)
            if row is not None and getattr(row, '_triage_submitted', False):
                recovered.append(project_id)
        except Exception:
            logger.warning("AI triage recovery failed for project %s", project_id)
    return recovered


def project_fingerprint(project_id, user_msg=None, system_prompt=None):
    """按报告实际输入与模板版本生成缓存标识；只改编号集合不足以描述输入。"""
    import hashlib
    if user_msg is None:
        from web.dashboard.controller.ai import _build_project_user_msg
        user_msg = _build_project_user_msg(project_id) or ''
    if system_prompt is None:
        from web.dashboard.controller.ai import PROJECT_SYSTEM_PROMPT
        system_prompt = PROJECT_SYSTEM_PROMPT
    payload = (system_prompt or '') + "\n---\n" + (user_msg or '')
    return hashlib.sha256(payload.encode('utf-8')).hexdigest()[:64]


def build_project_report(project_id):
    """生成（或命中缓存）项目 AI 报告。返回 (report_dict, from_cache)。"""
    from web.index.models import ProjectAiReport
    from web.dashboard.controller.ai import PROJECT_SYSTEM_PROMPT, _build_project_user_msg
    from web.utils_ai import chat_json

    user_msg = _build_project_user_msg(project_id)
    if user_msg is None:
        return None, False
    fp = project_fingerprint(project_id, user_msg=user_msg,
                             system_prompt=PROJECT_SYSTEM_PROMPT)
    cached = ProjectAiReport.objects.filter(
        project_id=project_id, vuls_fingerprint=fp).first()
    if cached:
        try:
            return json.loads(cached.report_json), True
        except Exception:
            pass

    report = chat_json(
        [{"role": "system", "content": PROJECT_SYSTEM_PROMPT},
         {"role": "user", "content": user_msg}],
        temperature=0.3, max_tokens=8192, timeout=240)

    ProjectAiReport.objects.update_or_create(
        project_id=project_id,
        defaults={"report_json": json.dumps(report, ensure_ascii=False),
                  "vuls_fingerprint": fp})
    return report, False
