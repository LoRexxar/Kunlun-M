#!/usr/bin/env python
# -*- coding: utf-8 -*-

import json

from django.contrib.auth.decorators import login_required
from django.http import JsonResponse
from django.views.generic import TemplateView, View
from django.db.models import Count, Exists, F, OuterRef, Q

from web.index.models import (ResultAnalysis, ScanResultTask, ScanTask, Rules,
                              VendorVulns, Project, tasks_for_project_readonly,
                              resolve_tasks_project_ids_readonly,
                              canonical_result_project_map,
                              results_for_project_readonly)
from web.task_results import analysis_fields, current_analyses
from web.result_chains import chain_map, chain_summary
from web.index.models import get_and_check_scantask_project_id
from Kunlun_M.const import VUL_LEVEL
from web.status_contract import (unconfirmed_q, resolve_result_level_key,
                                 level_display, normalize_level_filter,
                                 rule_level_key, vendor_vul_id_from_path)


# 节点 label → 可读角色（链的首尾节点语义推断）
_SOURCE_LABELS = frozenset({'source', 'Source', 'SOURCE', 'NewScan'})
_SINK_LABELS = frozenset({'sink', 'Sink', 'SINK'})
_CALLER_LABELS = frozenset({'Function', 'Call', 'Caller', 'Return', 'Identifier', 'Statement', 'Expression'})


def _row_contested(r, index):
    """已判定行的模式争议检测：当前行的判定与同模式历史存在 >=20% 分歧时返回信息。"""
    from web.pattern_suggest import _norm_pattern
    d = index['exact'].get((r.cvi_id, _norm_pattern(r.source_code)))
    if d and d.get('status') == 'contested' and d.get('verdict') != r.verification_status:
        return {'major': d['verdict'], 'major_n': d['n'], 'minor_n': d.get('minor_n', 0),
                'recent_minor': d.get('recent_minor') or []}
    return None


class VulListView(TemplateView):
    """全局漏洞列表 — 跨任务查看所有漏洞"""
    template_name = 'dashboard/vuls/vuls_list.html'
    per_page = 50

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        request = self.request
        params = request.GET

        qs = ScanResultTask.objects.filter(is_active=True).only(
            'id', 'scan_task_id', 'cvi_id', 'language', 'vulfile_path',
            'source_code', 'result_type', 'is_unconfirm', 'linked_cve',
            'verification_status', 'ai_verdict', 'ai_confidence',
        )

        # 筛选
        lang = params.get('lang', '').strip()
        cvi = params.get('cvi', '').strip()
        level = params.get('level', '').strip()
        confirm = params.get('confirm', '').strip()
        search = params.get('q', '').strip()
        result_type = params.get('type', '').strip()
        project_id = params.get('project_id', '').strip()

        if lang:
            qs = qs.filter(language=lang)
        if cvi:
            qs = qs.filter(cvi_id=cvi)
        if confirm == 'tp':
            qs = qs.filter(verification_status='tp')
        elif confirm == 'fp':
            qs = qs.filter(verification_status='fp')
        elif confirm == 'unconfirmed':
            qs = qs.filter(unconfirmed_q('verification_status'))
        elif confirm == 'ai-tp':
            qs = qs.filter(ai_verdict='tp')
        elif confirm == 'ai-fp':
            qs = qs.filter(ai_verdict='fp')
        elif confirm == 'ai-unanalyzed':
            qs = qs.filter(ai_verdict='')
        elif confirm == 'ai-skip':
            # P3 判例已覆盖、待人工两击确认的队列
            qs = qs.filter(ai_verdict='skip')
        elif confirm == 'ai-disagree':
            # AI 与人工标注打架：需要人裁决的分歧清单
            qs = qs.filter(ai_verdict__in=('tp', 'fp'),
                           verification_status__in=('tp', 'fp')
                           ).exclude(ai_verdict=F('verification_status'))
        if result_type:
            matches = ResultAnalysis.objects.filter(result_id=OuterRef('pk'),
                task_id=OuterRef('scan_task_id'), analysis__icontains=result_type)
            qs = qs.filter(Q(result_type__icontains=result_type) | Exists(matches))
        if project_id:
            try:
                pid_value = int(project_id)
            except (TypeError, ValueError):
                qs = qs.none()
            else:
                project_result_ids = [
                    row.pk for row in results_for_project_readonly(pid_value)]
                qs = qs.filter(pk__in=project_result_ids)
        if search:
            qs = qs.filter(
                Q(vulfile_path__icontains=search)
                | Q(source_code__icontains=search)
                | Q(cvi_id__icontains=search)
                | Q(linked_cve__icontains=search)
            )

        # 等级筛选
        if level:
            level_key = normalize_level_filter(level)
            if not level_key:
                qs = qs.none()
            else:
                rule_rows = list(Rules.objects.all().only('svid', 'level'))
                known_svids = {r.svid for r in rule_rows}
                matching_svids = [
                    r.svid for r in rule_rows
                    if rule_level_key(r.level) == level_key]
                parts = []
                if matching_svids:
                    parts.append(Q(cvi_id__in=matching_svids))
                component_rows = list(qs.filter(cvi_id='9999').values_list(
                    'id', 'vulfile_path'))
                vendor_ids = {
                    vid for vid in (
                        vendor_vul_id_from_path(path)
                        for _rid, path in component_rows)
                    if vid is not None}
                vendor_severity = {
                    vuln['id']: vuln['severity']
                    for vuln in VendorVulns.objects.filter(
                        id__in=vendor_ids).values('id', 'severity')}
                matching_components = []
                for rid, path in component_rows:
                    vid = vendor_vul_id_from_path(path)
                    severity = vendor_severity.get(vid)
                    if resolve_result_level_key(
                            '9999', vendor_severity=severity) == level_key:
                        matching_components.append(rid)
                if matching_components:
                    parts.append(Q(pk__in=matching_components))
                if level_key == 'unknown':
                    unknown_svids = [
                        r.svid for r in rule_rows
                        if rule_level_key(r.level) == 'unknown']
                    if unknown_svids:
                        parts.append(Q(cvi_id__in=unknown_svids))
                    parts.append(
                        ~Q(cvi_id__in=known_svids) & ~Q(cvi_id='9999'))
                if not parts:
                    qs = qs.none()
                else:
                    condition = parts[0]
                    for extra in parts[1:]:
                        condition |= extra
                    qs = qs.filter(condition)

        total = qs.count()

        # 分页
        page = int(params.get('p', 1))
        if page < 1:
            page = 1
        max_page = max(1, (total + self.per_page - 1) // self.per_page)
        if page > max_page:
            page = max_page

        # 结论回馈呈现：按规则可信度分层排序（tp-heavy 规则置顶 / fp-heavy 沉底），同层内新者优先。
        # 引擎照常全量产出（可复现性不破坏），只在呈现层重排。
        from web.pattern_suggest import rule_credibility
        _cred = rule_credibility()

        def _sort_key(r):
            tier = _cred.get(r.cvi_id, (1, None, 0))[0]
            return (tier, -r.id)

        all_ids = list(qs.values_list('id', 'cvi_id'))
        all_ids.sort(key=lambda x: (_cred.get(x[1], (1, None, 0))[0], -x[0]))
        page_ids = [i for i, _ in all_ids[(page - 1) * self.per_page: page * self.per_page]]
        rows = list(ScanResultTask.objects.filter(id__in=page_ids))
        explanations = current_analyses(page_ids)
        rows.sort(key=lambda r: page_ids.index(r.id))

        # 批量获取规则信息
        cvi_set = set(r.cvi_id for r in rows if r.cvi_id != '9999')
        rules_map = {}
        for r in Rules.objects.filter(svid__in=cvi_set).only('svid', 'rule_name', 'level'):
            rules_map[r.svid] = r
        vendor_ids = {
            vid for vid in (
                vendor_vul_id_from_path(r.vulfile_path)
                for r in rows if r.cvi_id == '9999')
            if vid is not None}
        vendor_severity_map = {
            vuln['id']: vuln['severity']
            for vuln in VendorVulns.objects.filter(
                id__in=vendor_ids).values('id', 'severity')}

        # 批量获取传播链（含 source_code 和 vid）
        by_result = chain_map(rows, list_view=True)

        # 批量获取项目名
        task_ids = list(set(r.scan_task_id for r in rows))
        task_project_map = {}
        # P3: 模式判例建议索引（一次构建，页内逐行查询）
        from web.pattern_suggest import build_suggestion_index, suggest_for
        _sugg_index = build_suggestion_index()

        page_tasks = list(ScanTask.objects.filter(
            id__in=task_ids).only(
            'id', 'project_id', 'task_name', 'target_path',
            'source_archive'))
        resolved_projects = (
            resolve_tasks_project_ids_readonly(page_tasks)
            if any(not task.project_id for task in page_tasks) else {})
        for t in page_tasks:
            task_project_map[t.id] = t
        canonical_scope = canonical_result_project_map(rows, task_project_map)

        project_cache = {}
        def get_project_name(pid):
            if pid not in project_cache:
                p = Project.objects.filter(id=pid).first()
                project_cache[pid] = p.project_name if p else '-'
            return project_cache[pid]

        # 构建结果列表
        results = []
        for r in rows:
            rule = rules_map.get(r.cvi_id)
            vendor_severity = None
            if r.cvi_id == '9999':
                vid = vendor_vul_id_from_path(r.vulfile_path)
                vendor_severity = vendor_severity_map.get(vid)
            level_key = resolve_result_level_key(
                r.cvi_id, rule.level if rule else None,
                vendor_severity=vendor_severity)
            level_str = level_display(level_key)
            rule_name = (rule.rule_name if rule
                         else ('Vendor Vuln' if r.cvi_id == '9999' else r.cvi_id))

            chains = by_result.get((r.scan_task_id, r.id), [])

            task_info = task_project_map.get(r.scan_task_id)
            project_id_val = canonical_scope.get(r.id, 0)
            project_name = (
                get_project_name(project_id_val)
                if project_id_val else '-')
            task_name = task_info.task_name if task_info else '-'
            results.append({
                'id': r.id,
                'scan_task_id': r.scan_task_id,
                'task_name': task_name,
                'project_id': project_id_val,
                'project_name': project_name,
                'cvi_id': r.cvi_id,
                'language': r.language,
                'vulfile_path': r.vulfile_path,
                'source_code': r.source_code,
                **analysis_fields(r.result_type, explanations.get((r.scan_task_id, r.id), [])),
                'rule_name': rule_name,
                'level': level_str,
                'level_key': level_key,
                'level_lower': level_str.lower(),
                'is_unconfirm': r.is_unconfirm,
                'verification_status': r.verification_status,
                'ai_verdict': r.ai_verdict,
                'ai_confidence': r.ai_confidence,
                'ai_reasoning': (r.ai_reasoning or '')[:300],
                'ai_fix': (r.ai_fix or '')[:200],
                'ai_disagreed': bool(
                    r.ai_verdict in ('tp', 'fp')
                    and r.verification_status in ('tp', 'fp')
                    and r.ai_verdict != r.verification_status
                ),
                'chain_summary': chain_summary(chains),
                # '</script>' 会提前终止宿主 <script> 块 → 拆开斜杠（JSON/JS 均合法）
                'chain_nodes_json': json.dumps(chains, ensure_ascii=False).replace('</script>', '<\\/script>').replace('</Script>', '<\\/Script>').replace('</SCRIPT>', '<\\/SCRIPT>'),
                'has_chain': len(chains) > 0,
                'suggest': suggest_for(r, _sugg_index) if not r.verification_status else None,
                'is_skip': r.ai_verdict == 'skip',
                'row_contested': _row_contested(r, _sugg_index),
                'skip_reason': (r.ai_reasoning or '') if r.ai_verdict == 'skip' else '',
                'linked_cve': r.linked_cve or '',
                'cred': _cred.get(r.cvi_id),
            })

        ctx['results'] = results
        ctx['total'] = total
        ctx['page'] = page
        ctx['max_page'] = max_page
        ctx['page_range'] = range(1, max_page + 1)

        # 获取语言/CVI 选项
        ctx['languages'] = sorted(
            ScanResultTask.objects.filter(is_active=True)
            .values_list('language', flat=True).distinct()
        )
        ctx['cvi_ids'] = sorted(
            ScanResultTask.objects.filter(is_active=True)
            .values_list('cvi_id', flat=True).distinct()
        )

        # 保留筛选参数
        ctx['f_lang'] = lang
        ctx['f_cvi'] = cvi
        ctx['f_level'] = level
        ctx['f_confirm'] = confirm
        ctx['ai_pending_count'] = ScanResultTask.objects.filter(is_active=1, ai_verdict='').count()
        ctx['ai_skip_count'] = ScanResultTask.objects.filter(is_active=1, ai_verdict='skip').count()
        ctx['ai_disagree_count'] = ScanResultTask.objects.filter(
            is_active=1, ai_verdict__in=('tp', 'fp'),
            verification_status__in=('tp', 'fp')
        ).exclude(ai_verdict=F('verification_status')).count()
        ctx['ai_fp_count'] = ScanResultTask.objects.filter(
            is_active=1, ai_verdict='fp'
        ).exclude(verification_status__in=['tp', 'fp']).count()
        ctx['f_type'] = result_type
        ctx['type_options'] = [
            ('sql', 'SQL 注入'), ('xss', 'XSS'), ('command', '命令注入'),
            ('file', '文件操作'), ('ssrf', 'SSRF'), ('unserialize', '反序列化'),
            ('include', '文件包含'), ('upload', '上传'), ('eval', '代码执行'),
        ]
        ctx['f_q'] = search
        ctx['f_project_id'] = project_id

        return ctx


class VulCveMarkView(View):
    """CVE 关联标记/取消 (POST: vul_id, cve).

    cve 传空 = 取消关联。只接受 CVE-YYYY-NNNN+ 形态。返回 JSON。
    只动 linked_cve/linked_cve_by 两列（queryset.update 绕过 save() 的
    去重/翻转逻辑），不触碰 verification 状态。"""

    def post(self, request):
        import re as _re
        try:
            vul_id = int(request.POST.get('vul_id', '0'))
        except (TypeError, ValueError):
            return JsonResponse({'ok': False, 'msg': 'bad vul_id'})
        cve = (request.POST.get('cve') or '').strip().upper()
        if cve and not _re.fullmatch(r'CVE-\d{4}-\d{4,10}', cve):
            return JsonResponse({'ok': False, 'msg': 'CVE 编号格式应为 CVE-YYYY-NNNN...'})

        r = ScanResultTask.objects.filter(id=vul_id).first()
        if not r:
            return JsonResponse({'ok': False, 'msg': '漏洞不存在'})
        marked_by = (request.user.username if request.user.is_authenticated else 'anon') if cve else ''
        ScanResultTask.objects.filter(id=vul_id).update(
            linked_cve=cve,
            linked_cve_by=marked_by,
        )
        return JsonResponse({'ok': True, 'cve': cve})
