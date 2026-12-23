#!/usr/bin/env python
# encoding: utf-8
'''
@author: LoRexxar
@contact: lorexxar@gmail.com
@file: project.py
@time: 2021/7/20 15:50
@desc:

'''


import re
import ast
from datetime import datetime, timezone as dt_timezone
from collections import defaultdict

from django.contrib.auth.decorators import login_required
from django.http import JsonResponse, HttpResponseNotFound
from django.views.generic import TemplateView
from django.views import View
from django.shortcuts import render, redirect
from django.urls import reverse

from Kunlun_M.settings import SUPER_ADMIN
from Kunlun_M.const import VUL_LEVEL, VENDOR_VUL_LEVEL

from web.index.controller import login_or_token_required
from web.result_chains import chain_map
from web.task_results import current_analyses
from utils.utils import del_sensitive_for_config

from web.index.models import (ScanTask, ScanResultTask, Rules, NewEvilFunc,
                              Project, ProjectVendors, VendorVulns,
                              ResultAnalysis, search_project_by_name,
                              tasks_for_project_readonly,
                              resolve_tasks_project_ids_readonly,
                              task_run_time, TaintChain,
                              results_for_project_readonly,
                              canonical_result_project_map)
from web.status_contract import (task_status_key, task_status_label,
                                 unconfirmed_q, resolve_result_level_key,
                                 level_display, vendor_vul_id_from_path)


class ProjectListView(TemplateView):
    """展示当前用户的项目"""
    template_name = "dashboard/projects/projects_list.html"

    def get_context_data(self, **kwargs):
        context = super(ProjectListView, self).get_context_data(**kwargs)
        from django.core.paginator import Paginator
        from django.db.models import Count, F, OuterRef, Q, Subquery

        # 搜索项目
        search_project_name = ""
        if "project_name" in self.request.GET:
            search_project_name = self.request.GET['project_name']

        recent_sub = (ScanTask.objects.filter(project_id=OuterRef('pk'))
                      .order_by('-last_scan_time', '-id')
                      .values('last_scan_time')[:1])
        queryset = search_project_by_name(search_project_name).annotate(
            recent_scan_time=Subquery(recent_sub)).order_by(
            F('recent_scan_time').desc(nulls_last=True), '-id')
        paginator = Paginator(queryset, 50)
        page_obj = paginator.get_page(self.request.GET.get('p', 1))
        projects = list(page_obj.object_list)
        context['projects'] = projects
        context['page'] = page_obj.number
        context['max_page'] = paginator.num_pages
        context['page_range'] = list(paginator.page_range)
        context['search_project_name'] = search_project_name
        query_copy = self.request.GET.copy()
        query_copy.pop('p', None)
        context['query_string'] = query_copy.urlencode()

        ids = [project.id for project in projects]
        if not ids:
            return context
        missing_tasks = list(ScanTask.objects.filter(project_id=0).only(
            'id', 'project_id', 'target_path', 'source_archive', 'task_name',
            'last_scan_time', 'parameter_config', 'source_dir'))
        resolved_missing = (
            resolve_tasks_project_ids_readonly(missing_tasks)
            if missing_tasks else {})
        tasks_by_project = defaultdict(list)
        task_rows = list(ScanTask.objects.filter(
            project_id__in=ids).order_by('project_id', '-id').only(
            'id', 'project_id', 'last_scan_time', 'parameter_config',
            'source_dir', 'target_path'))
        for task in task_rows:
            if task.project_id in ids:
                tasks_by_project[task.project_id].append(task)
        for task in missing_tasks:
            pid = resolved_missing.get(task.pk)
            if pid in ids:
                tasks_by_project[pid].append(task)
        vendor_counts = dict(
            ProjectVendors.objects.filter(project_id__in=ids)
            .values('project_id').annotate(c=Count('id'))
            .values_list('project_id', 'c'))
        page_task_map = {}
        for pid, task_list in tasks_by_project.items():
            for task in task_list:
                page_task_map[task.pk] = task
        page_task_ids = set(page_task_map)
        candidate_results = list(ScanResultTask.objects.filter(
            is_active=1).filter(
            Q(scan_project_id__in=ids)
            | Q(scan_task_id__in=page_task_ids)).only(
            'id', 'scan_project_id', 'scan_task_id', 'verification_status',
            'language'))
        extra_task_ids = {row.scan_task_id for row in candidate_results
                          if row.scan_task_id not in page_task_map}
        if extra_task_ids:
            for task in ScanTask.objects.filter(
                    pk__in=extra_task_ids).only(
                    'id', 'project_id', 'target_path', 'source_archive',
                    'task_name'):
                page_task_map[task.pk] = task
        result_scope = canonical_result_project_map(
            candidate_results, page_task_map)
        result_agg = {}
        langs_by_project = defaultdict(list)
        lang_sets = defaultdict(set)
        for row in candidate_results:
            pid = result_scope.get(row.pk, 0)
            if pid not in ids:
                continue
            agg = result_agg.setdefault(pid, {
                'results_count': 0, 'tp_count': 0,
                'fp_count': 0, 'unconfirmed_count': 0})
            agg['results_count'] += 1
            if row.verification_status == 'tp':
                agg['tp_count'] += 1
            elif row.verification_status == 'fp':
                agg['fp_count'] += 1
            if (row.verification_status or '') in (
                    '', 'pending', 'unknown'):
                agg['unconfirmed_count'] += 1
            if row.language:
                lang_sets[pid].add(row.language)
        langs_by_project = {
            pid: sorted(values) for pid, values in lang_sets.items()}

        for project in projects:
            tasks = tasks_by_project.get(project.id, [])
            agg = result_agg.get(project.id, {})
            project.tasks_count = len(tasks)
            project.results_count = agg.get('results_count', 0)
            project.tp_count = agg.get('tp_count', 0)
            project.fp_count = agg.get('fp_count', 0)
            project.unconfirmed_count = agg.get('unconfirmed_count', 0)
            langs = langs_by_project.get(project.id, [])
            if not langs and tasks:
                latest = tasks[0]
                match = re.search(
                    r"'-lan',\s*'([^']+)'", latest.parameter_config or '')
                if match:
                    langs = [match.group(1)]
                else:
                    path = latest.source_dir or latest.target_path or ''
                    match2 = re.search(
                        r'/realworld_scan(?:_new)?/(\w+)/', path)
                    if match2:
                        langs = [match2.group(1)]
            project.languages = ', '.join(langs) if langs else '-'
            project.last_scan_time = (
                project.recent_scan_time
                or (tasks[0].last_scan_time if tasks else None))
            project.vendors_count = vendor_counts.get(project.id, 0)

        return context


class ProjectDetailView(View):
    """展示当前项目细节"""

    @staticmethod
    @login_or_token_required
    def get(request, project_id):
        project = Project.objects.filter(id=project_id).first()
        if not project:
            return HttpResponseNotFound('Project Not Found.')

        all_tasks = tasks_for_project_readonly(project.id)
        tasks = all_tasks[:20]
        taskresults = results_for_project_readonly(project.id)
        newevilfuncs = NewEvilFunc.objects.filter(project_id=project.id).all()
        pvs = ProjectVendors.objects.filter(project_id=project.id)

        # AI 分诊统计（深度接入：结论来自 ai_pipeline 落库数据）
        _all_vuls = list(taskresults)
        result_ids = [result.id for result in taskresults]
        explanations = current_analyses(result_ids)
        ai_stats = {
            'total': len(_all_vuls),
            'analyzed': sum(1 for v in _all_vuls if v.ai_verdict),
            'tp': sum(1 for v in _all_vuls if v.ai_verdict == 'tp'),
            'fp': sum(1 for v in _all_vuls if v.ai_verdict == 'fp'),
            'uncertain': sum(1 for v in _all_vuls if v.ai_verdict == 'uncertain'),
        }
        try:
            from web.index.models import AiTriageQueue
            q = AiTriageQueue.objects.filter(project_id=project_id).first()
            ai_stats['queue_status'] = q.status if q else ''
        except Exception:
            ai_stats['queue_status'] = ''
        if ai_stats['total'] and ai_stats['analyzed'] < ai_stats['total']:
            ai_stats['pct'] = int(ai_stats['analyzed'] * 100 / ai_stats['total'])
        else:
            ai_stats['pct'] = 100 if ai_stats['analyzed'] else 0

        # 扫描记录摘要：结果按最早可靠出现证据计数，不拿当前归属倒推新增。
        task_by_id = {task.id: task for task in all_tasks}
        receipts = defaultdict(set)
        chain_tasks = defaultdict(set)
        if result_ids:
            for rid, tid in ResultAnalysis.objects.filter(
                    result_id__in=result_ids).values_list(
                    'result_id', 'task_id'):
                if tid in task_by_id:
                    receipts[rid].add(tid)
            for rid, tid in TaintChain.objects.filter(
                    vul_result__in=result_ids).values_list(
                    'vul_result', 'scan_task'):
                if tid in task_by_id:
                    chain_tasks[rid].add(tid)
        first_counts = defaultdict(int)
        unknown_counts = defaultdict(int)
        successful_tasks = {
            tid: task for tid, task in task_by_id.items()
            if task.is_finished == 1}
        for result in taskresults:
            candidates = (set(receipts.get(result.id, set()))
                          | set(chain_tasks.get(result.id, set())))
            if result.scan_task_id in task_by_id:
                candidates.add(result.scan_task_id)
            candidates = {
                tid for tid in candidates
                if tid in successful_tasks}
            if not candidates:
                continue
            if len(candidates) == 1:
                first_counts[next(iter(candidates))] += 1
                continue
            timed = []
            for tid in candidates:
                when = task_run_time(task_by_id[tid])
                if when is not None:
                    timed.append((when, tid))
            if len(timed) != len(candidates):
                for tid in candidates:
                    unknown_counts[tid] += 1
                continue
            earliest = min(timed, key=lambda item: item[0])
            earliest_ids = [
                tid for when, tid in timed if when == earliest[0]]
            if len(earliest_ids) == 1:
                first_counts[earliest_ids[0]] += 1
            else:
                for tid in earliest_ids:
                    unknown_counts[tid] += 1
        scan_records = []
        for task in tasks:
            scan_records.append({
                'id': task.id,
                'task_name': task.task_name,
                'last_scan_time': task.last_scan_time,
                'status': int(task.is_finished),
                'status_key': task_status_key(task.is_finished),
                'status_label': task_status_label(task.is_finished),
                'results_count': first_counts.get(task.id, 0),
                'unknown_count': unknown_counts.get(task.id, 0),
            })

        # 加载漏洞链数据
        by_result = {}
        source_root = ''
        try:
            # 历史摘要仅展示最近的任务，不应用它限制当前结果的关联记录。
            finished = [task for task in all_tasks
                        if task.is_finished == 1]
            task_ids = {task.id for task in finished}
            by_result = chain_map(r for r in taskresults if r.scan_task_id in task_ids)
            latest = next((t for t in finished if t.id in task_ids), None)
            if latest:
                source_root = latest.source_dir or latest.target_path or ''
        except Exception as e:
            import logging
            logging.getLogger('django').warning('[chain] load chain data failed: %s', e)

        for taskresult in taskresults:
            taskresult.explanations = explanations.get((taskresult.scan_task_id, taskresult.id), [])
            taskresult.level = 0
            taskresult.vid = 0
            taskresult.chain_nodes = by_result.get((taskresult.scan_task_id, taskresult.id), [])
            taskresult.has_chain = len(taskresult.chain_nodes) > 0
        rules_map = {rule.svid: rule for rule in Rules.objects.filter(
            svid__in={item.cvi_id for item in taskresults}).only(
            'svid', 'level', 'rule_name')}
        vendor_vul_ids = []
        for item in taskresults:
            if item.cvi_id == '9999':
                vid = vendor_vul_id_from_path(item.vulfile_path)
                if vid is not None:
                    vendor_vul_ids.append(vid)
        vendor_vul_map = {
            vuln.id: vuln for vuln in VendorVulns.objects.filter(
                id__in=set(vendor_vul_ids))}
        for taskresult in taskresults:

            if taskresult.cvi_id == '9999':
                taskresult.rule_name = 'Vendor Vuln'
                vid = vendor_vul_id_from_path(taskresult.vulfile_path)
                vv = vendor_vul_map.get(vid) if vid is not None else None
                if vv:
                    taskresult.vulfile_path = "[{}]{}".format(
                        vv.vendor_name, vv.title)
                    level_key = resolve_result_level_key(
                        '9999', vendor_severity=vv.severity)
                    taskresult.level = level_display(level_key)
                    taskresult.level_key = level_key
                    taskresult.vid = vv.id
                else:
                    taskresult.level = '未知'
                    taskresult.level_key = 'unknown'
                    taskresult.vid = 0
                # 处理多个refer的显示问题
                references = []
                source_text = taskresult.source_code or ''
                if re.search(r'"http[^"]+"', source_text, re.I):
                    rs = re.findall(r'"http[^"]+"', source_text, re.I)
                    for r in rs:
                        references.append(r.strip('"'))
                else:
                    references = [source_text.strip('"')]
                taskresult.source_code = references

            else:
                r = rules_map.get(taskresult.cvi_id)
                level_key = resolve_result_level_key(
                    taskresult.cvi_id, r.level if r else None)
                taskresult.level = level_display(level_key)
                taskresult.level_key = level_key
                taskresult.rule_name = r.rule_name if r else taskresult.cvi_id

        if not project:
            return HttpResponseNotFound('Project Not Found.')
        else:
            # 构建 chain JSON 供前端使用
            chain_json_map = {}
            for tr in taskresults:
                if tr.has_chain:
                    chain_json_map[str(tr.id)] = tr.chain_nodes
            import json as _json
            # '\/' escape: 防 source_code 里的 '</script>' 提前终止 inline script 块
            chain_json = _json.dumps(chain_json_map, ensure_ascii=False).replace('/', '\\/')

            data = {
                'scan_records': scan_records,
                'ai_stats': ai_stats,
                'taskresults': taskresults,
                'newevilfuncs': newevilfuncs,
                'project': project,
                'project_vendors': pvs,
                'source_root': source_root,
                'chain_json': chain_json,
            }
            return render(request, 'dashboard/projects/project_detail.html', data)
