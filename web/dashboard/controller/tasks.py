#!/usr/bin/env python
# -*- coding: utf-8 -*-
# @Time    : 2018/3/2 15:15
# @Author  : LoRexxar
# @File    : tasks.py
# @Contact : lorexxar@gmail.com

import ast
import re
import os
import json
import zipfile
from types import SimpleNamespace

from django.contrib.auth.decorators import login_required
from django.db import transaction
from django.http import JsonResponse, HttpResponseNotFound
from django.views.generic import TemplateView
from django.views import View
from django.shortcuts import render, redirect
from django.utils import timezone

from Kunlun_M.settings import SUPER_ADMIN
from Kunlun_M.const import VENDOR_VUL_LEVEL, VUL_LEVEL
from Kunlun_M import settings

from web.index.controller import login_or_token_required
from utils.utils import del_sensitive_for_config

from web.index.models import ScanTask, VendorVulns, Rules, FrameworkTamper, NewEvilFunc, Project, ScanResultTask
from web.index.models import (get_and_check_scantask_project_id,
                              get_scantask_project_id_readonly,
                              get_and_check_evil_func, check_and_new_project_id,
                              resolve_tasks_project_ids_readonly)
from web.task_results import SCOPE_NOTE, task_result_counts, task_rows
from web.status_contract import (filter_task_status, task_status_counts,
                                 task_status_key, task_status_label,
                                 resolve_result_level_key, level_display,
                                 vendor_vul_id_from_path)


class TaskListView(TemplateView):
    """展示当前用户的任务"""
    template_name = "dashboard/tasks/tasks_list.html"

    def get_context_data(self, **kwargs):
        context = super(TaskListView, self).get_context_data(**kwargs)
        from django.core.paginator import Paginator
        from django.db.models import Count, Q

        base_qs = ScanTask.objects.all().order_by('-id')
        status_raw = (self.request.GET.get('status')
                      or self.request.GET.get('st') or '')
        base_qs = filter_task_status(base_qs, status_raw)
        search_q = (self.request.GET.get('q')
                    or self.request.GET.get('task_name') or '').strip()
        if search_q:
            base_qs = base_qs.filter(task_name__icontains=search_q)
        paginator = Paginator(base_qs, 50)
        page_obj = paginator.get_page(self.request.GET.get('p', 1))
        rows = list(page_obj.object_list)

        # 批量获取每个任务的扫描结果：总数 + 已确认数
        task_ids = [t.id for t in rows]
        project_ids = resolve_tasks_project_ids_readonly(rows)
        counts = task_result_counts(task_ids, tasks=rows,
                                    project_ids=project_ids)
        project_names = dict(Project.objects.filter(
            pk__in={pid for pid in project_ids.values() if pid}).values_list(
            'id', 'project_name'))

        # 状态计数（快速过滤 chips 用）
        status_counts = task_status_counts(ScanTask.objects.all())
        context['st_running'] = status_counts['running']
        context['st_queued'] = status_counts['pending']
        context['st_done'] = status_counts['success']
        context['st_failed'] = status_counts['failed']

        context['tasks'] = rows

        context['page'] = page_obj.number
        context['max_page'] = paginator.num_pages
        context['page_range'] = list(paginator.page_range)
        query_copy = self.request.GET.copy()
        query_copy.pop('p', None)
        context['query_string'] = query_copy.urlencode()
        context['status_filter'] = status_raw
        context['search_q'] = search_q

        for task in context['tasks']:
            task.is_finished = int(task.is_finished)
            task.parameter_config = del_sensitive_for_config(task.parameter_config)
            task.result_count, task.verified_count = counts.get(task.id, (0, 0))

            project_id = project_ids.get(task.id, 0)
            task.project_name = project_names.get(project_id, '-')
            task.display_project_id = project_id if project_id else None
            task.stored_project_id = task.project_id
            task.status_key = task_status_key(task.is_finished)
            task.status_label = task_status_label(task.is_finished)

            # 预计算耗时（秒）与是否运行中（模板无减法）
            task.is_running = (task.is_finished == 2)
            task.elapsed_sec = ''
            if task.started_at:
                end = task.finished_at if task.finished_at else timezone.now()
                task.elapsed_sec = max(0, int((end - task.started_at).total_seconds()))

        return context


class TaskNewView(View):
    def get(self, request):
        max_mb = int(getattr(settings, "WEB_UPLOAD_MAX_MB", 50))
        allowed_paths = getattr(settings, "WEB_SCAN_ALLOWED_PATHS", [])
        path_scan_disabled = not bool(allowed_paths)
        return render(request, "dashboard/tasks/task_upload.html", {
            "error_message": "",
            "max_mb": max_mb,
            "path_scan_disabled": path_scan_disabled,
        })

    def post(self, request):
        if "archive" not in request.FILES:
            max_mb = int(getattr(settings, "WEB_UPLOAD_MAX_MB", 50))
            return render(request, "dashboard/tasks/task_upload.html", {"error_message": "请先选择 zip 文件。", "max_mb": max_mb})

        archive = request.FILES.get("archive", None)
        if not archive:
            max_mb = int(getattr(settings, "WEB_UPLOAD_MAX_MB", 50))
            return render(request, "dashboard/tasks/task_upload.html", {"error_message": "请先选择 zip 文件。", "max_mb": max_mb})

        max_bytes = int(getattr(settings, "WEB_UPLOAD_MAX_MB", 50)) * 1024 * 1024
        if hasattr(archive, "size") and archive.size and int(archive.size) > max_bytes:
            max_mb = int(getattr(settings, "WEB_UPLOAD_MAX_MB", 50))
            return render(request, "dashboard/tasks/task_upload.html", {"error_message": "文件过大，已超过 {}MB。".format(max_mb), "max_mb": max_mb})

        filename = getattr(archive, "name", "") or ""
        if not filename.lower().endswith(".zip"):
            max_mb = int(getattr(settings, "WEB_UPLOAD_MAX_MB", 50))
            return render(request, "dashboard/tasks/task_upload.html", {"error_message": "仅支持 .zip 文件。", "max_mb": max_mb})

        task_name = os.path.splitext(os.path.basename(filename))[0] or "web_upload"

        task = ScanTask(
            task_name=task_name,
            target_path="",
            parameter_config=repr(["web", "upload", filename]),
            is_finished=4,
            source_type="upload",
            options_json=json.dumps({}, ensure_ascii=False),
            created_at=timezone.now(),
            last_scan_time=timezone.now(),
        )
        task.save()

        task_dir = os.path.join(settings.PACKAGE_PATH, str(task.id))
        upload_path = os.path.join(task_dir, "upload.zip")
        extract_root = os.path.join(task_dir, "src")
        try:
            if not os.path.isdir(task_dir):
                os.makedirs(task_dir, exist_ok=True)
            with open(upload_path, "wb") as f:
                for chunk in archive.chunks():
                    f.write(chunk)
            self._safe_extract_zip(upload_path, extract_root)
        except Exception as e:
            task.is_finished = 0
            task.finished_at = timezone.now()
            task.error_message = str(e)[:2000]
            task.exit_code = -1
            task.save()
            return redirect("dashboard:task_detail", task_id=task.id)

        scan_dir = self._pick_scan_root(extract_root)
        task.target_path = scan_dir
        task.source_archive = upload_path
        task.source_dir = scan_dir
        task.save()

        return redirect("dashboard:task_config", task_id=task.id)

    @staticmethod
    def _pick_scan_root(extract_root):
        try:
            children = [p for p in os.listdir(extract_root) if p not in [".", ".."]]
        except Exception:
            return extract_root

        if len(children) != 1:
            return extract_root

        only = os.path.join(extract_root, children[0])
        if os.path.isdir(only):
            return only
        return extract_root

    @staticmethod
    def _safe_extract_zip(zip_path, dest_dir):
        abs_dest = os.path.abspath(dest_dir)
        if not os.path.isdir(abs_dest):
            os.makedirs(abs_dest, exist_ok=True)

        with zipfile.ZipFile(zip_path) as zf:
            for info in zf.infolist():
                name = info.filename
                if not name:
                    continue
                if name.endswith("/") or name.endswith("\\"):
                    continue

                joined = os.path.abspath(os.path.join(abs_dest, name))
                if not (joined == abs_dest or joined.startswith(abs_dest + os.sep)):
                    raise ValueError("Unsafe zip entry.")

                parent = os.path.dirname(joined)
                if not os.path.isdir(parent):
                    os.makedirs(parent, exist_ok=True)

                with zf.open(info) as src, open(joined, "wb") as dst:
                    while True:
                        chunk = src.read(1024 * 1024)
                        if not chunk:
                            break
                        dst.write(chunk)


class TaskConfigView(View):
    def get(self, request, task_id):
        task = ScanTask.objects.filter(id=task_id).first()
        if not task:
            return HttpResponseNotFound("Task Not Found.")

        opts = {}
        try:
            opts = json.loads(task.options_json) if task.options_json else {}
        except Exception:
            opts = {}

        options = {
            "language": (opts.get("language", "") or "").strip(),
            "special_rules": (opts.get("special_rules", "") or "").strip(),
            "tamper_name": (opts.get("tamper_name", "") or "").strip(),
            "black_path": (opts.get("black_path", "") or "").strip(),
            "unconfirm": int(opts.get("unconfirm", 0) or 0),
            "unprecom": int(opts.get("unprecom", 0) or 0),
            "no_cache": int(opts.get("no_cache", 0) or 0),
            "without_vendor": int(opts.get("without_vendor", 0) or 0),
        }

        archive_name = os.path.basename(task.source_archive) if task.source_archive else ""
        project = Project.objects.filter(id=task.project_id).first()
        project_des = project.project_des if project and project.project_des else ""
        vendor_globally_off = not bool(getattr(settings, "WITH_VENDOR", False))

        # 获取可用 tamper 列表供下拉选择
        tamper_names = list(FrameworkTamper.objects.values_list('name', flat=True).order_by('name'))

        data = {
            "task": task,
            "options": options,
            "archive_name": archive_name,
            "project": project,
            "project_des": project_des,
            "vendor_globally_off": vendor_globally_off,
            "tamper_names": tamper_names,
            "error_message": "",
        }
        return render(request, "dashboard/tasks/task_config.html", data)

    def post(self, request, task_id):
        task = ScanTask.objects.filter(id=task_id).first()
        if not task:
            return HttpResponseNotFound("Task Not Found.")

        if not task.target_path or not (task.is_finished == 4 or (task.is_finished == 3 and task.options_json == "{}")):
            return redirect("dashboard:task_detail", task_id=task.id)

        task_name = (request.POST.get("task_name", "") or "").strip()
        if not task_name:
            task_name = task.task_name

        project_des = (request.POST.get("description", "") or "").strip()
        project_id = None
        project_raw = (request.POST.get("project_id", "") or "").strip()
        if project_raw:
            try:
                project_id = int(project_raw)
            except (TypeError, ValueError):
                return HttpResponseNotFound("Project Not Found.")
            if not Project.objects.filter(pk=project_id).exists():
                return HttpResponseNotFound("Project Not Found.")

        options = {
            "language": (request.POST.get("language", "") or "").strip(),
            "special_rules": (request.POST.get("special_rules", "") or "").strip(),
            "tamper_name": (request.POST.get("tamper_name", "") or "").strip(),
            "black_path": (request.POST.get("black_path", "") or "").strip(),
            "unconfirm": 1 if (request.POST.get("unconfirm", "") or "").strip() else 0,
            "no_cache": 1 if request.POST.get("no_cache") == "1" else 0,
            "unprecom": 1 if (request.POST.get("unprecom", "") or "").strip() else 0,
            "without_vendor": 1 if (request.POST.get("without_vendor", "") or "").strip() else 0,
        }

        with transaction.atomic():
            from web.index.models import lock_task, decide_project_change
            current = lock_task(task.pk)
            target = current.project_id if project_id is None else project_id
            projects = list(Project.objects.select_for_update().filter(
                pk__in=[current.project_id,target]).order_by('pk').values_list('pk',flat=True))
            if (current.project_id!=task.project_id or current.project_id not in projects
                    or target not in projects or (current.project_id!=target and
                    decide_project_change(current,target,['project_id']))):
                return redirect("dashboard:task_detail",task_id=task.pk)
            updates = dict(task_name=task_name, options_json=json.dumps(options, ensure_ascii=False),
                           last_scan_time=timezone.now(), is_finished=3)
            if project_id is not None:
                updates['project_id'] = project_id
            updated = ScanTask.objects.filter(
                pk=task.pk, is_finished=task.is_finished, options_json=task.options_json,
                started_at=None, pid=None, target_path=task.target_path,
            ).update(**updates)
            if not updated:
                return redirect("dashboard:task_detail", task_id=task.pk)
            origin_label = {"upload": "Upload", "path": "Local"}.get(task.source_type, "Unknown")
            if not check_and_new_project_id(task.id, task_name, origin_label, project_des=project_des):
                transaction.set_rollback(True)
                return redirect("dashboard:task_detail",task_id=task.pk)

        from web.index.scan_dispatcher import try_dispatch
        try_dispatch()

        return redirect("dashboard:task_detail", task_id=task.id)


class TaskDetailView(View):
    """展示当前任务细节"""

    @staticmethod
    @login_or_token_required
    def get(request, task_id):
        from web.task_results import read_task, task_chains
        task = read_task(request, task_id)
        if not task:
            return HttpResponseNotFound('找不到对应任务版本')
        visit_token = ""

        if 'token' in request.GET:
            visit_token = request.GET['token']

        project_id = get_scantask_project_id_readonly(task)
        project = Project.objects.filter(id=project_id).first()

        taskresults = [SimpleNamespace(**row) for row in task_rows(task)] if task.is_finished == 1 or task.current_publication_id else []
        newevilfuncs = get_and_check_evil_func(task.id)

        # 加载漏洞链数据
        chain_map = {}
        try:
            from web.index.models import TaintChain
            srt_ids = [tr.id for tr in taskresults]
            for tc in task_chains(task, srt_ids):
                chain_map.setdefault(tc.vul_result, []).append({
                    'type': tc.node_label,
                    'content': tc.node_name or '',
                    'path': tc.file_path or '',
                    'lineno': str(tc.lineno or ''),
                    'source': tc.source_code or '',
                    'vid': tc.vid,
                })
        except Exception as e:
            import logging
            logging.getLogger('django').warning('[chain] load chain data failed: %s', e)

        task.is_finished = int(task.is_finished)
        task.parameter_config = del_sensitive_for_config(task.parameter_config)

        # 确定 source_root 用于路径截断
        source_root = task.source_dir or task.target_path or ''
        rules = {r.svid: r for r in Rules.objects.filter(
            svid__in={item.cvi_id for item in taskresults}).only('svid', 'level', 'rule_name')}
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
            taskresult.level = 0
            taskresult.chain_nodes = chain_map.get(taskresult.id, [])
            taskresult.has_chain = len(taskresult.chain_nodes) > 0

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
                r = rules.get(taskresult.cvi_id)
                level_key = resolve_result_level_key(
                    taskresult.cvi_id, r.level if r else None)
                taskresult.level = level_display(level_key)
                taskresult.level_key = level_key
                taskresult.rule_name = r.rule_name if r else taskresult.cvi_id

        # AI 分诊统计（任务维度，来自 ai_pipeline 落库数据）
        _vlist = list(taskresults)
        ai_stats = {
            'total': len(_vlist),
            'analyzed': sum(1 for v in _vlist if v.ai_verdict),
            'tp': sum(1 for v in _vlist if v.ai_verdict == 'tp'),
            'fp': sum(1 for v in _vlist if v.ai_verdict == 'fp'),
            'uncertain': sum(1 for v in _vlist if v.ai_verdict == 'uncertain'),
        }
        ai_stats['pct'] = int(ai_stats['analyzed'] * 100 / ai_stats['total']) if ai_stats['total'] else 0
        ai_stats['pending'] = ai_stats['total'] - ai_stats['analyzed']

        # 构建 chain JSON 供前端使用
        chain_json_map = {}
        for tr in taskresults:
            if tr.has_chain:
                chain_json_map[str(tr.id)] = tr.chain_nodes
        import json as _json
        # '\/' escape: 防 source_code 里的 '</script>' 提前终止 inline script 块
        chain_json = _json.dumps(chain_json_map, ensure_ascii=False).replace('/', '\\/')

        if not task:
            return HttpResponseNotFound('Task Not Found.')
        else:
            data = {
                'task': task,
                'taskresults': taskresults,
                'scope_note': SCOPE_NOTE,
                'newevilfuncs': newevilfuncs,
                'visit_token': visit_token,
                'project': project,
                'source_root': source_root,
                'chain_json': chain_json,
                'ai_stats': ai_stats,
            }
            return render(request, 'dashboard/tasks/task_detail.html', data)


class TaskPathView(View):
    """通过服务器本地路径创建扫描任务"""

    def post(self, request):
        allowed_paths = getattr(settings, "WEB_SCAN_ALLOWED_PATHS", [])
        if not allowed_paths:
            return render(request, "dashboard/tasks/task_upload.html", {
                "error_message": "",
                "max_mb": int(getattr(settings, "WEB_UPLOAD_MAX_MB", 50)),
                "path_scan_disabled": True,
                "path_error": "本地路径扫描未启用。请在 settings.py 中配置 WEB_SCAN_ALLOWED_PATHS。",
            })

        target_path = (request.POST.get("target_path", "") or "").strip()
        if not target_path:
            return render(request, "dashboard/tasks/task_upload.html", {
                "error_message": "",
                "max_mb": int(getattr(settings, "WEB_UPLOAD_MAX_MB", 50)),
                "path_scan_disabled": False,
                "path_error": "请输入项目路径",
                "submitted_path": target_path,
            })

        target_path = os.path.abspath(os.path.expanduser(target_path))

        if not os.path.isdir(target_path):
            return render(request, "dashboard/tasks/task_upload.html", {
                "error_message": "",
                "max_mb": int(getattr(settings, "WEB_UPLOAD_MAX_MB", 50)),
                "path_scan_disabled": False,
                "path_error": "路径不存在或不是目录: {}".format(target_path),
                "submitted_path": request.POST.get("target_path", ""),
            })

        if "*" not in allowed_paths:
            real_path = os.path.realpath(target_path)
            matched = False
            for allowed_dir in allowed_paths:
                real_allowed = os.path.realpath(os.path.abspath(allowed_dir))
                if real_path == real_allowed or real_path.startswith(real_allowed + os.sep):
                    matched = True
                    break
            if not matched:
                return render(request, "dashboard/tasks/task_upload.html", {
                    "error_message": "",
                    "max_mb": int(getattr(settings, "WEB_UPLOAD_MAX_MB", 50)),
                    "path_scan_disabled": False,
                    "path_error": "路径不在允许的扫描范围内。允许的目录: {}".format(", ".join(allowed_paths)),
                    "submitted_path": request.POST.get("target_path", ""),
                })

        task_name = (request.POST.get("task_name", "") or "").strip()
        if not task_name:
            task_name = os.path.basename(target_path.rstrip(os.sep)) or "unnamed"

        task = ScanTask(
            task_name=task_name,
            target_path=target_path,
            parameter_config=repr(["web", "path", target_path]),
            is_finished=4,
            source_type="path",
            options_json=json.dumps({}, ensure_ascii=False),
            created_at=timezone.now(),
            last_scan_time=timezone.now(),
        )
        task.save()

        return redirect("dashboard:task_config", task_id=task.id)
