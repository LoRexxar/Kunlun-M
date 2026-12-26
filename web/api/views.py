#!/usr/bin/env python
# -*- coding: utf-8 -*-
# @Time    : 2018/7/26 16:38
# @Author  : LoRexxar
# @File    : views.py
# @Contact : lorexxar@gmail.com

import os
from functools import wraps
import json

from django.shortcuts import HttpResponse
from django.http import JsonResponse
from django.contrib.auth.decorators import login_required

from web.index.controller import login_or_token_required, api_token_required
from django.views import View
from django.views.decorators.csrf import csrf_exempt
from django.utils.decorators import method_decorator
from django.db import transaction
from django.db.models import Count
from django.urls import reverse
from django.utils import timezone

from web.index.models import (ScanTask, VendorVulns, Rules, Project,
                              ProjectVendors, ScanResultTask,
                              TaskVendorSnapshot, md5)
from web.index.models import (get_and_check_scantask_project_id,
                              get_scantask_project_id_readonly)
from web.task_results import read_task as _read_task, task_chains
from web.task_results import SCOPE_NOTE, analysis_fields, current_analyses, task_queryset, task_row, task_rows
from core.vendors import get_project_vendor_by_name, get_vendor_vul_by_name

from Kunlun_M.settings import LOGS_PATH
from web.status_contract import (task_status_counts, rule_level_name,
                                 resolve_result_level_key, level_label_from_key,
                                 vendor_vul_id_from_path, LEVEL_ORDER)


def index(request):
    return HttpResponse("Nothing here.")


class TaskListApiView(View):
    """展示当前任务列表"""

    @staticmethod
    @api_token_required
    def get(request):

        scantasks = ScanTask.objects.all().order_by('-id')
        scantaskidlist = []

        for scantask in scantasks:
            scantaskdata = {
                "id": scantask.id,
                "taskname": scantask.task_name,
                "is_finished": scantask.is_finished,
            }

            scantaskidlist.append(scantaskdata)

        scantasklist = {"code": 200, "status": True, "message": scantaskidlist}

        return JsonResponse(scantasklist)


class TaskDetailApiView(View):
    """展示当前任务细节"""

    @staticmethod
    @api_token_required
    def get(request, task_id):
        scantask = ScanTask.objects.filter(id=task_id).values()

        return JsonResponse({"code": 200, "status": True, "message":  list(scantask)})


TASK_STATES = {-1: "failed", 0: "failed", 1: "success", 2: "running", 3: "queued", 4: "draft"}


def _unavailable(task):
    if task is None:
        return JsonResponse({"code": 404, "status": False, "message": "Task not found."})
    return JsonResponse({"code": 403, "status": False, "message": "Task {} not finished.".format(task.pk),
                         "task_status": TASK_STATES.get(task.is_finished, "unknown")})


def _requested_project(request):
    raw = (request.POST.get("project_id", "") or "").strip()
    if not raw:
        return 0, None
    try:
        project_id = int(raw)
    except (TypeError, ValueError):
        return None, JsonResponse({"code": 400, "status": False, "message": "project_id invalid."})
    if not Project.objects.filter(pk=project_id).exists():
        return None, JsonResponse({"code": 404, "status": False, "message": "Project not found."})
    return project_id, None


class TaskResultApiView(View):
    """展示当前任务所有结果细节"""

    @staticmethod
    @api_token_required
    def get(request, task_id):
        scantask = _read_task(request, task_id)

        if not scantask or (scantask.is_finished != 1 and not scantask.display_publication_id):
            return _unavailable(scantask)

        return JsonResponse({"code": 200, "status": True, "message": task_rows(scantask), "publication_id":scantask.display_publication_id,
                             "scope_note": SCOPE_NOTE,
                             "summary_scope": "任务当时证据与说明（历史任务保留当时的说明）",
                             "verification_scope": "项目当前人工判定（同一结果跨任务共享）",
                             "project_active_scope": "项目当前活跃存量不等于本任务明细"})


class TaskResultDetailApiView(View):
    """指定任务结果细节"""

    @staticmethod
    @api_token_required
    def get(request, result_id, task_id=None):
        task_id = task_id if task_id is not None else request.GET.get('task_id')
        if task_id not in (None, '') or 'publication_id' in request.GET:
            task = _read_task(request, task_id or None)
            if not task or (task.is_finished != 1 and not task.display_publication_id):
                return _unavailable(task)
            row = task_row(task, result_id)
            if row is None:
                return JsonResponse({"code": 403, "status": False,
                                     "message": "TaskResult {} not exist.".format(result_id)})
            return JsonResponse({"code": 200, "status": True, "message": [row], "scope_note": SCOPE_NOTE, "publication_id": task.display_publication_id})

        srt = ScanResultTask.objects.filter(id=result_id, is_active=1).values().first()

        if not srt:
            return JsonResponse({"code": 403, "status": False, "message": "TaskResult {} not exist.".format(result_id)})

        task = ScanTask.objects.filter(pk=srt['scan_task_id']).first()
        if not task or task.is_finished != 1:
            return _unavailable(task)

        values = current_analyses([srt['id']]).get((srt['scan_task_id'], srt['id']), [])
        srt.update(analysis_fields(srt['result_type'], values))
        return JsonResponse({"code": 200, "status": True, "message": [srt]})


class TaskResultDetailDelApiView(View):
    """删除当前任务结果细节"""

    @staticmethod
    @api_token_required
    def get(request, result_id):
        from web.review_service import deactivate_result
        srt = ScanResultTask.objects.only('scan_task_id','scan_project_id','is_active').filter(id=result_id).first()

        if not srt or srt.is_active == 0:
            return JsonResponse({"code": 403, "status": False, "message": "TaskResult {} not exist.".format(result_id)})

        outcome = deactivate_result(srt.pk, srt.scan_task_id, srt.scan_project_id)
        if outcome not in ('ok','inactive'):
            return JsonResponse({"code":403,"status":False,"message":outcome})
        return JsonResponse({"code": 200, "status": True, "message": "Delete Success."})


class TaskTaintChainApiView(View):
    """展示指定任务结果流"""

    @staticmethod
    @api_token_required
    def get(request, task_id):
        scantask = _read_task(request, task_id)
        if not scantask or (not scantask.display_publication_id and scantask.is_finished != 1):
            return _unavailable(scantask)
        ids = ([r['id'] for r in scantask._publication[1]['details']] if scantask.display_publication_id
               else task_queryset(scantask).values_list('id', flat=True))
        chains = task_chains(scantask, ids)
        result_list = []
        for tc in chains:
            result_list.append({
                "vul_id": tc.vul_result,
                "chain_index": tc.chain_index,
                "step_order": tc.step_order,
                "node_type": tc.node_label,
                "node_content": tc.node_name,
                "node_path": tc.file_path,
                "node_lineno": tc.lineno,
                "node_source": tc.source_code,
                "node_vid": tc.vid,
            })
        return JsonResponse({"code": 200, "status": True, "message": result_list,
                             "publication_id": scantask.display_publication_id})


class TaskTaintChainDetailApiView(View):
    """展示指定任务结果流细节"""

    @staticmethod
    @api_token_required
    def get(request, result_id, vul_id):
        pk = request.GET.get('task_id')
        if pk is None and 'publication_id' not in request.GET:
            pk = ScanResultTask.objects.filter(pk=result_id, is_active=True).values_list(
                'scan_task_id', flat=True).first()
        scantask = _read_task(request, pk)
        if not scantask or (not scantask.display_publication_id and scantask.is_finished != 1):
            return _unavailable(scantask)
        if scantask.display_publication_id:
            if str(result_id) != str(vul_id) or not any(
                    str(row['id']) == str(result_id) for row in scantask._publication[1]['details']):
                return _unavailable(None)
            ids = [int(result_id)]
        else:
            ids = task_queryset(scantask).filter(pk=vul_id).values_list('id', flat=True)
        chains = task_chains(scantask, ids)
        result_list = []
        for tc in chains:
            result_list.append({
                "vul_id": tc.vul_result,
                "chain_index": tc.chain_index,
                "step_order": tc.step_order,
                "node_type": tc.node_label,
                "node_content": tc.node_name,
                "node_path": tc.file_path,
                "node_lineno": tc.lineno,
                "node_source": tc.source_code,
                "node_vid": tc.vid,
            })
        return JsonResponse({"code": 200, "status": True, "message": result_list,
                             "publication_id": scantask.display_publication_id})


class TaskVendorsApiView(View):
    """展示当前任务组件"""

    @staticmethod
    @api_token_required
    def get(request, task_id):
        scantask = ScanTask.objects.filter(id=task_id).first()

        if not scantask or scantask.is_finished != 1:
            return _unavailable(scantask)

        snapshots = list(TaskVendorSnapshot.objects.filter(
            task_id=task_id).order_by('pk').values())
        if snapshots:
            pvs = []
            for item in snapshots:
                source_value = item.get('source') or ''
                pvs.append({
                    'project_id': item['project_id'],
                    'name': item['name'],
                    'version': item['version'],
                    'language': item['language'],
                    'source': item['source'],
                    'ext': item['ext'],
                    'hash': md5('{},{},{},{}'.format(
                        item['project_id'], item['name'],
                        item['language'], source_value)),
                    'published_task_id': task_id,
                })
            history_status = (
                'available' if scantask.vendor_snapshot_valid is True
                else 'partial')
        else:
            pvs = []
            history_status = (
                'empty' if scantask.vendor_snapshot_valid is True
                else 'unavailable')
        return JsonResponse(
            {"code": 200, "status": True, "message": pvs,
             "history_status": history_status})


class RuleListApiView(View):
    """展示规则列表"""

    @staticmethod
    @api_token_required
    def get(request):
        rules = Rules.objects.filter().values()

        return JsonResponse(
            {"code": 200, "status": True, "message": list(rules)})


class RuleDetailApiView(View):
    """展示当前规则细节"""

    @staticmethod
    @api_token_required
    def get(request, rule_cviid):

        rules = Rules.objects.filter(svid=rule_cviid).values()

        return JsonResponse({"code": 200, "status": True, "message":  list(rules)})


class VendorVulListApiView(View):
    """展示组件漏洞列表"""

    @staticmethod
    @api_token_required
    def get(request):
        vendorvuls = VendorVulns.objects.filter()[:100].values()

        return JsonResponse(
            {"code": 200, "status": True, "message": list(vendorvuls)})

    @staticmethod
    @api_token_required
    def post(request):
        if 'vendor_name' in request.POST:
            vendor_name = request.POST['vendor_name']
            vs = list(get_project_vendor_by_name(vendor_name))
        else:
            vs = []

        return JsonResponse(
            {"code": 200, "status": True, "message": vs})


class VendorVuLDetailApiView(View):
    """展示当前规则细节"""

    @staticmethod
    @api_token_required
    def get(request, vendor_vul_id):

        vendorvuls = VendorVulns.objects.filter(id=vendor_vul_id).values()

        return JsonResponse({"code": 200, "status": True, "message":  list(vendorvuls)})

    @staticmethod
    @api_token_required
    def post(request):
        if 'vendor_name' in request.POST:
            vendor_name = request.POST['vendor_name']
            vs = list(get_vendor_vul_by_name(vendor_name))
        else:
            vs = []

        return JsonResponse(
            {"code": 200, "status": True, "message": vs})


class VendorStatisticsApiView(View):
    """展示组件统计数据Top100"""

    @staticmethod
    @api_token_required
    def get(request):
        limit = 100
        pvs = ProjectVendors.objects.values('name', 'language').annotate(total=Count('id')).order_by('total')
        pvs = pvs[::-1][:limit]

        pv_list = list(pvs)
        id = 1
        for pv in pv_list:
            pv['id'] = id
            id += 1

        return JsonResponse({"code": 200, "status": True, "message":  pv_list})


class VendorVulStatisticsApiView(View):
    """展示组件漏洞统计数据top100"""

    @staticmethod
    @api_token_required
    def get(request):
        limit = 100
        vns = VendorVulns.objects.values('vendor_name').annotate(total=Count('id')).order_by('total')
        vns = vns[::-1][:limit]
        vn_list = list(vns)

        id = 1
        for vn in vn_list:
            vn['id'] = id
            id += 1

            vendor_name = vn['vendor_name']
            vn['id'] = id
            id += 1

            vs = get_project_vendor_by_name(vendor_name)
            vn['vendor_count'] = vs.count()

            vvs = get_vendor_vul_by_name(vendor_name)
            vn['high'] = 0
            vn['medium'] = 0
            vn['low'] = 0

            for vv in vvs:
                if vv.severity > 6:
                    vn['high'] += 1
                elif vv.severity > 2:
                    vn['medium'] += 1
                else:
                    vn['low'] += 1

        return JsonResponse({"code": 200, "status": True, "message":  vn_list})


class TaskLogTailApiView(View):
    """实时获取扫描日志尾部"""

    @staticmethod
    @login_or_token_required
    def get(request, task_id):
        task = ScanTask.objects.filter(id=task_id).first()
        if not task:
            return JsonResponse({"code": 404, "status": False, "message": "Task not found."})

        log_path = os.path.join(LOGS_PATH, "ScanTask_{}.log".format(task_id))
        if not os.path.exists(log_path):
            return JsonResponse({"code": 200, "data": [], "finished": task.is_finished in (-1, 0, 1)})

        lines = []
        try:
            with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
                lines = f.readlines()
        except Exception:
            pass

        return JsonResponse({"code": 200, "data": [l.rstrip() for l in lines[-300:]], "finished": task.is_finished in (-1, 0, 1)})


class TaskCancelApiView(View):
    """取消运行中的任务"""

    @staticmethod
    @login_or_token_required
    def post(request, task_id):
        from web.index.task_lifecycle import cancel_task
        result = cancel_task(int(task_id))
        if result.outcome == 'not_found':
            return JsonResponse({"code": 404, "message": "Task not found."})
        if result.outcome == 'not_running':
            return JsonResponse({"code": 400, "message": "Task is not running."})
        if result.outcome == 'stale_claim':
            return JsonResponse({"code": 409, "message": "任务状态已变化或不属于调度器。"})
        if result.outcome == 'signal_failed':
            task = ScanTask.objects.filter(pk=task_id).first()
            return JsonResponse({
                "code": 409, "status": False,
                "message": "取消信号发送失败，任务保持运行。",
                "pid": getattr(task, 'pid', None), "error": result.error,
            })
        if result.outcome == 'conflict':
            return JsonResponse({"code": 409, "message": "任务状态已变化或不属于调度器。"})
        if not result.ok:
            return JsonResponse({"code": 409, "message": "任务状态已变化或不属于调度器。"})
        from web.index.scan_dispatcher import try_dispatch
        transaction.on_commit(try_dispatch, robust=True)
        return JsonResponse({"code": 200, "message": "Task cancelled."})


class TaskRetryApiView(View):
    """重试失败的任务"""

    @staticmethod
    @login_or_token_required
    def post(request, task_id):
        task = ScanTask.objects.filter(id=task_id).first()
        if not task:
            return JsonResponse({"code": 404, "message": "Task not found."})

        if task.is_finished not in (0, 1):
            return JsonResponse({"code": 400, "message": "Only failed/success tasks can be retried."})

        try:
            options = json.loads(task.options_json or '{}')
            if not isinstance(options, dict):
                raise ValueError
        except ValueError:
            return JsonResponse({"code": 400, "message": "任务配置无效。"})
        options.pop('_dispatch_claim', None)
        options['retry_of'] = task.pk
        with transaction.atomic():
            if task.source_type == 'upload':
                from web.index.cleanup import package_owner
                owner = package_owner(task.target_path)
                if owner:
                    ScanTask.objects.select_for_update().filter(pk=owner).first()
                    if not os.path.isdir(task.target_path):
                        return JsonResponse({"code": 410, "message": "上传文件已过期，请重新上传。"})
                if not task.target_path:
                    return JsonResponse({"code": 400, "message": "请先完成上传和配置。"})
            child = ScanTask.objects.create(
                project_id=task.project_id, task_name=task.task_name, target_path=task.target_path,
                parameter_config=task.parameter_config, source_type=task.source_type,
                source_archive=task.source_archive, source_dir=task.source_dir,
                options_json=json.dumps(options, ensure_ascii=False), is_finished=3)
            from web.index.scan_dispatcher import try_dispatch
            transaction.on_commit(try_dispatch, robust=True)
        url = reverse('dashboard:task_detail', kwargs={'task_id': child.pk})
        if not request.user.is_authenticated:
            url += '?token=' + str(child.visit_token)
        return JsonResponse({"code": 200, "message": "Task queued for retry.",
                             "task_id": child.pk, "status": TASK_STATES.get(child.is_finished, "unknown"),
                             "detail_url": url})


class TaskStatusApiView(View):
    """轻量级任务状态查询 — 仅返回 id/name/status/error 等核心字段。

    GET 参数:
        task_id: 任务 ID
    """

    @staticmethod
    @api_token_required
    def get(request, task_id):
        task = ScanTask.objects.filter(id=task_id).first()
        if not task:
            return JsonResponse({"code": 404, "status": False, "message": "Task not found."})

        status_map = TASK_STATES
        return JsonResponse({
            "code": 200, "status": True,
            "message": {
                "id": task.id,
                "task_name": task.task_name,
                "status": status_map.get(task.is_finished, "unknown"),
                "source_type": task.source_type,
                "language": "",
                "error_message": task.error_message or "",
                "created_at": str(task.created_at) if task.created_at else "",
                "started_at": str(task.started_at) if task.started_at else "",
                "finished_at": str(task.finished_at) if task.finished_at else "",
            }
        })


@method_decorator(csrf_exempt, name='dispatch')
class TaskCreateApiView(View):
    """通过 API 创建扫描任务（仅支持本地路径模式）。

    POST 参数:
        target_path: 扫描目标路径 (必填)
        task_name: 任务名称 (可选，默认取目录名)
        language: 语言 (可选)
        special_rules: 特殊规则 (可选)
        tamper_name: tamper 名称 (可选)
        black_path: 黑名单路径 (可选)
        unconfirm: 是否确认未确认漏洞 0/1 (可选，默认 0)
        unprecom: 是否跳过预编译 0/1 (可选，默认 0)
        without_vendor: 是否跳过组件检测 0/1 (可选，默认 0)
        no_cache: 是否不使用缓存 0/1 (可选，默认 0)
    """

    @staticmethod
    @api_token_required
    def post(request):
        from Kunlun_M import settings

        project_id, error = _requested_project(request)
        if error:
            return error
        allowed_paths = getattr(settings, "WEB_SCAN_ALLOWED_PATHS", [])
        if not allowed_paths:
            return JsonResponse({"code": 403, "status": False, "message": "Path scan not enabled. Configure WEB_SCAN_ALLOWED_PATHS in settings."})

        target_path = (request.POST.get("target_path", "") or "").strip()
        if not target_path:
            return JsonResponse({"code": 400, "status": False, "message": "target_path required"})

        target_path = os.path.abspath(os.path.expanduser(target_path))
        if not os.path.isdir(target_path):
            return JsonResponse({"code": 400, "status": False, "message": "Path does not exist or is not a directory: {}".format(target_path)})

        if "*" not in allowed_paths:
            real_path = os.path.realpath(target_path)
            matched = False
            for allowed_dir in allowed_paths:
                real_allowed = os.path.realpath(os.path.abspath(allowed_dir))
                if real_path == real_allowed or real_path.startswith(real_allowed + os.sep):
                    matched = True
                    break
            if not matched:
                return JsonResponse({"code": 403, "status": False, "message": "Path not in allowed scan directories."})

        task_name = (request.POST.get("task_name", "") or "").strip()
        if not task_name:
            task_name = os.path.basename(target_path.rstrip(os.sep)) or "unnamed"

        opts = {
            "language": (request.POST.get("language", "") or "").strip(),
            "special_rules": (request.POST.get("special_rules", "") or "").strip(),
            "tamper_name": (request.POST.get("tamper_name", "") or "").strip(),
            "black_path": (request.POST.get("black_path", "") or "").strip(),
            "unconfirm": request.POST.get("unconfirm", "0"),
            "unprecom": request.POST.get("unprecom", "0"),
            "without_vendor": request.POST.get("without_vendor", "0"),
            "no_cache": request.POST.get("no_cache", "0"),
        }

        task = ScanTask(
            project_id=project_id,
            task_name=task_name,
            target_path=target_path,
            parameter_config=repr(["api", "path", target_path]),
            is_finished=4,
            source_type="path",
            options_json=json.dumps(opts, ensure_ascii=False),
            created_at=timezone.now(),
            last_scan_time=timezone.now(),
        )
        task.save()

        return JsonResponse({"code": 200, "status": True, "message": {
            "task_id": task.id, "task_name": task.task_name,
            "status": TASK_STATES.get(task.is_finished, "unknown")}})


class TaskCreateWithConfigApiView(View):
    """通过 API 一步创建、配置并排队扫描任务。

    POST 参数同 TaskCreateApiView + TaskConfigView 合并。
    创建后自动设置 options_json 并置为待执行状态。
    """

    @staticmethod
    @api_token_required
    def post(request):
        from Kunlun_M import settings
        from web.index.scan_dispatcher import try_dispatch

        project_id, error = _requested_project(request)
        if error:
            return error
        allowed_paths = getattr(settings, "WEB_SCAN_ALLOWED_PATHS", [])
        if not allowed_paths:
            return JsonResponse({"code": 403, "status": False, "message": "Path scan not enabled."})

        target_path = (request.POST.get("target_path", "") or "").strip()
        if not target_path:
            return JsonResponse({"code": 400, "status": False, "message": "target_path required"})

        target_path = os.path.abspath(os.path.expanduser(target_path))
        if not os.path.isdir(target_path):
            return JsonResponse({"code": 400, "status": False, "message": "Path does not exist: {}".format(target_path)})

        if "*" not in allowed_paths:
            real_path = os.path.realpath(target_path)
            matched = any(
                real_path == os.path.realpath(os.path.abspath(d)) or real_path.startswith(os.path.realpath(os.path.abspath(d)) + os.sep)
                for d in allowed_paths
            )
            if not matched:
                return JsonResponse({"code": 403, "status": False, "message": "Path not in allowed scan directories."})

        task_name = (request.POST.get("task_name", "") or "").strip() or os.path.basename(target_path.rstrip(os.sep)) or "unnamed"

        opts = {
            "language": (request.POST.get("language", "") or "").strip(),
            "special_rules": (request.POST.get("special_rules", "") or "").strip(),
            "tamper_name": (request.POST.get("tamper_name", "") or "").strip(),
            "black_path": (request.POST.get("black_path", "") or "").strip(),
            "unconfirm": request.POST.get("unconfirm", "0"),
            "unprecom": request.POST.get("unprecom", "0"),
            "without_vendor": request.POST.get("without_vendor", "0"),
            "no_cache": request.POST.get("no_cache", "0"),
        }

        task = ScanTask(
            project_id=project_id,
            task_name=task_name,
            target_path=target_path,
            parameter_config=repr(["api", "path", target_path]),
            is_finished=3,
            source_type="path",
            options_json=json.dumps(opts, ensure_ascii=False),
            created_at=timezone.now(),
            last_scan_time=timezone.now(),
        )
        task.save()

        # 尝试立即调度
        try_dispatch()

        task.refresh_from_db()
        return JsonResponse({
            "code": 200, "status": True,
            "message": {
                "task_id": task.id,
                "task_name": task.task_name,
                "status": TASK_STATES.get(task.is_finished, "unknown"),
                "error_message": task.error_message or "",
            }
        })


class StatsApiView(View):
    """仪表盘统计数据"""

    @staticmethod
    @login_required
    def get(request):
        # 漏洞按语言分布
        lang_dist = list(
            ScanResultTask.objects.filter(is_active=1)
            .values('language').annotate(count=Count('id'))
            .order_by('-count')
        )

        # 漏洞按等级分布：与详情/全局筛选共用 VUL_LEVEL 映射，缺失/越界为未知。
        rules = {str(r.svid): r.level for r in Rules.objects.all().only(
            'svid', 'level')}
        result_levels = list(ScanResultTask.objects.filter(
            is_active=1).values_list('cvi_id', 'vulfile_path'))
        vendor_ids = {
            vid for vid in (
                vendor_vul_id_from_path(path)
                for cvi_id, path in result_levels if str(cvi_id) == '9999')
            if vid is not None}
        vendor_severity = {
            vuln['id']: vuln['severity']
            for vuln in VendorVulns.objects.filter(
                id__in=vendor_ids).values('id', 'severity')} if vendor_ids else {}
        level_dist = {name: 0 for name in LEVEL_ORDER}
        for cvi_id, path in result_levels:
            vendor_severity_value = None
            if str(cvi_id) == '9999':
                vid = vendor_vul_id_from_path(path)
                vendor_severity_value = vendor_severity.get(vid)
            level_key = resolve_result_level_key(
                cvi_id, rules.get(str(cvi_id)),
                vendor_severity=vendor_severity_value)
            level_name = level_label_from_key(level_key)
            level_dist[level_name] = level_dist.get(level_name, 0) + 1

        # 任务状态分布
        tasks = ScanTask.objects.all()
        task_status = task_status_counts(tasks)

        # 最近七个自然日：以应用时区的今天为末日，含今天及前六天。
        from datetime import datetime, time as dt_time, timedelta
        from django.db.models.functions import TruncDate
        current_tz = timezone.get_current_timezone()
        today = timezone.localtime(timezone.now()).date()
        start = today - timedelta(days=6)
        start_dt = timezone.make_aware(
            datetime.combine(start, dt_time.min), current_tz)
        end_dt = start_dt + timedelta(days=7)
        counts_by_date = {
            row['date']: row['count']
            for row in tasks.filter(
                created_at__gte=start_dt, created_at__lt=end_dt)
            .annotate(date=TruncDate(
                'created_at', tzinfo=current_tz))
            .values('date').annotate(count=Count('id'))
        }
        daily_tasks = [
            {'date': (start + timedelta(days=offset)).isoformat(),
             'count': counts_by_date.get(
                 start + timedelta(days=offset), 0)}
            for offset in range(7)
        ]

        return JsonResponse({
            "code": 200,
            "lang_dist": lang_dist,
            "level_dist": level_dist,
            "task_status": task_status,
            "daily_tasks": daily_tasks,
        })


class GraphScansApiView(View):
    """列出 workspace 中有图数据的 scan"""

    @staticmethod
    @login_or_token_required
    def get(request):
        try:
            from core.graph.workspace import get_workspace_db
            import sqlite3

            workspace_db = get_workspace_db()
            conn = sqlite3.connect(workspace_db)
            conn.row_factory = sqlite3.Row
            conn.execute(
                "CREATE TABLE IF NOT EXISTS scans ("
                "id INTEGER PRIMARY KEY, language TEXT, target TEXT, "
                "graph_path TEXT, file_count INTEGER, node_count INTEGER, "
                "edge_count INTEGER, created_at TEXT)"
            )
            cur = conn.execute("SELECT * FROM scans ORDER BY id DESC")
            scans = [dict(row) for row in cur.fetchall()]
            conn.close()

            # 过滤掉图文件已被清理的历史行，并标记状态（历史行有 reference 价值：显示 target/时间但标注不可加载）
            for s_ in scans:
                gp = s_.get("graph_path") or ""
                s_["graph_exists"] = bool(gp) and os.path.isfile(gp)

            from web.graph_publication import current, verified_graph
            from web.write_batches import BatchConflict
            from web.index.models import TaskPublication
            from web.index.models import TaskInputManifest
            from core.graph.graph_io import AstGraphIO
            ids = set(TaskInputManifest.objects.filter(graph_plan__isnull=False).values_list('task_id', flat=True))
            scans = [row for row in scans if row['id'] not in ids]
            for task in ScanTask.objects.filter(current_publication_id__isnull=False):
                item = dict(id=task.pk, target=task.target_path, generation=task.current_publication_id,
                            graph_exists=False, graph_path='', language='', node_count=0, edge_count=0, file_count=0)
                try:
                    version = current(task.pk, task.current_publication_id)
                    plan = verified_graph(version)
                    item.update(language=','.join(plan['parts']), file_count=len(plan['catalog']),
                                created_at=version.created_at)
                    if plan.get('graph'):
                        item.update(graph_path=AstGraphIO(version.directory).graph_path,
                                    graph_exists=True, **plan['size'])
                    else:
                        item['reason'] = '本次未要求图'
                except (BatchConflict, OSError, ValueError, KeyError, TaskPublication.DoesNotExist) as exc:
                    item['reason'] = str(exc)
                scans.append(item)
            scans.sort(key=lambda item:item['id'], reverse=True)
            # 反查 project_id（scan_id 即 ScanTask.id）
            scan_ids = [s["id"] for s in scans if s.get("id")]
            if scan_ids:
                task_map = dict(
                    ScanTask.objects.filter(id__in=scan_ids).values_list("id", "project_id")
                )
                for s in scans:
                    s["project_id"] = task_map.get(s["id"])

            return JsonResponse({"code": 200, "scans": scans})
        except Exception as e:
            return JsonResponse({"code": 500, "error": str(e)})


def _graph_request(*, optional=False, historical=False):
    """合并两处参数，显式选择不能退化为当前版或全部任务。"""
    def decorate(view):
        @wraps(view)
        def selected(request):
            def values(key):
                return set(request.GET.getlist(key) + request.POST.getlist(key))

            ids, versions = values('scan_id'), values('publication_id')
            if (len(ids) > 1 or len(versions) > 1 or '' in versions or
                    (not ids and (versions or not optional))):
                return JsonResponse({'code': 400, 'error': '任务或发布参数缺失、冲突'})
            try:
                sid = int(next(iter(ids))) if ids else None
            except ValueError:
                return JsonResponse({'code': 400, 'error': '无效任务号'})
            expected = next(iter(versions), None)
            if expected is not None and not historical:
                if not ScanTask.objects.filter(pk=sid, current_publication_id=expected).exists():
                    return JsonResponse({'code': 409, 'error': '该任务当前发布与请求不符'})
            return view(request, sid, expected)
        return selected
    return decorate


class GraphLoadApiView(View):
    """加载 graph session 到进程缓存。

    POST 参数:
        scan_id: 扫描 ID (必填)

    大型图加载需要数秒到数十秒，客户端应轮询 /api/graph/status 或
    使用返回的 load_time 估算。
    """

    @method_decorator(csrf_exempt)
    def dispatch(self, *args, **kwargs):
        return super().dispatch(*args, **kwargs)

    @staticmethod
    @login_or_token_required
    @_graph_request()
    def post(request, scan_id, expected):
        from web.api.graph_session_manager import borrow, loaded_info
        info = loaded_info(scan_id)
        try:
            with borrow(scan_id, load=True, expected=expected) as reader:
                same = bool(info) and info['generation'] == reader.generation
                return JsonResponse({**(info if same else {}), "code":200, "scan_id":scan_id,
                    "message":"Already loaded" if same else "Loaded", "is_loaded":True,
                    "generation":reader.generation, "node_count":reader.graph.vcount(),
                    "edge_count":reader.graph.ecount()})
        except RuntimeError as error:
            return JsonResponse({"code":409 if str(error) == "generation_changed" else 500, "error":str(error)})


class GraphReleaseApiView(View):
    """释放已加载的 graph session，回收内存。"""

    @method_decorator(csrf_exempt)
    def dispatch(self, *args, **kwargs):
        return super().dispatch(*args, **kwargs)

    @staticmethod
    @login_or_token_required
    @_graph_request(optional=True)
    def post(request, scan_id, expected):
        from web.api.graph_session_manager import release_session, _release_all
        if scan_id is None:
            _release_all()
            return JsonResponse({"code": 200, "message": "All sessions released"})
        released = release_session(scan_id, expected=expected)
        if released:
            return JsonResponse({"code": 200, "generation": expected, "message": f"Session {scan_id} released"})
        return JsonResponse({"code": 404, "message": f"No session for scan {scan_id}"})


class GraphStatusApiView(View):
    """查询当前 graph session 缓存状态。"""

    @staticmethod
    @login_or_token_required
    @_graph_request(optional=True)
    def get(request, scan_id, expected):
        from web.api.graph_session_manager import session_info
        info = session_info(scan_id, expected=expected)
        if expected and not info['loaded']:
            return JsonResponse({"code": 412, "error": "指定版本未加载", **info})
        if scan_id is not None and info['loaded']:
            info['generation'] = info['loaded'][0]['generation']
        return JsonResponse({"code": 200, **info})


class GraphQueryApiView(View):
    """AST 图查询 API — 对应 CLI analyze 子命令"""

    @staticmethod
    @login_or_token_required
    @_graph_request()
    def get(request, scan_id, expected):
        query_type = request.GET.get("query_type", "overview")
        query_arg = request.GET.get("query_arg", "")

        from web.api.graph_session_manager import borrow
        try:
            with borrow(scan_id, expected=expected) as session:
                if not session:
                    return JsonResponse({"code":412,"error":"Graph not loaded"})

                try:
                    if query_type == "overview":
                        result = session.query.overview()
                    elif query_type == "file":
                        result = session.query.get_file(query_arg)
                    elif query_type == "function":
                        result = session.query.get_function(query_arg)
                    elif query_type == "trace":
                        parts = query_arg.rsplit(":", 1)
                        if len(parts) != 2:
                            return JsonResponse({"code": 400, "error": "trace format: file:line"})
                        result = session.query.trace(parts[0], int(parts[1]))
                    elif query_type == "search":
                        label = request.GET.get("label") or (query_arg.split(":", 2)[0] if query_arg else None) or None
                        name = request.GET.get("name") or (query_arg.split(":", 2)[1] if query_arg and ":" in query_arg else None) or None
                        result = session.query.search(label=label, name=name)
                    elif query_type == "call_graph":
                        depth = int(request.GET.get("depth", "2"))
                        direction = request.GET.get("direction", "both")
                        result = session.query.get_call_graph(
                            func_name=query_arg, depth=depth, direction=direction,
                        )
                    elif query_type == "trace_variable":
                        var_file = request.GET.get("file_path", "")
                        result = session.query.trace_variable(
                            var_name=query_arg, file_path=var_file or None,
                        )
                    else:
                        return JsonResponse({"code": 400, "error": f"Unknown query type: {query_type}"})

                    return JsonResponse({"code": 200, "generation": session.generation, "data": result})
                except Exception as e:
                    return JsonResponse({"code": 500, "error": str(e)})
        except (RuntimeError, ValueError) as exc:
            return JsonResponse({"code": 412, "error": str(exc)})


class GraphSubgraphApiView(View):
    """AST 子图提取 API — 返回指定节点周围的子图用于可视化。

    GET 参数:
        scan_id: 扫描 ID (必填)
        vid: 中心节点 vid (必填，与 file_path 二选一)
        file_path: 文件路径 (必填，与 vid 二选一，提取整个文件的子图)
        depth: BFS 深度 (默认 2，仅 vid 模式)
        edge_labels: 边类型过滤，逗号分隔 (如 own,cg,dfg)
        max_nodes: 最大节点数 (默认 500)
    """

    @staticmethod
    @login_or_token_required
    @_graph_request()
    def get(request, scan_id, expected):
        vid = request.GET.get("vid")
        file_path = request.GET.get("file_path")
        depth = int(request.GET.get("depth", 2))
        edge_labels_str = request.GET.get("edge_labels", "")
        max_nodes = int(request.GET.get("max_nodes", 500))

        if not vid and not file_path:
            return JsonResponse({"code": 400, "error": "vid or file_path required"})

        from web.api.graph_session_manager import borrow
        try:
            with borrow(scan_id, expected=expected) as session:
                if not session:
                    return JsonResponse({"code":412,"error":"Graph not loaded"})

                edge_labels = [x.strip() for x in edge_labels_str.split(",") if x.strip()] or None

                try:
                    if file_path:
                        result = session.query.get_file_subgraph(
                            file_path, include_cross_edges=True, max_nodes=max_nodes
                        )
                    else:
                        result = session.query.get_subgraph(
                            int(vid), depth=depth, edge_labels=edge_labels, max_nodes=max_nodes
                        )
                    return JsonResponse({"code": 200, "generation": session.generation, "data": result})
                except Exception as e:
                    return JsonResponse({"code": 500, "error": str(e)})
        except (RuntimeError, ValueError) as exc:
            return JsonResponse({"code": 412, "error": str(exc)})


class GraphChainSubgraphApiView(View):
    """传播链子图 API — 给定一组 vid，返回它们之间的子图用于链路可视化。

    GET 参数:
        scan_id: 扫描 ID (必填)
        vids: 逗号分隔的 vid 列表 (必填)
    """

    @staticmethod
    @login_or_token_required
    @_graph_request()
    def get(request, scan_id, expected):
        vids_str = request.GET.get("vids", "")

        if not vids_str:
            return JsonResponse({"code": 400, "error": "vids required"})

        from web.api.graph_session_manager import borrow
        try:
            with borrow(scan_id, expected=expected) as session:
                if not session:
                    return JsonResponse({"code":412,"error":"Graph not loaded"})

                vids = []
                for part in vids_str.split(","):
                    part = part.strip()
                    if part:
                        try:
                            vids.append(int(part))
                        except ValueError:
                            pass

                if not vids:
                    return JsonResponse({"code": 400, "error": "No valid vids"})

                try:
                    result = session.query.get_chain_subgraph(vids)
                    return JsonResponse({"code": 200, "generation": session.generation, "data": result})
                except Exception as e:
                    return JsonResponse({"code": 500, "error": str(e)})


        # --- 查询节点关联漏洞 ---
        except (RuntimeError, ValueError) as exc:
            return JsonResponse({"code": 412, "error": str(exc)})


class GraphNodeVulnsApiView(View):
    """Return vulnerabilities associated with a specific graph node vid."""

    @staticmethod
    @login_or_token_required
    @_graph_request(historical=True)
    def get(request, scan_id, expected):
        vid = request.GET.get("vid")
        if not scan_id or not vid:
            return JsonResponse({"code": 400, "error": "scan_id and vid required"})

        vid = int(vid)

        try:
            from web.index.models import TaintChain
            task = _read_task(request, scan_id)
            if task is None and 'publication_id' in request.GET:
                return _unavailable(None)
            if task and task.display_publication_id:
                chains = [r for r in task._publication[1]['chains'] if r.get('vid') == vid][:20]
            else:
                chains = TaintChain.objects.filter(scan_task=scan_id, vid=vid).values(
                    "vul_result", "node_name", "file_path", "lineno", "node_label"
                )[:20]
        except Exception as e:
            return JsonResponse({"code": 404, "error": str(e)})

        vulns = []
        for tc in chains:
            vulns.append({
                "vul_id": tc.get("vul_result", ""),
                "node_content": tc.get("node_name", ""),
                "node_path": tc.get("file_path", ""),
                "node_lineno": tc.get("lineno", ""),
                "node_type": tc.get("node_label", ""),
            })

        generation = task.display_publication_id if task else None
        return JsonResponse({"code": 200, "data": vulns, "publication_id": generation, "generation": generation})


# --- 查询节点源码上下文 ---
class GraphNodeSourceApiView(View):
    """Return source code context for a specific graph node vid.

    GET 参数:
        scan_id: 扫描 ID (必填)
        vid: 节点 VID (必填)
        context_lines: 上下文行数 (默认 5)
    """

    @staticmethod
    @login_or_token_required
    @_graph_request()
    def get(request, scan_id, expected):
        vid = request.GET.get("vid")
        context_lines = int(request.GET.get("context_lines", 5))

        if not scan_id or not vid:
            return JsonResponse({"code": 400, "error": "scan_id and vid required"})

        vid = int(vid)
        from web.api.graph_session_manager import borrow
        try:
            with borrow(scan_id, expected=expected) as session:
                if not session:
                    return JsonResponse({"code":412,"error":"Graph not loaded"})

                try:
                    result = session.query.get_node_source_context(vid, context_lines=context_lines)
                    return JsonResponse({"code": 200, "generation": session.generation, "data": result})
                except Exception as e:
                    return JsonResponse({"code": 500, "error": str(e)})
        except (RuntimeError, ValueError) as exc:
            return JsonResponse({"code": 412, "error": str(exc)})
