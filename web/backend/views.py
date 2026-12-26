#!/usr/bin/env python
# -*- coding: utf-8 -*-
# @Time    : 2018/7/26 16:38
# @Author  : LoRexxar
# @File    : views.py
# @Contact : lorexxar@gmail.com

import os
import ast
import codecs
import json
import csv
from html import escape
from django.contrib.auth.decorators import login_required
from django.shortcuts import render, redirect, HttpResponse
from django.http import JsonResponse
from django.views.decorators.csrf import csrf_exempt

from web.index.controller import login_or_token_required, api_token_required
from web.index.models import ScanTask, ScanResultTask, Rules, VendorVulns
from web.task_results import SCOPE_NOTE, task_rows
from Kunlun_M.const import VUL_LEVEL, VENDOR_VUL_LEVEL

from Kunlun_M.settings import LOGS_PATH
from utils.path_safety import is_path_under


def index(request):
    return HttpResponse("Nothing here.")

@login_or_token_required
def debuglog(req, task_id):

    task = ScanTask.objects.filter(id=task_id).first()
    visit_token = ""

    if 'token' in req.GET:
        visit_token = req.GET['token']

    # check task是否存在
    if not task:
        return redirect("dashboard:tasks_list")

    debuglog_filename = os.path.join(LOGS_PATH, 'ScanTask_{}.log'.format(task_id))

    # 验证路径仍在 LOGS_PATH 目录内，防止路径遍历
    if not is_path_under(debuglog_filename, LOGS_PATH):
        return HttpResponse("Ooooops, bad request...", status=400)

    if not os.path.exists(debuglog_filename):
        return HttpResponse("Ooooops, Log file not found...")

    f = codecs.open(debuglog_filename, "r", encoding='utf-8', errors='ignore')
    debuglog_content = f.read()
    f.close()

    data = {
        "task": task,
        "debuglog_content": debuglog_content,
        'visit_token': visit_token
    }
    return render(req, 'backend/debuglog.html', data)


@login_or_token_required
def downloadlog(req, task_id):
    task = ScanTask.objects.filter(id=task_id).first()

    # check task是否存在
    if not task:
        return redirect("dashboard:tasks_list")

    debuglog_filename = os.path.join(LOGS_PATH, 'ScanTask_{}.log'.format(task_id))

    # 验证路径仍在 LOGS_PATH 目录内，防止路径遍历
    if not is_path_under(debuglog_filename, LOGS_PATH):
        return HttpResponse("Ooooops, bad request...", status=400)

    if not os.path.exists(debuglog_filename):
        return HttpResponse("Ooooops, Log file not found...")

    f = codecs.open(debuglog_filename, "r", encoding='utf-8', errors='ignore')
    debuglog_content = f.read()
    f.close()

    path_to_file = debuglog_filename
    response = HttpResponse(debuglog_content, content_type='application/force-download')
    response['Content-Disposition'] = 'attachment; filename=ScanTask_%s' % task_id + ".log"
    response['X-Sendfile'] = path_to_file
    return response


def _markdown_cell(value):
    """先保护原文，再插入换行标签，避免表格解析器把正文当作行列边界。"""
    if value is None:
        return ''
    from html import escape as escape_text
    text = str(value).replace('\r\n', '\n').replace('\r', '\n')
    lines = []
    for line in text.split('\n'):
        # 普通路径分隔符原样保留，仅保护可能转义后续标点或标签的反斜杠。
        safe = escape_text(line, quote=False).replace('|', '&#124;')
        if '\\' in safe:
            from string import punctuation
            safe = ''.join('&#92;' if ch == '\\' and safe[i+1:i+2] in punctuation else ch
                           for i, ch in enumerate(safe))
        if safe.startswith(' '):
            safe = '&#32;' + safe[1:]
        if safe.endswith(' '):
            safe = safe[:-1] + '&#32;'
        lines.append(safe)
    return '<br>'.join(lines)


@login_or_token_required
def exportresult(req, task_id):
    from web.task_results import read_task
    task = read_task(req, task_id)
    if not task:
        return HttpResponse("找不到对应任务版本。", status=404)
    if task.is_finished != 1 and not task.display_publication_id:
        return HttpResponse("任务未成功完成，无法下载完整报告。", status=409)
    fmt = (req.GET.get("format", "json") or "json").lower()
    download_headers = {'X-Publication-Id': task.display_publication_id} if task.display_publication_id else {}
    rows = task_rows(task)
    if fmt in ('csv', 'html', 'md'):
        rows = [dict(row, analyses=json.dumps(row['analyses'], ensure_ascii=False))
                if 'analyses' in row else row for row in rows]

    columns = list(dict.fromkeys(key for row in rows for key in row)) if rows else [f.attname for f in ScanResultTask._meta.fields] + (
        ['publication_id', 'active_at_publication', 'current_is_active', 'reviewed_after_publication']
        if task.display_publication_id else ['active_at_publication', 'current_is_active'])
    if fmt == "csv":
        resp = HttpResponse(headers=download_headers, content_type="text/csv; charset=utf-8")
        resp["Content-Disposition"] = "attachment; filename=ScanTask_{}_result.csv".format(task_id)
        resp['X-Result-Scope'] = 'attributed-only'
        resp['X-Verification-Scope'] = 'current-project'
        fieldnames = columns
        w = csv.DictWriter(resp, fieldnames=fieldnames)
        w.writeheader()
        for r in rows:
            w.writerow(r)
        return resp

    if fmt == "html":
        html_parts = [
            "<!DOCTYPE html><html><head><meta charset='utf-8'>",
            "<title>ScanTask {} Report</title>".format(task_id),
            "<style>body{font-family:sans-serif;margin:20px}table{border-collapse:collapse;width:100%}th,td{border:1px solid #ddd;padding:8px;text-align:left}th{background:#f5f5f5}tr:nth-child(even){background:#fafafa}.meta{margin-bottom:20px;color:#666}</style>",
            "</head><body>",
            "<div class='meta'><h2>ScanTask #{} Report</h2>".format(task_id),
            "<p>{}</p>".format(SCOPE_NOTE),
            "<p>任务 {} | 目标 {} | 可核对记录 {}</p>".format(
                escape(task.task_name), escape(task.target_path), len(rows)),
            "</div>",
            "<table><thead><tr>",
        ]
        for k in columns:
            html_parts.append("<th>{}</th>".format(k))
        html_parts.append("</tr></thead><tbody>")
        for r in rows:
            html_parts.append("<tr>")
            for key in columns:
                v = r.get(key)
                html_parts.append("<td>{}</td>".format(escape(str(v)) if v is not None else ''))
            html_parts.append("</tr>")
        html_parts.append("</tbody></table></body></html>")

        resp = HttpResponse('\n'.join(html_parts), headers=download_headers, content_type="text/html; charset=utf-8")
        resp["Content-Disposition"] = "attachment; filename=ScanTask_{}_result.html".format(task_id)
        resp['X-Result-Scope'] = 'attributed-only'
        resp['X-Verification-Scope'] = 'current-project'
        return resp

    if fmt == "md":
        md_parts = [
            "# ScanTask #{} Report".format(task_id),
            "",
            "- **Task**: {}".format(getattr(task, 'task_name', task_id)),
            "- **Target**: {}".format(getattr(task, 'target_path', '')),
            SCOPE_NOTE,
            "- 可核对记录 {}".format(len(rows)),
            "",
        ]
        if columns:
            headers = columns
            md_parts.append("| " + " | ".join(headers) + " |")
            md_parts.append("| " + " | ".join(["---"] * len(headers)) + " |")
            for r in rows:
                md_parts.append("| " + " | ".join(_markdown_cell(r.get(k)) for k in columns) + " |")
        md_parts.append("")

        resp = HttpResponse('\n'.join(md_parts), headers=download_headers, content_type="text/markdown; charset=utf-8")
        resp["Content-Disposition"] = "attachment; filename=ScanTask_{}_result.md".format(task_id)
        resp['X-Result-Scope'] = 'attributed-only'
        resp['X-Verification-Scope'] = 'current-project'
        return resp

    resp = JsonResponse(headers=download_headers, data={"code": 200, "status": True, "message": rows, "scope_note": SCOPE_NOTE, "publication_id": task.display_publication_id,
                         "summary_scope": "任务当时证据与说明（历史任务保留当时的说明）",
                         "verification_scope": "项目当前人工判定（同一结果跨任务共享）"})
    resp["Content-Disposition"] = "attachment; filename=ScanTask_{}_result.json".format(task_id)
    resp['X-Result-Scope'] = 'attributed-only'
    resp['X-Verification-Scope'] = 'current-project'
    return resp


# 使用 @csrf_exempt 是因为此接口通过 API Token 认证而非浏览器 Session，
# API 客户端无法提供 CSRF Token，因此通过 @api_token_required 进行鉴权保护
@csrf_exempt
@api_token_required
def uploadlog(req):
    if "file" not in req.FILES:
        return HttpResponse("Ooooops, bad request...")

    logfile = req.FILES.get("file", None)

    # 仅取文件名，防止通过路径组件进行路径遍历
    logfile_name = os.path.basename(logfile.name)

    logfile_path = os.path.join(LOGS_PATH, logfile_name)

    # 验证目标路径仍在 LOGS_PATH 目录内
    if not is_path_under(logfile_path, LOGS_PATH):
        return HttpResponse("Ooooops, bad request...", status=400)

    if os.path.exists(logfile_path):
        return HttpResponse("Ooooops, log file {} exist...".format(logfile_name))

    with open(logfile_path, 'wb') as f:
        for chunk in logfile.chunks():
            f.write(chunk)

    return HttpResponse("Success")
