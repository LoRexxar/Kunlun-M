#!/usr/bin/env python
# encoding: utf-8
'''
@author: LoRexxar
@contact: lorexxar@gmail.com
@file: scanresult.py
@time: 2021/7/22 15:52
@desc:

'''

from django.http import JsonResponse
from django.contrib.auth.decorators import login_required
from django.views import View
from django.utils import timezone
from django.views.decorators.csrf import ensure_csrf_cookie

from web.index.models import ScanResultTask
from web.review_service import review_results


class ScanResultDelInterfaceView(View):
    """任务结果删除相关操作"""

    @staticmethod
    @login_required
    def get(request, vul_id):
        from web.review_service import deactivate_result
        srt = ScanResultTask.objects.only('scan_task_id','scan_project_id','is_active').filter(id=vul_id).first()

        if not srt:
            return JsonResponse({"code": 403, "status": False, "message": "Vul {} not exist.".format(vul_id)})

        outcome = deactivate_result(srt.pk, srt.scan_task_id, srt.scan_project_id)
        if outcome not in ('ok','inactive'):
            return JsonResponse({"code":403,"status":False,"message":outcome})

        return JsonResponse(
            {"code": 200, "status": True})


class ScanResultVerifyView(View):
    """标记扫描结果为确认(TP)或误报(FP)"""

    @staticmethod
    @login_required
    def post(request, vul_id):
        srt = ScanResultTask.objects.filter(id=vul_id, is_active=True).first()
        if not srt:
            return JsonResponse({"code": 404, "status": False, "message": "结果不存在"})

        action = (request.POST.get("action") or "").strip().lower()
        if action not in ("tp", "fp", "unconfirm"):
            return JsonResponse({"code": 400, "status": False, "message": "无效操作，可选: tp, fp, unconfirm"})

        notes = (request.POST.get("notes") or "")[:500]
        rows = review_results(
            ScanResultTask.objects.filter(id=vul_id, is_active=True),
            '' if action == 'unconfirm' else action,
            actor=request.user.username, notes=notes, source='human',
            mode='page', update_notes=True)
        if not rows:
            return JsonResponse({"code": 404, "status": False, "message": "结果不存在"})

        return JsonResponse({"code": 200, "status": True})

class ScanResultBulkVerifyView(View):
    """批量标记扫描结果 (tp/fp/unconfirm/stale)"""

    @staticmethod
    @login_required
    def post(request):
        import json
        from django.db import transaction

        try:
            payload = json.loads(request.body or "{}")
        except ValueError:
            return JsonResponse({"code": 400, "status": False, "message": "invalid json"})

        ids = payload.get("ids") or []
        action = (payload.get("action") or "").strip().lower()
        notes = (payload.get("notes") or "")[:500]

        if not ids:
            return JsonResponse({"code": 400, "status": False, "message": "ids required"})
        if action not in ("tp", "fp", "stale", "unconfirm"):
            return JsonResponse({"code": 400, "status": False, "message": "无效操作"})

        try:
            ids = [int(i) for i in ids]
        except (TypeError, ValueError):
            return JsonResponse({"code": 400, "status": False, "message": "invalid ids"})

        rows = review_results(
            ScanResultTask.objects.filter(id__in=ids, is_active=True),
            '' if action == 'unconfirm' else action,
            actor=request.user.username, notes=notes, source='bulk',
            mode='page', update_notes=True)
        updated = len(rows)

        return JsonResponse({"code": 200, "status": True, "updated": updated})



class ScanResultHistoryView(View):
    """判定史（账本回放）：该漏洞的全部判定事件，谁/何时/依据。"""

    @staticmethod
    @login_required
    def get(request, vul_id):
        from web.index.models import VerdictEvent
        src_cn = {'human': '人工标记', 'ai-adjudication': 'AI改判采信',
                  'precedent-adoption': '判例采纳', 'undo': '撤销',
                  'genesis': '建账回填', 'bulk': '批量操作'}
        evs = VerdictEvent.objects.filter(vul_id=vul_id).order_by('created_at')
        return JsonResponse({"code": 200, "events": [{
            "id": e.id,
            "old": e.old_status or '∅',
            "new": e.new_status or '∅',
            "source": e.source,
            "source_cn": src_cn.get(e.source, e.source),
            "actor": e.actor,
            "notes": e.notes or '',
            "at": e.created_at.strftime('%Y-%m-%d %H:%M'),
        } for e in evs]})
