#!/usr/bin/env python
# -*- coding: utf-8 -*-
# @Time    : 2026/07/20
# @File    : views_verify.py
# @Desc    : 验证 API 视图

import json
from django.db import transaction
from django.http import JsonResponse
from django.views import View
from django.views.decorators.csrf import csrf_exempt
from django.utils.decorators import method_decorator
from web.index.models import (ScanResultTask, ScanTask,
                              result_review_eligibility)
from web.index.controller import login_or_token_required
from web.index.controller import api_token_required
from web.review_service import review_results
from web.task_results import task_queryset


@method_decorator(csrf_exempt, name='dispatch')
class TaskResultVerifyApiView(View):
    """验证单条扫描结果 (TP/FP/unknown)"""

    @staticmethod
    @api_token_required
    def post(request, result_id):
        try:
            data = json.loads(request.body)
        except json.JSONDecodeError:
            return JsonResponse({"code": 400, "error": "Invalid JSON"})

        status = data.get('status')
        notes = data.get('notes', '')
        verified_by = data.get('verified_by', request.user.username if request.user.is_authenticated else 'unknown')

        valid_statuses = ['pending', 'tp', 'fp', 'stale', 'unknown']
        if status not in valid_statuses:
            return JsonResponse({"code": 400, "error": f"Invalid status. Must be one of: {valid_statuses}"})

        rows = review_results(
            ScanResultTask.objects.filter(id=result_id, is_active=True),
            status, actor=verified_by, notes=notes, source='human',
            mode='api', update_notes=True)
        if not rows:
            return JsonResponse({"code": 404, "error": "Result not found"})
        result = rows[0]

        return JsonResponse({
            "code": 200,
            "message": f"Result {result_id} marked as {status}",
            "data": {
                "id": result.id,
                "status": status,
                "verified_by": verified_by,
                "verified_at": result.verified_at.isoformat() if result.verified_at else None,
            }
        })


@method_decorator(csrf_exempt, name='dispatch')
class TaskVerifyBatchApiView(View):
    """批量验证任务的所有结果"""

    @staticmethod
    @api_token_required
    def post(request, task_id):
        try:
            data = json.loads(request.body)
        except json.JSONDecodeError:
            return JsonResponse({"code": 400, "error": "Invalid JSON"})

        status = data.get('status')
        verified_by = data.get('verified_by', request.user.username if request.user.is_authenticated else 'unknown')

        valid_statuses = ['pending', 'tp', 'fp', 'stale', 'unknown']
        if status not in valid_statuses:
            return JsonResponse({"code": 400, "error": f"Invalid status. Must be one of: {valid_statuses}"})

        with transaction.atomic():
            task = ScanTask.objects.select_for_update().filter(
                pk=task_id).first()
            if not task:
                return JsonResponse({"code": 404, "error": "Task not found"})
            snapshot = task_queryset(task)
            snapshot_ids = set(snapshot.values_list('id', flat=True))
            writable_ids = set()
            for row in snapshot.select_for_update():
                eligible, _reason = result_review_eligibility(row, task)
                if eligible:
                    writable_ids.add(row.id)
            writable = snapshot.filter(pk__in=writable_ids)
            skipped = len(snapshot_ids - writable_ids)
            rows = review_results(
                writable, status, actor=verified_by, notes='', source='bulk',
                mode='api', event_notes='batch verify task %s' % task_id,
                update_notes=False, task_scope=task.pk)
            count = len(rows)

        return JsonResponse({
            "code": 200,
            "message": f"Marked {count} results as {status}",
            "data": {"count": count, "writable": count, "skipped": skipped,
                     "status": status}
        })
