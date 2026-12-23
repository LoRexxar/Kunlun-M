import json
import os
import sys
import subprocess
import uuid
from datetime import timedelta

from django.db import connection, transaction
from django.utils import timezone

from Kunlun_M import settings
from web.index.models import ScanSlot, ScanTask
from web.index.cleanup import cleanup_packages


def owns_claim(task):
    if task.is_finished != 2 or not task.started_at:
        return False
    try:
        options = json.loads(task.options_json or '{}')
    except ValueError:
        return False
    return isinstance(options, dict) and options.get('_dispatch_claim') == task.started_at.timestamp()


def current_run(task):
    return ScanTask.objects.filter(pk=task.pk, is_finished=2, started_at=task.started_at,
                                   pid=task.pid, options_json=task.options_json,
                                   dispatch_attempt=task.dispatch_attempt)


def _slots_ready():
    try:
        return ScanSlot._meta.db_table in connection.introspection.table_names()
    except Exception:
        return False


def release_slot(task_id, claim=None):
    """任务结束、失败或取消后释放其槽位；仅清除仍由该任务持有的槽位。"""
    if not task_id or not _slots_ready():
        return
    query = ScanSlot.objects.filter(task_id=int(task_id))
    if claim is not None:
        query = query.filter(claim=str(claim))
    query.update(task_id=None, claim='')


def _ensure_slots(max_concurrency):
    for index in range(max_concurrency):
        try:
            ScanSlot.objects.get_or_create(slot=index)
        except Exception:
            pass


def _release_stale_slots():
    if not _slots_ready():
        return
    running = {task.pk: task for task in ScanTask.objects.filter(
        is_finished=2, started_at__isnull=False)}
    for slot in ScanSlot.objects.exclude(task_id__isnull=True):
        task = running.get(slot.task_id)
        if task is None or not owns_claim(task):
            ScanSlot.objects.filter(pk=slot.pk, task_id=slot.task_id).update(
                task_id=None, claim='')


def _adopt_unslotted_runs(max_concurrency):
    if not _slots_ready():
        return
    for task in ScanTask.objects.filter(is_finished=2, started_at__isnull=False):
        if not owns_claim(task) or ScanSlot.objects.filter(task_id=task.pk).exists():
            continue
        for index in range(max_concurrency):
            if ScanSlot.objects.filter(slot=index, task_id__isnull=True).update(
                    task_id=task.pk, claim=str(task.started_at.timestamp())):
                break


class _NoSlotAvailable(Exception):
    pass


def _claim_candidate(task, started_at, options, max_concurrency):
    """短事务内同时占用一个槽位并认领任务；冲突时整笔回滚。"""
    from web.index.task_lifecycle import claim_task
    result = claim_task(task.pk, started_at=started_at, options=options,
                        max_concurrency=max_concurrency)
    if result.outcome == 'no_slot':
        raise _NoSlotAvailable()
    if not result.ok:
        return False
    task.refresh_from_db()
    return True


def _reap_dead_processes():
    """回收启动阶段超时认领，以及能够确认进程不存在的运行中执行。"""
    from web.index.task_lifecycle import recover_tasks
    recover_tasks()


def _check_target_too_large(target_path):
    """检查目标目录是否过大，返回错误信息或 None。"""
    max_files = int(getattr(settings, "WEB_SCAN_MAX_FILES", 15000) or 15000)
    max_size_mb = int(getattr(settings, "WEB_SCAN_MAX_SIZE_MB", 100) or 100)

    total_size = 0
    file_count = 0
    try:
        for dirpath, dirnames, filenames in os.walk(target_path):
            for f in filenames:
                fp = os.path.join(dirpath, f)
                if os.path.exists(fp):
                    total_size += os.path.getsize(fp)
                    file_count += 1
            # 提前退出：已超限就不再遍历
            if file_count > max_files:
                break
    except Exception:
        return None

    if file_count > max_files:
        return f"Target too large: {file_count} files (limit {max_files}). Skipped to avoid OOM."
    size_mb = total_size / 1024 / 1024
    if size_mb > max_size_mb:
        return f"Target too large: {size_mb:.1f}MB (limit {max_size_mb}MB). Skipped to avoid OOM."
    return None


def try_dispatch():
    try:
        cleanup_packages()
    except Exception:
        pass

    # 回收已死进程：is_finished=2 但 PID 不存在
    _reap_dead_processes()
    if not _slots_ready():
        return 0
    _release_stale_slots()

    max_concurrency = int(getattr(settings, "WEB_SCAN_MAX_CONCURRENCY", 1) or 1)
    max_concurrency = max(1, max_concurrency)
    _ensure_slots(max_concurrency)
    _adopt_unslotted_runs(max_concurrency)
    slots = ScanSlot.objects.filter(slot__lt=max_concurrency, task_id__isnull=True).count()
    if slots <= 0:
        return 0

    started = 0
    queued = ScanTask.objects.filter(is_finished=3, started_at=None, pid=None).exclude(
        options_json__in=["", "{}"]).exclude(options_json=None).order_by("id")
    for task in queued.iterator():
        if started >= slots:
            break
        try:
            options = json.loads(task.options_json)
        except ValueError:
            continue
        if not isinstance(options, dict) or not options:
            continue
        started_at = timezone.now()
        try:
            if not _claim_candidate(task, started_at, options, max_concurrency):
                continue
        except _NoSlotAvailable:
            break
        skip_reason = _check_target_too_large(task.target_path) if task.target_path else "Empty target_path."
        if skip_reason:
            from web.index.task_lifecycle import settle_failure
            settle_failure(task.pk, '', state=0, exit_code=-1,
                           error_message=skip_reason,
                           claim=str(task.started_at.timestamp()))
            continue
        # 预检期间可能已被取消并补位；失去本次认领归属后不得再启动原任务。
        if not current_run(task).exists():
            release_slot(task.pk, claim=str(task.started_at.timestamp()))
            continue

        try:
            cmd = _build_scan_cmd(task)
            proc = subprocess.Popen(
                cmd,
                cwd=getattr(settings, "PROJECT_DIRECTORY", None) or os.getcwd(),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            if current_run(task).update(pid=proc.pid):
                started += 1
            else:
                # 归属已变化（取消/超时恢复/新认领）：旧启动流程不得保留进程或释放新名额。
                if proc.poll() is None:
                    proc.terminate()
                release_slot(task.pk, claim=str(task.started_at.timestamp()))
        except Exception as e:
            from web.index.task_lifecycle import settle_failure
            settle_failure(task.pk, '', state=0, exit_code=-1,
                           error_message=str(e)[:2000],
                           claim=str(task.started_at.timestamp()))

    return started


def _build_scan_cmd(task):
    cmd = [sys.executable, settings.KUNLUN_MAIN, "scan", "--task-id", str(task.id), "-t", task.target_path, "-y"]

    opts = {}
    try:
        opts = json.loads(task.options_json) if task.options_json else {}
    except Exception:
        opts = {}

    language = (opts.get("language", "") or "").strip()
    if language:
        cmd += ["-lan", language]

    special_rules = (opts.get("special_rules", "") or "").strip()
    if special_rules:
        cmd += ["-r", special_rules]

    tamper_name = (opts.get("tamper_name", "") or "").strip()
    if tamper_name:
        cmd += ["-tp", tamper_name]

    black_path = (opts.get("black_path", "") or "").strip()
    if black_path:
        cmd += ["-b", black_path]

    if int(opts.get("unconfirm", 0) or 0) == 1:
        cmd += ["-uc"]

    if int(opts.get("unprecom", 0) or 0) == 1:
        cmd += ["-upc"]

    if int(opts.get("without_vendor", 0) or 0) == 1:
        cmd += ["--without-vendor"]

    if int(opts.get("no_cache", 0) or 0) == 1:
        cmd += ["--no-cache"]

    return cmd
