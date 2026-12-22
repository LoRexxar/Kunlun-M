import json
import os
import sys
import subprocess

from django.utils import timezone

from Kunlun_M import settings
from web.index.models import ScanTask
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
                                   pid=task.pid, options_json=task.options_json)


def _reap_dead_processes():
    """仅在能够确认进程不存在时回收本调度器认领的执行。"""
    if not sys.platform.startswith('linux') or not os.path.isdir('/proc/self'):
        return
    for task in ScanTask.objects.filter(is_finished=2, pid__gt=0, started_at__isnull=False):
        if not owns_claim(task):
            continue
        try:
            os.stat(f'/proc/{task.pid}')
        except FileNotFoundError:
            current_run(task).update(is_finished=0, finished_at=timezone.now(), exit_code=-1,
                                     error_message="Scan process exited unexpectedly (no exit code captured).",
                                     pid=None)
        except OSError:
            continue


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

    max_concurrency = int(getattr(settings, "WEB_SCAN_MAX_CONCURRENCY", 1) or 1)
    running = sum(owns_claim(task) for task in ScanTask.objects.filter(
        is_finished=2, started_at__isnull=False).only('started_at', 'options_json', 'is_finished'))
    slots = max_concurrency - running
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
        candidate = queued.filter(pk=task.pk, options_json=task.options_json, target_path=task.target_path)
        skip_reason = _check_target_too_large(task.target_path) if task.target_path else "Empty target_path."
        if skip_reason:
            candidate.update(is_finished=0, finished_at=timezone.now(), exit_code=-1, error_message=skip_reason)
            continue

        task.started_at = timezone.now()
        options['_dispatch_claim'] = task.started_at.timestamp()
        task.options_json = json.dumps(options, ensure_ascii=False)
        if not candidate.update(is_finished=2, started_at=task.started_at, options_json=task.options_json,
                                exit_code=None, error_message=None):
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
            elif ScanTask.objects.filter(pk=task.pk, started_at=task.started_at, is_finished=0,
                                         error_message="Cancelled by user.").exists() and proc.poll() is None:
                proc.terminate()
        except Exception as e:
            current_run(task).update(is_finished=0, finished_at=timezone.now(), exit_code=-1, error_message=str(e)[:2000])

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
