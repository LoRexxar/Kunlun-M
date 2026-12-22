import os
import shutil
from datetime import timedelta

from django.db import transaction
from django.utils import timezone

from Kunlun_M import settings
from web.index.models import ScanTask


def package_owner(path):
    """从上传路径识别原始目录，重试多次仍锁同一行。"""
    if not path:
        return None
    try:
        first = os.path.relpath(path, settings.PACKAGE_PATH).split(os.sep)[0]
    except ValueError:
        return None
    return int(first) if first.isdigit() else None


def cleanup_packages():
    retention_days = int(getattr(settings, "WEB_PACKAGE_RETENTION_DAYS", 7) or 7)
    if retention_days <= 0:
        return 0

    base = getattr(settings, "PACKAGE_PATH", None)
    if not base or not os.path.isdir(base):
        return 0

    threshold = timezone.now() - timedelta(days=retention_days)
    removed = 0

    for name in os.listdir(base):
        if not name.isdigit():
            continue
        task_id = int(name)
        t = ScanTask.objects.filter(id=task_id).first()
        if not t:
            continue
        if int(t.is_finished) not in [0, 1]:
            continue
        ft = t.finished_at or t.last_scan_time or t.created_at
        if not ft or ft > threshold:
            continue

        p = os.path.join(base, name)
        with transaction.atomic():
            owner = ScanTask.objects.select_for_update().filter(pk=t.pk, is_finished__in=(0, 1)).first()
            if not owner:
                continue
            active = ScanTask.objects.exclude(is_finished__in=(0, 1)).values_list(
                'target_path', 'source_dir', 'source_archive')
            if any(package_owner(path) == task_id for paths in active for path in paths):
                continue
            if os.path.isdir(p):
                shutil.rmtree(p, ignore_errors=True)
                removed += 1

    return removed

