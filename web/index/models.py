# -*- coding: utf-8 -*-
from __future__ import unicode_literals

import traceback
from django.db.utils import IntegrityError
from datetime import datetime

from django.db import models
from django.db.models import Max
from django.db import connection, transaction
from django.db.utils import OperationalError
import django.utils.timezone as timezone
from django import db

from Kunlun_M.const import TAMPER_TYPE
from utils.log import logger
from utils.utils import compare_vendor, abstract_version

import json
import os
import uuid
import hashlib
import contextvars


_EXECUTION_ATTEMPTS = contextvars.ContextVar('execution_attempts', default={})
_TRIAGE_OWNER = contextvars.ContextVar('triage_owner', default=None)
_ACTIVE_EXECUTION_TASK = contextvars.ContextVar('active_execution_task', default=None)


def set_execution_attempt(task_id, attempt):
    values = dict(_EXECUTION_ATTEMPTS.get())
    values[int(task_id)] = attempt or ''
    _EXECUTION_ATTEMPTS.set(values)


def clear_execution_attempt(task_id, attempt=None):
    values = dict(_EXECUTION_ATTEMPTS.get())
    task_id = int(task_id)
    if attempt is None or values.get(task_id) == attempt:
        values.pop(task_id, None)
        _EXECUTION_ATTEMPTS.set(values)


def current_execution_attempt(task_id):
    return _EXECUTION_ATTEMPTS.get().get(int(task_id), '')


def set_active_execution_task(task_id):
    return _ACTIVE_EXECUTION_TASK.set(int(task_id))


def reset_active_execution_task(token):
    _ACTIVE_EXECUTION_TASK.reset(token)


def current_active_execution_task():
    return _ACTIVE_EXECUTION_TASK.get()


def set_triage_owner(job_id, owner):
    return _TRIAGE_OWNER.set((int(job_id), owner))


def reset_triage_owner(token):
    _TRIAGE_OWNER.reset(token)


def triage_write_allowed():
    context = _TRIAGE_OWNER.get()
    if context is None:
        return True
    job_id, owner = context
    row = (AiTriageQueue.objects.filter(pk=job_id)
           .values_list('owner_token', 'status', 'lease_expires_at').first())
    if not row:
        return False
    token, status, lease = row
    return (token == owner and status == 'running'
            and lease is not None and lease > timezone.now())


def triage_claim_active():
    context = _TRIAGE_OWNER.get()
    if context is None:
        return True
    job_id, owner = context
    row = (AiTriageQueue.objects.filter(pk=job_id)
           .values_list('owner_token', 'status', 'lease_expires_at').first())
    if not row:
        return False
    token, status, lease = row
    return (token == owner and status == 'running'
            and lease is not None and lease > timezone.now())


def renew_triage_lease(seconds=300):
    from datetime import timedelta
    context = _TRIAGE_OWNER.get()
    if context is None:
        return True
    job_id, owner = context
    now = timezone.now()
    return bool(AiTriageQueue.objects.filter(
        pk=job_id, owner_token=owner, status='running',
        lease_expires_at__gt=now
    ).update(lease_expires_at=now + timedelta(seconds=seconds), updated_at=now))


def record_triage_progress(delta=1):
    context = _TRIAGE_OWNER.get()
    if context is None:
        return False
    job_id, owner = context
    now = timezone.now()
    return bool(AiTriageQueue.objects.filter(
        pk=job_id, owner_token=owner, status='running',
        lease_expires_at__gt=now
    ).update(processed=models.F('processed') + int(delta), updated_at=now))


def md5(content):
    """
    MD5 Hash
    :param content:
    :return:
    """
    content = content.encode('utf8')
    return hashlib.md5(content).hexdigest()


def check_effective(pre_versions):
    return_versions = []

    for pv in pre_versions:
        if pv:
            return_versions.append(pv)

    return return_versions


class Project(models.Model):
    project_name = models.CharField(max_length=200)
    project_des = models.TextField(null=True)
    project_origin = models.CharField(max_length=500, null=True)
    project_hash = models.CharField(max_length=32)
    # 稳定来源标识与核对状态；显示名可重复，历史无名源项目保留待核。
    project_identity = models.CharField(max_length=500, null=True, blank=True, default=None)
    identity_status = models.CharField(max_length=20, default='needs_review', db_index=True)


def task_project_identity(task):
    """为任务计算可重复的来源标识；只有真实持久路径或归档可作为来源。"""
    target = (getattr(task, 'target_path', '') or '').strip()
    if target:
        return 'path:' + os.path.normcase(os.path.realpath(os.path.abspath(target)))
    archive = (getattr(task, 'source_archive', '') or '').strip()
    if archive:
        return 'archive:' + archive
    return 'name:' + (getattr(task, 'task_name', '') or '')


def list_identity_review_projects():
    """列出历史来源信息缺失、需要人工核对的存量项目；不自动改名或改标签。"""
    return list(Project.objects.filter(
                    models.Q(identity_status='needs_review')
                    | models.Q(project_identity__startswith='name:'))
                .order_by('project_name', 'id')
                .values('id', 'project_name', 'project_hash', 'project_identity',
                        'identity_status', 'project_origin'))


def _escape_like(value):
    """转义 LIKE 查询中的特殊字符 % 和 _，防止用户输入被当作通配符"""
    return value.replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\')


def search_project_by_name(project_name):
    """
        支持*语法的查询
        :param project_name:
        :return:
        """
    explicit_ids = ScanTask.objects.exclude(
        project_id=0).values('project_id')
    missing_tasks = list(ScanTask.objects.filter(project_id=0).only(
        'id', 'project_id', 'target_path', 'source_archive', 'task_name'))
    resolved_missing = (
        resolve_tasks_project_ids_readonly(missing_tasks)
        if missing_tasks else {})
    extra_ids = {pid for pid in resolved_missing.values() if pid}
    if extra_ids:
        base = Project.objects.filter(
            models.Q(id__in=explicit_ids) | models.Q(id__in=extra_ids))
    else:
        base = Project.objects.filter(id__in=explicit_ids)

    if not project_name:
        ps = base.order_by('-id')
        return ps

    # 仅解析产品 * 通配符；其他字符（_、%）作为字面量交给 ORM。
    stripped = project_name.strip('*')

    if project_name.startswith('*'):
        if project_name.endswith('*'):
            ps = base.filter(project_name__icontains=stripped).order_by('-id')

        else:
            ps = base.filter(project_name__iendswith=stripped).order_by('-id')

    else:
        if project_name.endswith('*'):
            ps = base.filter(project_name__istartswith=stripped).order_by('-id')

        else:
            ps = base.filter(project_name__iexact=stripped).order_by('-id')

    return ps


def tasks_for_project_readonly(project_id):
    """项目范围内的只读任务集合：显式归属 + 可唯一解析的缺号历史任务。"""
    explicit = list(ScanTask.objects.filter(
        project_id=project_id).order_by('-id'))
    missing = list(ScanTask.objects.filter(project_id=0).only(
        'id', 'project_id', 'target_path', 'source_archive', 'task_name'))
    if missing:
        resolved = resolve_tasks_project_ids_readonly(missing)
        explicit.extend(
            task for task in missing
            if resolved.get(task.pk) == project_id)
    explicit.sort(key=lambda task: -task.pk)
    return explicit


class ProjectVendors(models.Model):
    project_id = models.IntegerField()
    name = models.CharField(max_length=200)
    version = models.CharField(max_length=50, null=True)
    language = models.CharField(max_length=20)
    source = models.CharField(max_length=100, null=True, default=None)
    ext = models.CharField(max_length=100, null=True, default=None)
    hash = models.CharField(max_length=32)
    published_task_id = models.IntegerField(default=0, db_index=True)
    published_run_at = models.DateTimeField(null=True, blank=True)

    def save(self, *args, **kwargs):
        source = self.source or ""
        self.hash = md5("{},{},{},{}".format(self.project_id, self.name, self.language, source))
        super().save(*args, **kwargs)


def project_vendor_from_snapshot(snapshot):
    return _upsert_project_vendor(snapshot.project_id, snapshot.name, snapshot.version,
                                  snapshot.language, snapshot.source, snapshot.ext, snapshot.task_id)


def vendor_identity(project_id, name, language, source):
    return int(project_id), name, language, (source or '').strip()


def find_vendor(pid, name, language, source, task_id=None):
    if connection.vendor == 'sqlite':
        Project.objects.filter(pk=pid).update(project_name=models.F('project_name'))
    Project.objects.select_for_update().get(pk=pid)
    key = vendor_identity(pid,name,language,source)
    query = (ProjectVendors.objects.all() if task_id is None else
             TaskVendorSnapshot.objects.filter(task_id=task_id))
    rows = [v for v in query.select_for_update().filter(project_id=pid,name=name,language=language)
            if vendor_identity(v.project_id,v.name,v.language,v.source)==key]
    if len(rows)>1:
        raise ValueError('组件身份歧义')
    return rows[0] if rows else None


def update_and_new_project_vendor(project_id, name, version, language, source=None, ext=None):
    active_task = current_active_execution_task()
    if active_task is not None:
        context_attempt = current_execution_attempt(active_task)
        with transaction.atomic():
            locked = (ScanTask.objects.select_for_update()
                      .filter(pk=int(active_task)).first())
            if (locked is not None
                    and int(locked.project_id or 0) == int(project_id or 0)
                    and locked.is_finished == 2 and context_attempt
                    and (locked.execution_attempt or '') == context_attempt):
                try:
                    declarations = (
                        json.loads(locked.vendor_declarations or '[]')
                        if locked.vendor_declaration_attempt == context_attempt else [])
                except (TypeError, ValueError):
                    declarations = []
                item = {
                    'name': name, 'version': version, 'language': language,
                    'source': (source or '').strip() or None, 'ext': ext,
                }
                key = vendor_identity(project_id,name,language,source)
                declarations = [
                    old for old in declarations
                    if vendor_identity(project_id,old.get('name'),old.get('language'),old.get('source')) != key
                ]
                declarations.append(item)
                ScanTask.objects.filter(pk=locked.pk).update(
                    vendor_declarations=json.dumps(
                        declarations, ensure_ascii=False, default=str),
                    vendor_declaration_attempt=context_attempt)
                return True
        # 处于失效执行上下文的回调不得绕过暂存直接修改项目清单。
        return False
    return _upsert_project_vendor(project_id, name, version, language, source, ext)


def task_run_time(task):
    """可用于比较先后的任务运行时刻；时间缺失或不可比时返回 None。"""
    if task is None or not getattr(task, 'ordering_time_valid', True):
        return None
    for value in (getattr(task, 'created_at', None),
                  getattr(task, 'finished_at', None)):
        if value is None:
            continue
        if timezone.is_naive(value):
            return None
        return value
    return None


def compare_task_source_time(incoming, existing):
    """比较两个任务的来源时间；不可比或同刻返回 unknown/same。"""
    incoming_at = task_run_time(incoming)
    existing_at = task_run_time(existing)
    if incoming_at is None or existing_at is None:
        return 'unknown'
    if incoming_at > existing_at:
        return 'newer'
    if incoming_at < existing_at:
        return 'older'
    return 'same'


def task_write_eligibility(task, operation='stage'):
    """单条、批量、发布与复核共用的任务写入资格入口。"""
    if task is None:
        return False, 'missing_task'
    state = task.is_finished
    if operation in ('stage', 'append'):
        if state == 2:
            return True, 'running'
        if state == 1:
            return True, 'success_supplement'
        return False, 'task_state'
    if operation == 'publish':
        return state == 1, ('success' if state == 1 else 'task_state')
    if operation == 'review':
        return state == 1, ('success' if state == 1 else 'task_state')
    return False, 'unknown_operation'


_UNSET_TASK = object()


def result_review_eligibility(result, task=_UNSET_TASK):
    """人工复核统一规则：已成功任务、活跃已发布且归属明确的任务结果。"""
    if result is None or not result.is_active:
        return False, 'inactive_or_missing'
    if task is _UNSET_TASK:
        task = ScanTask.objects.filter(pk=result.scan_task_id).only(
            'project_id', 'target_path', 'source_archive', 'task_name',
            'is_finished').first()
    if task is None:
        return False, 'task_missing'
    if task.pk != result.scan_task_id:
        return False, 'task_owner_mismatch'
    allowed, reason = task_write_eligibility(task, 'review')
    if not allowed:
        return False, reason
    project_id = task.project_id or get_scantask_project_id_readonly(task)
    if not project_id or result.scan_project_id != project_id:
        return False, 'project_unresolved_or_mismatch'
    return True, 'eligible'


@transaction.atomic
def _upsert_project_vendor(project_id, name, version, language, source=None,
                           ext=None, source_task_id=0):
    source = (source or '').strip()
    vendor = find_vendor(project_id,name,language,source)
    if vendor:
        if vendor.published_task_id and not source_task_id:
            return False
        incoming = task_run_time(ScanTask.objects.filter(pk=source_task_id).first()) if source_task_id else None
        if vendor.published_task_id and vendor.published_task_id != source_task_id:
            previous = vendor.published_run_at
            if not incoming or not previous or incoming <= previous:
                logger.warning('组件来源较早或时间不可比较，保留当前值')
                return False
        vendor.version, vendor.ext = version, ext
        vendor.published_task_id, vendor.published_run_at = source_task_id, incoming
        vendor.save(update_fields=['version','ext','published_task_id','published_run_at'])
    else:
        v = ProjectVendors(project_id=project_id, name=name, version=version,
                           language=language, source=source or None, ext=ext,
                           published_task_id=int(source_task_id or 0),
                           published_run_at=task_run_time(
                               ScanTask.objects.filter(
                                   pk=int(source_task_id)).first()
                               if source_task_id else None))
        v.save()
    return True


@transaction.atomic
def apply_task_vendor_declarations(task_id, execution_attempt=None,
                                   expected_attempt=None):
    task = ScanTask.objects.select_for_update().filter(pk=int(task_id)).first()
    if not task or task.is_finished != 1:
        return 0
    declared_attempt = task.vendor_declaration_attempt or ''
    if execution_attempt is not None and (execution_attempt or '') != declared_attempt:
        return 0
    settled = task.settled_execution_attempt or ''
    if declared_attempt:
        if settled and settled != declared_attempt:
            return 0
    elif execution_attempt not in (None, ''):
        return 0
    if expected_attempt is not None and (expected_attempt or '') != declared_attempt:
        return 0
    if not task.vendor_declarations:
        return 0
    try:
        declarations = json.loads(task.vendor_declarations)
    except (TypeError, ValueError):
        return 0
    applied = 0
    for item in declarations:
        if not isinstance(item, dict) or not item.get('name'):
            continue
        source_norm = (item.get('source') or '').strip() or None
        name, language = item['name'], item.get('language') or ''
        snapshot = find_vendor(task.project_id,name,language,source_norm,task.pk)
        if snapshot:
            if (snapshot.version,snapshot.ext)!=(item.get('version'),item.get('ext')):
                raise ValueError('同任务组件快照冲突')
        else:
            snapshot = TaskVendorSnapshot.objects.create(
                task_id=task.pk,project_id=task.project_id,name=name,language=language,
                source=source_norm,version=item.get('version'),ext=item.get('ext'))
        project_vendor_from_snapshot(snapshot)
        applied += 1
    if applied:
        ScanTask.objects.filter(pk=task.pk).update(
            vendor_declarations='[]', vendor_declaration_attempt='')
    return applied


class VendorVulns(models.Model):
    # vuln
    vuln_id = models.CharField(max_length=200)
    title = models.TextField()
    description = models.TextField()
    severity = models.IntegerField()
    cves = models.TextField()
    reference = models.TextField()
    # affect vendor
    vendor_name = models.CharField(max_length=200)
    affected_versions = models.TextField(null=True)


def update_and_new_vendor_vuln(vendor, vuln):
    # v = VendorVulns.objects.filter(vuln_id=vuln["vuln_id"], vendor_name=vendor["name"], vendor_version=vendor["version"]).first()
    v = VendorVulns.objects.filter(vuln_id=vuln["vuln_id"]).first()

    # 检查版本比较
    if v:
        prev_versions = check_effective(v.affected_versions.split(','))

        if vendor["version"] not in prev_versions:
            prev_versions.append(vendor["version"])
            v.affected_versions = ','.join(prev_versions)
            v.description = vuln["description"]
            v.reference = vuln["reference"]

            try:
                v.save()
            except IntegrityError:
                logger.warn("[Model Save] vuln model not changed")

        if vuln["title"] != v.title or vuln["cves"] != v.cves:
            logger.debug("[Vendors] Vuln {} update".format(v.vuln_id))
            v.title = vuln["title"]
            v.description = vuln["description"]
            v.severity = vuln["severity"]
            v.cves = vuln["cves"]
            v.reference = vuln["reference"]
            try:
                v.save()
            except IntegrityError:
                logger.warn("[Model Save] vuln model not changed")
    else:
        v = VendorVulns(vuln_id=vuln["vuln_id"],
                        title=vuln["title"], description=vuln["description"],
                        severity=vuln["severity"], cves=vuln["cves"], reference=vuln["reference"],
                        vendor_name=vendor["name"], affected_versions=','.join(vuln["affected_versions"]))
        v.save()

    return v.id


class ScanTask(models.Model):
    current_publication_id = models.CharField(max_length=32, null=True)

    @property
    def display_publication_id(self):
        if hasattr(self, '_publication'):
            return self._publication[1]['publication_id']
        return self.current_publication_id

    project_id = models.IntegerField(default=0)
    task_name = models.CharField(max_length=200)
    target_path = models.CharField(max_length=300)
    parameter_config = models.TextField()
    created_at = models.DateTimeField(default=timezone.now)
    started_at = models.DateTimeField(null=True, default=None)
    finished_at = models.DateTimeField(null=True, default=None)
    exit_code = models.IntegerField(null=True, default=None)
    error_message = models.TextField(null=True, default=None)
    source_type = models.CharField(max_length=20, null=True, default=None)
    source_archive = models.CharField(max_length=500, null=True, default=None)
    source_dir = models.CharField(max_length=500, null=True, default=None)
    options_json = models.TextField(null=True, default=None)
    last_scan_time = models.DateTimeField(default=timezone.now)
    visit_token = models.CharField(max_length=64, default=uuid.uuid4)
    is_finished = models.IntegerField(default=3)
    pid = models.IntegerField(null=True, default=None)
    dispatch_attempt = models.CharField(max_length=64, default='', blank=True)
    claim_expires_at = models.DateTimeField(null=True, blank=True)
    execution_attempt = models.CharField(max_length=64, default='', blank=True, db_index=True)
    settled_execution_attempt = models.CharField(max_length=64, default='', blank=True)
    export_status = models.CharField(max_length=20, default='', blank=True)
    export_path = models.TextField(default='', blank=True)
    export_target_key = models.CharField(max_length=1000, default='', blank=True, db_index=True)
    export_pending_path = models.TextField(default='', blank=True)
    export_digest = models.CharField(max_length=64, default='', blank=True)
    export_error = models.TextField(default='', blank=True)
    export_attempt = models.CharField(max_length=64, default='', blank=True)
    export_delivered_at = models.DateTimeField(null=True, blank=True)
    vendor_declarations = models.TextField(default='[]', blank=True)
    vendor_declaration_attempt = models.CharField(max_length=64, default='', blank=True)
    vendor_snapshot_valid = models.BooleanField(null=True, blank=True, default=None)
    vendor_snapshot_expected = models.IntegerField(null=True, blank=True, default=None)
    ordering_time_valid = models.BooleanField(default=True)
    archived_state = models.IntegerField(null=True, blank=True)
    archived_pid = models.IntegerField(null=True, blank=True)
    archived_execution_attempt = models.CharField(max_length=64, default='', blank=True)
    archived_started_at = models.DateTimeField(null=True, blank=True)
    source_run_id = models.CharField(max_length=80, default='', blank=True, db_index=True)
    snapshot_history = models.TextField(default='', blank=True)

    def _save_fields(self, *args, **kwargs):
        if not self._state.adding:
            return super().save(*args, **kwargs)
        if not self.source_run_id:
            self.source_run_id = uuid.uuid4().hex
        # 检查project存不存在，如果不存在，那么新建一个
        project = Project.objects.filter(id=self.project_id).first()

        if not project:
            is_draft = (getattr(self, 'source_type', '') == 'upload'
                        and not (self.target_path or '').strip()
                        and not (self.source_archive or '').strip())
            identity = ('draft:' + uuid.uuid4().hex if is_draft
                        else task_project_identity(self))
            identity_hash = md5(identity)
            project2 = Project.objects.filter(project_hash=identity_hash).first()

            if project2:
                self.project_id = project2.id
            else:
                p = Project(project_name=self.task_name, project_hash=identity_hash,
                             project_origin='Upload' if is_draft else '',
                             project_identity=identity,
                             identity_status='needs_review' if is_draft else 'verified')
                p.save()
                self.project_id = p.id

        super().save(*args, **kwargs)

    def save(self, *args, **kwargs):
        args = list(args)
        if len(args) >= 4:
            update_fields = args[3]
            args = args[:3]
            if update_fields is None:
                kwargs.pop('update_fields', None)
            else:
                kwargs['update_fields'] = update_fields
        else:
            update_fields = kwargs.get('update_fields')
            if 'update_fields' in kwargs and update_fields is None:
                kwargs.pop('update_fields', None)
        update_fields = kwargs.get('update_fields')
        explicit_update_fields = update_fields is not None
        if explicit_update_fields:
            update_fields = list(update_fields)
            if not update_fields:
                return None
            kwargs['update_fields'] = update_fields
        if not self.pk or not ScanTask.objects.filter(pk=self.pk).exists():
            self._save_fields(*args, **kwargs)
            return None
        row = ScanTask.objects.filter(pk=self.pk).values(
            'is_finished', 'execution_attempt', 'dispatch_attempt',
            'claim_expires_at', 'started_at', 'pid', 'project_id').first()
        if (not explicit_update_fields or 'project_id' in update_fields):
            if int(self.project_id or 0) != int(row['project_id'] or 0):
                with transaction.atomic():
                    current = lock_task(self.pk)
                    reason = decide_project_change(current, self.project_id, update_fields)
                    if current.project_id != row['project_id']:
                        reason = '并发改属'
                    if reason:
                        self.refresh_from_db()
                        logger.warning('拒绝任务 %s 改属 %s', self.pk, reason)
                        return None
                    fields = set(update_fields or ['task_name','target_path','parameter_config','project_id'])
                    fields &= {'project_id','task_name','target_path','parameter_config','options_json'}
                    self._save_fields(*args, update_fields=list(fields))
                    return None
            if explicit_update_fields:
                update_fields = [name for name in update_fields if name != 'project_id']
        old_state = row['is_finished'] if row else None
        db_attempt = (row['execution_attempt'] or '') if row else ''
        metadata_fields = {
            'task_name', 'target_path', 'parameter_config', 'source_type',
            'source_archive', 'source_dir', 'last_scan_time', 'created_at',
        }
        no_active = not (db_attempt or row['dispatch_attempt']
                         or row['claim_expires_at'] or row['started_at'])
        if no_active and old_state in (3, 4):
            metadata_fields.add('options_json')
        state_requested = (
            not explicit_update_fields
            or (update_fields is not None and 'is_finished' in update_fields))
        if (not state_requested):
            allowed = set(metadata_fields)
            candidate = [name for name in (update_fields or [])
                         if name in allowed]
            if not candidate:
                return None
            kwargs['update_fields'] = candidate
            self._save_fields(*args, **kwargs)
            return None
        if old_state in (-1, 0, 1) and self.is_finished != old_state:
            logger.warning(
                "[INIT] Task %s save ignored: terminal state %s cannot change to %s.",
                self.pk, old_state, self.is_finished)
            return None
        if self.is_finished == 1 and old_state in (2, 3):
            from web.index.task_lifecycle import settle_success
            requested_keys = (set(update_fields) if explicit_update_fields
                              else {'task_name', 'target_path',
                                    'parameter_config', 'last_scan_time'})
            updates = {}
            for key in ('task_name', 'target_path', 'parameter_config',
                        'last_scan_time'):
                if key in requested_keys:
                    updates[key] = getattr(self, key)
            result = settle_success(
                self.pk, object_attempt=getattr(self, 'execution_attempt', '') or '',
                updates=updates)
            if not result.ok:
                logger.warning(
                    "[INIT] Task %s settlement ignored: %s.",
                    self.pk, result.outcome)
            return None
        if old_state == 2 and self.is_finished in (0, -1):
            from web.index.task_lifecycle import settle_failure
            requested_keys = (set(update_fields) if explicit_update_fields
                              else {'task_name', 'target_path',
                                    'parameter_config', 'last_scan_time'})
            updates = {}
            for key in ('task_name', 'target_path', 'parameter_config',
                        'last_scan_time'):
                if key in requested_keys:
                    updates[key] = getattr(self, key)
            result = settle_failure(
                self.pk, getattr(self, 'execution_attempt', '') or '',
                state=self.is_finished,
                exit_code=getattr(self, 'exit_code', None) or -1,
                error_message=getattr(self, 'error_message', '') or '',
                updates=updates)
            if not result.ok:
                logger.warning(
                    "[INIT] Task %s failure save ignored: %s.",
                    self.pk, result.outcome)
            return None
        allowed = set(metadata_fields)
        if no_active and old_state in (3, 4) and self.is_finished in (0, 3, 4, -1):
            allowed.update({'is_finished', 'finished_at', 'exit_code',
                            'error_message', 'pid'})
        if not explicit_update_fields:
            candidate = [f.name for f in self._meta.concrete_fields
                         if not f.primary_key and f.name in allowed]
        else:
            candidate = [name for name in update_fields if name in allowed]
        if not candidate:
            logger.warning(
                "[INIT] Task %s save ignored: no permitted fields.", self.pk)
            return None
        kwargs['update_fields'] = candidate
        self._save_fields(*args, **kwargs)


class ScanSlot(models.Model):
    """固定并发槽位；每个槽位最多绑定一个有效任务。"""
    slot = models.IntegerField(unique=True)
    task_id = models.IntegerField(null=True, blank=True, db_index=True)
    claim = models.CharField(max_length=64, default='')
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ('slot',)


def lock_task(pk):
    if connection.vendor == 'sqlite':
        ScanTask.objects.filter(pk=pk).update(project_id=models.F('project_id'))
    return ScanTask.objects.select_for_update().get(pk=pk)


def decide_project_change(task, pid, fields, *, binding=False):
    if task.project_id and not Project.objects.filter(pk=task.project_id).exists():
        return '旧项目无效'
    if not pid or not Project.objects.filter(pk=pid).exists():
        return '目标项目无效'
    if not binding and (task.is_finished != 4 or not task.project_id or
                        task.started_at or task.finished_at or task.pid or
                        task.dispatch_attempt or task.execution_attempt or
                        task.settled_execution_attempt or task.claim_expires_at):
        return '非空草稿'
    if task.vendor_declaration_attempt or task.vendor_declarations not in (None, '', '[]'):
        return '组件声明'
    for model, field in ((ScanResultTask,'scan_task_id'), (TaskResultStage,'task_id'), (TaskWriteBatch,'task_id'),
                         (ArchivedResultReceipt,'task_id'),
                         (ResultAnalysis,'task_id'), (TaintChain,'scan_task'),
                         (ResultAiTriage,'task_id'), (ResultAiTriage,'source_task_id'),
                         (NewEvilFunc,'scan_task_id'), (TaskVendorSnapshot,'task_id'),
                         (ProjectVendors,'published_task_id'), (ImportTaskMap,'task_id')):
        if model.objects.filter(**{field:task.pk}).exists():
            return model.__name__


@transaction.atomic
def get_and_check_scantask_project_id(scantask_id):
    st = lock_task(scantask_id)
    if st.project_id:
        return st.project_id
    identity = _stable_task_identity(st)
    matches = list(Project.objects.select_for_update().filter(project_hash=md5(identity))[:2]) if identity else []
    pid = matches[0].pk if len(matches)==1 and matches[0].project_identity in (None,'',identity) else 0
    if not pid or decide_project_change(st, pid, None, binding=True):
        return 0
    ScanTask.objects.filter(pk=st.pk).update(project_id=pid)
    return pid


def _stable_task_identity(task):
    identity = task_project_identity(task)
    return '' if (identity or '').startswith('name:') else identity


def resolve_tasks_project_ids_readonly(tasks):
    """批量只读解析任务项目号：不写项目、不写任务，名称或歧义返回 0。"""
    tasks = list(tasks)
    result = {task.pk: (task.project_id or 0) for task in tasks}
    pending = {}
    for task in tasks:
        if task.project_id:
            continue
        identity = _stable_task_identity(task)
        if identity:
            pending.setdefault(md5(identity), []).append(task.pk)
    if pending:
        hashes = {}
        for pid, phash in Project.objects.filter(
                project_hash__in=list(pending)).values_list('id', 'project_hash'):
            hashes.setdefault(phash, []).append(pid)
        for phash, task_pks in pending.items():
            matches = hashes.get(phash, [])
            if len(matches) == 1:
                for task_pk in task_pks:
                    result[task_pk] = matches[0]
    return result


def get_scantask_project_id_readonly(scantask_id):
    """只读解析任务所属项目，不创建项目也不回写任务。"""
    if isinstance(scantask_id, ScanTask):
        st = scantask_id
    else:
        st = ScanTask.objects.filter(id=scantask_id).first()
    if not st:
        return 0
    if st.project_id:
        return st.project_id
    identity = _stable_task_identity(st)
    if not identity:
        return 0
    matches = list(Project.objects.filter(
        project_hash=md5(identity)).values_list('id', flat=True)[:2])
    return matches[0] if len(matches) == 1 else 0


@transaction.atomic
def check_and_new_project_id(scantask_id, task_name, project_origin, project_des=""):
    st = ScanTask.objects.filter(id=scantask_id).first()
    if st is None:
        return None
    st = lock_task(st.pk)
    if not st.project_id and not get_and_check_scantask_project_id(st.pk):
        return None
    st.refresh_from_db()
    p = Project.objects.filter(id=st.project_id).first() if st.project_id else None

    if not p:
        return None
    else:
        if ((p.project_identity or '').startswith('draft:')
                and ((st.target_path or '').strip()
                     or (st.source_archive or '').strip())):
            identity = task_project_identity(st)
            identity_hash = md5(identity)
            other = Project.objects.filter(
                project_hash=identity_hash).exclude(pk=p.pk).first()
            if other:
                if (Project.objects.filter(project_hash=identity_hash).count()!=1
                        or decide_project_change(st, other.id, None, binding=True)):
                    return None
                ScanTask.objects.filter(pk=st.pk).update(project_id=other.id)
                p = other
            else:
                p.project_name = task_name
                p.project_identity = identity
                p.project_hash = identity_hash
                p.identity_status = 'verified'
        p.project_des = project_des
        p.project_origin = project_origin
        try:
            p.save()
        except IntegrityError:
            logger.warn("[Model Save] Project model not changed")

    return p.id


#     table = PrettyTable(
#         ['#', 'CVI', 'Rule(ID/Name)', 'Lang/CVE-id', 'Target-File:Line-Number',
#          'Commit(Author)', 'Source Code Content', 'Analysis'])
def display_source(code):
    return code.replace('\r\n', ' ').replace('\n', ' ').strip()[:200]


def result_identity(project, rule, language, path, code, occurrence=None):
    # 旧版恰好 50 字也可能是更长正文截断后的摘要，仅复用明确的短单值。
    if occurrence is None and len(code) < 50 and code == display_source(code) and len(path) <= 200:
        return md5(f'{project},{rule},{language},{path},{code}')
    identity = [project, str(rule), language, path, code, occurrence]
    return md5('v2:' + json.dumps(identity, ensure_ascii=False, separators=(',', ':')))


class ScanResultTask(models.Model):
    VERIFICATION_CHOICES = [
        ('', '未确认'),
        ('tp', 'True Positive'),
        ('fp', 'False Positive'),
        ('pending', '待验证'),
        ('unknown', '无法判断'),
    ]

    scan_project_id = models.IntegerField(default=0)
    scan_task_id = models.IntegerField()
    # result_id = models.IntegerField()
    cvi_id = models.CharField(max_length=20)
    language = models.CharField(max_length=20)
    vulfile_path = models.CharField(max_length=200)
    source_code = models.CharField(max_length=200)
    result_type = models.CharField(max_length=100)
    vul_hash = models.CharField(max_length=32, default='')
    is_unconfirm = models.BooleanField(default=False)
    is_active = models.BooleanField(default=True)
    # 验证状态字段
    # AI 自动分诊结论（扫描后由 AI 管线写入）
    ai_verdict = models.CharField(max_length=20, default='', blank=True)      # tp/fp/uncertain
    ai_confidence = models.CharField(max_length=10, default='', blank=True)   # high/medium/low
    ai_reasoning = models.TextField(default='', blank=True)
    ai_fix = models.TextField(default='', blank=True)
    ai_severity_adjust = models.CharField(max_length=10, default='', blank=True)  # up/keep/down
    ai_analyzed_at = models.DateTimeField(null=True, blank=True)
    # 自动结论来源：来源任务、证据版本、是否继承、是否需要重判。
    ai_source_task_id = models.IntegerField(null=True, blank=True)
    ai_evidence_version = models.CharField(max_length=64, default='', blank=True)
    ai_inherited = models.BooleanField(default=False)
    ai_needs_review = models.BooleanField(default=False)
    verification_status = models.CharField(
        max_length=10,
        choices=VERIFICATION_CHOICES,
        default='',
        db_index=True
    )
    verified_by = models.CharField(max_length=100, default='')
    verified_at = models.DateTimeField(null=True, blank=True)
    verification_notes = models.TextField(default='')
    # CVE 关联（人工/AI 复盘标记）: 形如 CVE-2026-110185，空串=未关联
    linked_cve = models.CharField(max_length=40, default='', blank=True, db_index=True)
    linked_cve_by = models.CharField(max_length=100, default='', blank=True)

    def save(self, *args, **kwargs):

        if not self.scan_project_id:
            scan_task = ScanTask.objects.filter(id=self.scan_task_id).first()
            self.scan_project_id = scan_task.project_id

        # 人工复核保存时，展示摘要无法还原完整正文和源位置。
        if not self.vul_hash:
            self.vul_hash = result_identity(self.scan_project_id, self.cvi_id, self.language,
                                            self.vulfile_path, self.source_code)
            self.source_code = display_source(self.source_code)
            self.vulfile_path = self.vulfile_path[:200]
        super().save(*args, **kwargs)


def canonical_result_project_map(results, task_map=None):
    """结果当前项目范围：任务归属与主行项目明确一致才属于该项目。"""
    rows = list(results)
    if not rows:
        return {}
    if task_map is None:
        task_ids = {row.scan_task_id for row in rows}
        task_map = {
            task.pk: task for task in ScanTask.objects.filter(
                pk__in=task_ids).only(
                'id', 'project_id', 'target_path', 'source_archive',
                'task_name')}
    missing_tasks = [task for task in task_map.values()
                     if not task.project_id]
    resolved = (
        resolve_tasks_project_ids_readonly(missing_tasks)
        if missing_tasks else {})
    project_by_task = {
        pk: (task.project_id or resolved.get(pk, 0))
        for pk, task in task_map.items()}
    scope = {}
    for row in rows:
        task_project = project_by_task.get(row.scan_task_id, 0)
        stored = row.scan_project_id or 0
        if task_project:
            scope[row.pk] = (
                task_project if stored in (0, task_project) else 0)
        else:
            scope[row.pk] = stored if stored else 0
    return scope


def results_for_project_readonly(project_id):
    """项目详情/筛选共用的结果集合，排除任务与主行冲突的重复归属。"""
    tasks = tasks_for_project_readonly(project_id)
    task_ids = [task.pk for task in tasks]
    candidates = list(ScanResultTask.objects.filter(
        is_active=1).filter(
        models.Q(scan_project_id=project_id)
        | models.Q(scan_task_id__in=task_ids)).order_by('pk'))
    if not candidates:
        return []
    task_map = {task.pk: task for task in tasks}
    missing_task_ids = {row.scan_task_id for row in candidates
                        if row.scan_task_id not in task_map}
    if missing_task_ids:
        for task in ScanTask.objects.filter(
                pk__in=missing_task_ids).only(
                'id', 'project_id', 'target_path', 'source_archive',
                'task_name'):
            task_map[task.pk] = task
    scope = canonical_result_project_map(candidates, task_map)
    return [row for row in candidates
            if scope.get(row.pk) == int(project_id)]


class ResultAnalysis(models.Model):
    """仅在主表无法完整表示回执时增量记录，按主键保留顺序。"""
    id = models.AutoField(primary_key=True)
    result = models.ForeignKey(ScanResultTask, on_delete=models.CASCADE)
    task_id = models.IntegerField()
    analysis = models.TextField(blank=True)
    is_unconfirm = models.BooleanField(default=False)

    class Meta:
        indexes = [models.Index(fields=['task_id', 'result'], name='result_analysis_task_idx')]


class ResultAiTriage(models.Model):
    """按任务保存自动分诊判断与来源，区分本次判断、继承和历史判断。"""
    result = models.ForeignKey(ScanResultTask, on_delete=models.CASCADE)
    task_id = models.IntegerField(db_index=True)
    ai_verdict = models.CharField(max_length=20, default='', blank=True)
    ai_confidence = models.CharField(max_length=10, default='', blank=True)
    ai_reasoning = models.TextField(default='', blank=True)
    ai_fix = models.TextField(default='', blank=True)
    ai_severity_adjust = models.CharField(max_length=10, default='', blank=True)
    ai_analyzed_at = models.DateTimeField(null=True, blank=True)
    source_task_id = models.IntegerField(null=True, blank=True)
    evidence_version = models.CharField(max_length=64, default='', blank=True)
    inherited = models.BooleanField(default=False)
    needs_review = models.BooleanField(default=False)

    class Meta:
        unique_together = (('result', 'task_id'),)
        indexes = [models.Index(fields=['task_id', 'result'], name='result_ai_task_idx')]


class ArchivedResultIdentity(models.Model):
    """归档的身份差量或隔离来源，不是执行凭据。"""
    id = models.AutoField(primary_key=True)
    project_id = models.IntegerField()
    result_id = models.IntegerField()
    evidence = models.TextField()

    class Meta:
        unique_together = (('project_id', 'result_id'),)


class ArchivedReceiptIssue(models.Model):
    """原始缺项保留在账，补证后仍可辨认旧包重放。"""
    id = models.AutoField(primary_key=True)
    project_id = models.IntegerField()
    issue_key = models.CharField(max_length=64)
    detail = models.TextField()
    resolved = models.BooleanField(default=False)

    class Meta:
        unique_together = (('project_id', 'issue_key'),)


class ArchivedGraphGap(models.Model):
    """每次缺件的原始凭据独立留存。补齐只登记核验过的包摘要。"""
    task = models.ForeignKey(ScanTask, on_delete=models.CASCADE)
    project_id = models.IntegerField()
    origin = models.TextField()
    identity = models.CharField(max_length=64)
    repaired_by = models.CharField(max_length=64, default='')

    class Meta:
        unique_together = (('task', 'identity'),)


class ArchivedPublication(models.Model):
    """外来发布原文与本库编号对照。没有执行、缓存或交付权限。"""
    task = models.OneToOneField(ScanTask, primary_key=True, on_delete=models.CASCADE)
    project_id = models.IntegerField()
    source_id = models.CharField(max_length=32, db_index=True)
    archive_digest = models.CharField(max_length=64)
    payload = models.TextField()
    checksum = models.CharField(max_length=64)


class ArchivedResultReceipt(models.Model):
    """仅供归档往返的历史配对，不参与执行、暂存发布或写权限判断。"""
    id = models.AutoField(primary_key=True)
    project_id = models.IntegerField()
    task_id = models.IntegerField()
    result_id = models.IntegerField()

    class Meta:
        unique_together = (('project_id', 'task_id', 'result_id'),)


class TaskWriteBatch(models.Model):
    id = models.AutoField(primary_key=True)
    task_id = models.IntegerField()
    execution_attempt = models.CharField(max_length=64, default='')
    producer = models.CharField(max_length=64)
    batch_key = models.CharField(max_length=160)
    state = models.CharField(max_length=16, default='OPEN')
    owner = models.CharField(max_length=32)
    expected_rows = models.IntegerField()
    payload_digest = models.CharField(max_length=64, default='')
    shard_manifest = models.TextField(null=True)

    class Meta:
        unique_together = (('task_id','execution_attempt','producer','batch_key'),)


class TaskResultStage(models.Model):
    batch = models.ForeignKey(TaskWriteBatch, null=True, on_delete=models.PROTECT)
    ordinal = models.IntegerField(null=True)
    """按任务暂存的原始回执与关联，成功结算时再发布到项目主表。"""
    task_id = models.IntegerField(db_index=True)
    sequence = models.IntegerField(default=0)
    params_json = models.TextField()
    chain_json = models.TextField(default='[]')
    published = models.BooleanField(default=False, db_index=True)
    published_result_id = models.IntegerField(null=True, blank=True)
    execution_attempt = models.CharField(max_length=64, default='', blank=True, db_index=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        unique_together = (('batch','ordinal'),)
        ordering = ('task_id', 'sequence', 'id')
        indexes = [
            models.Index(fields=['task_id', 'published'], name='task_stage_task_pub_idx'),
        ]


class TaintChain(models.Model):
    """漏洞传播链路存储（替代 ResultFlow_* 动态表）"""
    scan_task = models.IntegerField(db_index=True)
    vul_result = models.IntegerField(db_index=True)
    chain_index = models.IntegerField(default=0)
    step_order = models.IntegerField(default=0)
    node_label = models.CharField(max_length=50)
    node_name = models.CharField(max_length=500)
    file_path = models.CharField(max_length=500)
    lineno = models.IntegerField(default=0)
    vid = models.IntegerField(null=True, blank=True)
    source_code = models.TextField(default='')

    class Meta:
        db_table = 'taint_chain'
        ordering = ['vul_result', 'chain_index', 'step_order']
        indexes = [
            models.Index(fields=['scan_task', 'vul_result']),
            models.Index(fields=['vul_result', 'chain_index']),
        ]


def get_and_check_scanresult(scan_task_id, repair=False):
    """返回结果模型；普通读取全程只读，显式 repair 只复用统一迁移入口。"""
    if repair and scan_task_id is not None:
        migrate_result_project_ownership(
            scan_task_id=scan_task_id, apply=True)
    return ScanResultTask


def audit_result_project_ownership(scan_task_id=None):
    """逐行核对结果归属，仅输出预览；不修改任何结果或任务。"""
    rows = ScanResultTask.objects.all()
    if scan_task_id is not None:
        rows = rows.filter(scan_task_id=scan_task_id)
    task_objs = {task.pk: task for task in ScanTask.objects.filter(
        pk__in=rows.values('scan_task_id'))}
    resolved = {}
    if any(not task.project_id for task in task_objs.values()):
        resolved = resolve_tasks_project_ids_readonly(
            list(task_objs.values()))
    task_map = {
        pk: (task.project_id or resolved.get(pk, 0))
        for pk, task in task_objs.items()}
    expected_ids = {pid for pid in task_map.values() if pid}
    existing_project_ids = set()
    if expected_ids:
        existing_project_ids = set(Project.objects.filter(
            pk__in=expected_ids).values_list('pk', flat=True))
    report = {'total': 0, 'ok': 0, 'missing': 0, 'conflict': 0,
              'unresolved': 0, 'rows': [], 'plan': []}
    planned_targets = set()
    for row in rows.order_by('pk'):
        expected = task_map.get(row.scan_task_id) or 0
        new_hash = None
        action = None
        reason = ''
        if expected and expected not in existing_project_ids:
            status = 'unresolved'
            reason = '目标任务项目不存在'
        elif not row.scan_project_id:
            status = 'missing'
            if expected:
                new_hash, mode = _ownership_identity_plan(row, expected)
                if new_hash is None:
                    status = 'unresolved'
                    reason = '缺少可重建的原身份证据（截断正文、位置或摘要不匹配）'
                elif ScanResultTask.objects.filter(
                        scan_project_id=expected, vul_hash=new_hash,
                    ).exclude(pk=row.pk).exists():
                    status = 'conflict'
                    reason = '目标项目已存在相同身份结果（含停用记录）'
                elif (expected, new_hash) in planned_targets:
                    status = 'conflict'
                    reason = '同批申请目标身份重复，未占用未决目标'
                else:
                    planned_targets.add((expected, new_hash))
                    action = ('update_project_and_hash'
                              if new_hash != row.vul_hash
                              else 'update_project_only')
            else:
                status = 'unresolved'
                reason = '任务没有可用目标项目归属'
        elif not expected:
            status = 'unresolved'
            reason = '任务缺少可用项目归属'
        elif row.scan_project_id != expected:
            status = 'conflict'
            reason = '结果项目与任务项目不一致'
        else:
            current_hash = result_identity(
                expected, row.cvi_id, row.language,
                row.vulfile_path, row.source_code)
            old_hash = _ownership_old_project_hash(row)
            if (row.vul_hash != current_hash and old_hash
                    and row.vul_hash == old_hash):
                status = 'conflict'
                reason = '结果摘要可证来自项目0，与当前项目号不一致'
                new_hash = current_hash
            else:
                status = 'ok'
        report['total'] += 1
        report[status] += 1
        plan_item = {
            'result_id': row.pk,
            'scan_task_id': row.scan_task_id,
            'old_project_id': row.scan_project_id,
            'new_project_id': expected,
            'old_vul_hash': row.vul_hash,
            'new_vul_hash': new_hash,
            'status': status,
            'action': action,
            'reason': reason,
        }
        if status == 'missing' or status != 'ok':
            report['plan'].append(plan_item)
        if status != 'ok':
            report['rows'].append({
                'result_id': row.pk,
                'scan_task_id': row.scan_task_id,
                'scan_project_id': row.scan_project_id,
                'old_project_id': row.scan_project_id,
                'old_vul_hash': row.vul_hash,
                'expected_project_id': expected,
                'status': status,
                'action': action,
                'new_vul_hash': new_hash,
                'reason': reason,
            })
    return report


def _ownership_identity_plan(row, expected_project_id):
    """返回 (目标摘要, 模式)；只有完整短单值证据可重建原摘要。"""
    new_hash = result_identity(
        expected_project_id, row.cvi_id, row.language,
        row.vulfile_path, row.source_code)
    if row.vul_hash == new_hash:
        return new_hash, 'project_only'
    old_hash = _ownership_old_project_hash(row)
    if old_hash and row.vul_hash == old_hash:
        return new_hash, 'project_and_hash'
    return None, 'unresolved'


def _ownership_old_project_hash(row):
    """仅完整短单值可确证项目0旧摘要；occurrence/截断未知不改写。"""
    code = row.source_code or ''
    path = row.vulfile_path or ''
    short_exact = (
        len(code) < 50 and code == display_source(code)
        and len(path) <= 200)
    if not short_exact:
        return None
    return result_identity(0, row.cvi_id, row.language, path, code)


def migrate_result_project_ownership(scan_task_id=None, apply=False):
    """先预览再迁移：只补缺失归属，冲突保持待核；apply=True 才明确写库并返回审计记录。"""
    report = audit_result_project_ownership(scan_task_id=scan_task_id)
    report['preview'] = not apply
    report['applied'] = 0
    report['changes'] = []
    report['skipped'] = []
    if apply:
        with transaction.atomic():
            claimed_targets = set()
            for item in report['rows']:
                if item['status'] != 'missing' or not item['expected_project_id']:
                    continue
                task = ScanTask.objects.select_for_update().filter(
                    pk=item['scan_task_id']).only(
                    'project_id', 'target_path', 'source_archive',
                    'task_name').first()
                if task is None:
                    report['skipped'].append({
                        'result_id': item['result_id'],
                        'reason': '计划任务不存在',
                    })
                    continue
                expected_project = Project.objects.filter(
                    pk=item['expected_project_id']).first()
                if expected_project is None:
                    report['skipped'].append({
                        'result_id': item['result_id'],
                        'reason': '计划目标项目不存在',
                    })
                    continue
                expected = task.project_id
                if not expected:
                    expected = get_scantask_project_id_readonly(task)
                if not expected or expected != item['expected_project_id']:
                    report['skipped'].append({
                        'result_id': item['result_id'],
                        'reason': '执行时任务归属已变化',
                        'planned_task_id': item['scan_task_id'],
                        'current_task_id': task.pk,
                    })
                    continue
                row = ScanResultTask.objects.select_for_update().filter(
                    pk=item['result_id']).first()
                if (row is None or row.scan_task_id != item['scan_task_id']
                        or row.scan_task_id != task.pk
                        or row.scan_project_id != item['old_project_id']
                        or row.scan_project_id != 0
                        or row.vul_hash != item['old_vul_hash']):
                    report['skipped'].append({
                        'result_id': item['result_id'],
                        'reason': '执行时结果归属、任务或原摘要已变化',
                    })
                    continue
                new_hash, _mode = _ownership_identity_plan(row, expected)
                if new_hash is None or new_hash != item['new_vul_hash']:
                    report['skipped'].append({
                        'result_id': item['result_id'],
                        'reason': '执行时身份计划已变化',
                    })
                    continue
                if (expected, new_hash) in claimed_targets:
                    report['skipped'].append({
                        'result_id': item['result_id'],
                        'reason': '同批目标身份重复',
                    })
                    continue
                if ScanResultTask.objects.filter(
                        scan_project_id=expected, vul_hash=new_hash,
                    ).exclude(pk=row.pk).exists():
                    report['skipped'].append({
                        'result_id': item['result_id'],
                        'reason': '执行时目标项目已有相同身份结果',
                    })
                    continue
                values = {'scan_project_id': expected}
                if new_hash != row.vul_hash:
                    values['vul_hash'] = new_hash
                updated = ScanResultTask.objects.filter(
                    pk=row.pk, scan_task_id=item['scan_task_id'],
                    scan_project_id=0, vul_hash=item['old_vul_hash']).update(
                    **values)
                if updated:
                    claimed_targets.add((expected, new_hash))
                    report['applied'] += 1
                    report['changes'].append({
                        'result_id': row.pk,
                        'old_project_id': 0,
                        'new_project_id': expected,
                    })
                    logger.info(
                        "[OWNERSHIP] result %s project 0 -> %s%s",
                        row.pk, expected,
                        '' if new_hash == row.vul_hash else ' (identity rebuilt)')
                else:
                    report['skipped'].append({
                        'result_id': item['result_id'],
                        'reason': '条件更新未命中，执行时状态已变化',
                    })
    return report


MULTIPLE_ANALYSES = "多条说明（并列）"


def _stage_table_ready():
    try:
        return TaskResultStage._meta.db_table in connection.introspection.table_names()
    except Exception:
        return False


def _normalize_stage_params(params):
    params = dict(params)
    params.setdefault('is_active', True)
    params.setdefault('is_unconfirm', None)
    params.setdefault('occurrence', None)
    return params


def _assert_stage_owner(scan_task_id, task=None):
    if scan_task_id is None:
        return
    if task is None:
        task = ScanTask.objects.get(pk=scan_task_id)
    owner = task.execution_attempt
    allowed, _decision = task_write_eligibility(task, 'stage')
    if not allowed:
        raise RuntimeError('task is not writable')
    owner = owner or ''
    context_attempt = current_execution_attempt(scan_task_id)
    if owner and context_attempt != owner:
        raise RuntimeError('stale execution attempt cannot stage results')
    if not owner and context_attempt:
        raise RuntimeError('execution no longer owns task')


def _stage_scan_result(scan_task_id, params):
    from web.write_batches import write_batch
    return write_batch(scan_task_id,'single',None,1,lambda:[(params,[])])[0]


@transaction.atomic
def _stage_scan_results(scan_task_id, params_list):
    """兼容显式分步调用，补齐前不授予结算资格。"""
    from web.write_batches import write_batch
    task = lock_task(scan_task_id)
    if not task_write_eligibility(task,'stage')[0]:
        return []
    if task.is_finished!=2:
        raise RuntimeError('成功补录必须整批提交')
    rows = write_batch(scan_task_id,'legacy',None,len(params_list),
                       lambda:[(params,[]) for params in params_list])
    if rows:
        TaskWriteBatch.objects.filter(pk=rows[0].batch_id).update(state='ASSEMBLING')
        TaskResultStage.objects.filter(batch_id=rows[0].batch_id).update(chain_json='')
    return rows


def _chain_evidence_rows(result, task_id, chain_rows=None):
    if chain_rows is None:
        rows = TaintChain.objects.filter(
            scan_task=int(task_id), vul_result=result.id
        ).order_by('chain_index', 'step_order', 'id')
        return [{
            'node_label': r.node_label or '',
            'node_name': r.node_name or '',
            'file_path': r.file_path or '',
            'lineno': int(r.lineno or 0),
            'vid': r.vid,
            'source_code': r.source_code or '',
        } for r in rows]
    out = []
    for row in chain_rows or []:
        if hasattr(row, 'node_label'):
            out.append({
                'node_label': row.node_label or '',
                'node_name': row.node_name or '',
                'file_path': row.file_path or '',
                'lineno': int(row.lineno or 0),
                'vid': row.vid,
                'source_code': row.source_code or '',
            })
        elif isinstance(row, dict):
            out.append({
                'node_label': str(row.get('node_label') or row.get('type') or ''),
                'node_name': str(row.get('node_name') or row.get('content') or ''),
                'file_path': str(row.get('file_path') or row.get('path') or ''),
                'lineno': int(row.get('lineno') or 0),
                'vid': row.get('vid'),
                'source_code': str(row.get('source_code') or row.get('source') or ''),
            })
        elif isinstance(row, (list, tuple)):
            out.append({
                'node_label': str(row[0] if len(row) > 0 else ''),
                'node_name': str(row[1] if len(row) > 1 else ''),
                'file_path': str(row[2] if len(row) > 2 else ''),
                'lineno': int(float(row[3])) if len(row) > 3 and row[3] else 0,
                'vid': row[4] if len(row) > 4 else None,
                'source_code': str(row[5] if len(row) > 5 else ''),
            })
    return out


def result_ai_evidence_version(result, task_id=None, analysis_text=None, occurrence=None,
                               chain_rows=None):
    """按当前任务可见证据生成版本指纹，用于区分可继承与需要重判。"""
    task_id = int(task_id if task_id is not None else result.scan_task_id)
    analyses = set(ResultAnalysis.objects.filter(
        result_id=result.id, task_id=task_id).values_list('analysis', flat=True))
    if analysis_text is not None:
        analyses.add(analysis_text)
    if not analyses and result.result_type:
        analyses.add(result.result_type)
    payload = {
        'project': result.scan_project_id,
        'rule': str(result.cvi_id),
        'language': result.language,
        'path': result.vulfile_path,
        'code': result.source_code,
        'analyses': sorted(analyses),
        'occurrence': occurrence,
        'chains': _chain_evidence_rows(result, task_id, chain_rows),
    }
    return hashlib.sha256(json.dumps(
        payload, ensure_ascii=False, sort_keys=True, default=str).encode('utf-8')
    ).hexdigest()[:64]


def result_ai_evidence_versions_batch(results):
    """批量计算多行当前证据版本，查询次数不随结果数增长。"""
    from collections import defaultdict
    rows = list(results)
    if not rows:
        return {}
    ids = {int(r.id) for r in rows}
    tasks = {int(r.scan_task_id) for r in rows}
    pairs = {(int(r.scan_task_id), int(r.id)) for r in rows}
    analyses = defaultdict(set)
    for rid, tid, text in ResultAnalysis.objects.filter(
            result_id__in=ids, task_id__in=tasks).values_list(
            'result_id', 'task_id', 'analysis'):
        analyses[(int(rid), int(tid))].add(text)
    chains = defaultdict(list)
    for node in TaintChain.objects.filter(
            scan_task__in=tasks, vul_result__in=ids).order_by(
            'scan_task', 'vul_result', 'chain_index', 'step_order', 'id'):
        pair = (int(node.scan_task), int(node.vul_result))
        if pair not in pairs:
            continue
        chains[pair].append({
            'node_label': node.node_label or '',
            'node_name': node.node_name or '',
            'file_path': node.file_path or '',
            'lineno': int(node.lineno or 0),
            'vid': node.vid,
            'source_code': node.source_code or '',
        })
    versions = {}
    for result in rows:
        task_id = int(result.scan_task_id)
        names = set(analyses.get((int(result.id), task_id), set()))
        if not names and result.result_type:
            names.add(result.result_type)
        payload = {
            'project': result.scan_project_id,
            'rule': str(result.cvi_id),
            'language': result.language,
            'path': result.vulfile_path,
            'code': result.source_code,
            'analyses': sorted(names),
            'occurrence': None,
            'chains': chains.get((task_id, int(result.id)), []),
        }
        versions[int(result.id)] = hashlib.sha256(json.dumps(
            payload, ensure_ascii=False, sort_keys=True, default=str).encode('utf-8')
        ).hexdigest()[:64]
    return versions


_AI_ROW_FIELDS = ('ai_verdict', 'ai_confidence', 'ai_reasoning', 'ai_fix',
                  'ai_severity_adjust', 'ai_analyzed_at')


def _copy_ai_fields(target, source):
    for field in _AI_ROW_FIELDS:
        setattr(target, field, getattr(source, field))


def _matching_ai_donor(result, evidence_version, task_id):
    return (ResultAiTriage.objects.filter(result=result,
                                          evidence_version=evidence_version)
            .exclude(task_id=int(task_id)).exclude(ai_verdict='')
            .order_by('-ai_analyzed_at', '-id').first())


def _copy_record_ai(record, donor, evidence_version, *, inherited):
    for field in _AI_ROW_FIELDS:
        setattr(record, field, getattr(donor, field))
    record.source_task_id = donor.source_task_id or int(donor.task_id)
    record.evidence_version = evidence_version
    record.inherited = inherited
    record.needs_review = False


def sync_result_ai_provenance(result, task_id, evidence_version, old_ai, old_owner):
    """新任务更新同一结果时继承或标记重判，保留历史任务各自判断。"""
    task_id = int(task_id)
    record = ResultAiTriage.objects.filter(result=result, task_id=task_id).first()
    if record is not None:
        if record.evidence_version != evidence_version:
            donor = _matching_ai_donor(result, evidence_version, task_id)
            if donor is not None:
                _copy_record_ai(record, donor, evidence_version, inherited=True)
            else:
                record.evidence_version = evidence_version
                record.ai_verdict = ''
                record.ai_confidence = ''
                record.ai_reasoning = ''
                record.ai_fix = ''
                record.ai_severity_adjust = ''
                record.ai_analyzed_at = None
                record.source_task_id = None
                record.inherited = False
                record.needs_review = True
            record.save()
        elif not record.ai_verdict:
            donor = _matching_ai_donor(result, evidence_version, task_id)
            if donor is not None:
                _copy_record_ai(record, donor, evidence_version, inherited=True)
                record.save()
        _copy_ai_fields(result, record)
        result.ai_source_task_id = record.source_task_id
        result.ai_evidence_version = evidence_version
        result.ai_inherited = record.inherited
        result.ai_needs_review = record.needs_review
        ScanResultTask.objects.filter(pk=result.pk).update(
            ai_verdict=result.ai_verdict, ai_confidence=result.ai_confidence,
            ai_reasoning=result.ai_reasoning, ai_fix=result.ai_fix,
            ai_severity_adjust=result.ai_severity_adjust,
            ai_analyzed_at=result.ai_analyzed_at,
            ai_source_task_id=result.ai_source_task_id,
            ai_evidence_version=result.ai_evidence_version,
            ai_inherited=result.ai_inherited, ai_needs_review=result.ai_needs_review)
        return
    old_verdict = (old_ai or {}).get('ai_verdict', '')
    old_evidence = (old_ai or {}).get('ai_evidence_version', '')
    old_needs_review = bool((old_ai or {}).get('ai_needs_review'))
    donor = _matching_ai_donor(result, evidence_version, task_id)
    if donor is not None:
        record = ResultAiTriage(result=result, task_id=task_id)
        _copy_record_ai(record, donor, evidence_version, inherited=True)
        record.save()
        _copy_ai_fields(result, record)
        result.ai_source_task_id = record.source_task_id
        result.ai_evidence_version = evidence_version
        result.ai_inherited = True
        result.ai_needs_review = False
    elif old_verdict:
        if old_evidence == evidence_version:
            source_task = (old_ai or {}).get('ai_source_task_id') or old_owner or task_id
            record = ResultAiTriage.objects.create(
                result=result, task_id=task_id,
                ai_verdict=old_ai.get('ai_verdict', ''),
                ai_confidence=old_ai.get('ai_confidence', ''),
                ai_reasoning=old_ai.get('ai_reasoning', ''),
                ai_fix=old_ai.get('ai_fix', ''),
                ai_severity_adjust=old_ai.get('ai_severity_adjust', ''),
                ai_analyzed_at=old_ai.get('ai_analyzed_at'),
                source_task_id=source_task, evidence_version=evidence_version,
                inherited=True, needs_review=False)
            _copy_ai_fields(result, record)
            result.ai_source_task_id = source_task
            result.ai_evidence_version = evidence_version
            result.ai_inherited = True
            result.ai_needs_review = False
        else:
            record = ResultAiTriage.objects.create(
                result=result, task_id=task_id, ai_verdict='', ai_confidence='',
                ai_reasoning='', ai_fix='', ai_severity_adjust='', ai_analyzed_at=None,
                source_task_id=None, evidence_version=evidence_version,
                inherited=False, needs_review=True)
            for field in _AI_ROW_FIELDS:
                setattr(result, field, None if field == 'ai_analyzed_at' else '')
            result.ai_source_task_id = None
            result.ai_evidence_version = evidence_version
            result.ai_inherited = False
            result.ai_needs_review = True
    elif old_needs_review:
        record = ResultAiTriage.objects.create(
            result=result, task_id=task_id, ai_verdict='', ai_confidence='',
            ai_reasoning='', ai_fix='', ai_severity_adjust='', ai_analyzed_at=None,
            source_task_id=None, evidence_version=evidence_version,
            inherited=False, needs_review=True)
        for field in _AI_ROW_FIELDS:
            setattr(result, field, None if field == 'ai_analyzed_at' else '')
        result.ai_source_task_id = None
        result.ai_evidence_version = evidence_version
        result.ai_inherited = False
        result.ai_needs_review = True
    if record is not None:
        ScanResultTask.objects.filter(pk=result.pk).update(
            ai_verdict=result.ai_verdict, ai_confidence=result.ai_confidence,
            ai_reasoning=result.ai_reasoning, ai_fix=result.ai_fix,
            ai_severity_adjust=result.ai_severity_adjust,
            ai_analyzed_at=result.ai_analyzed_at,
            ai_source_task_id=result.ai_source_task_id,
            ai_evidence_version=result.ai_evidence_version,
            ai_inherited=result.ai_inherited, ai_needs_review=result.ai_needs_review)


@transaction.atomic
def save_ai_verdict(result, verdict, confidence, reasoning, fix, severity_adjust,
                    *, expected_task_id=None, expected_evidence_version=None):
    from django.utils import timezone as _tz
    if not triage_write_allowed():
        result._ai_write_status = 'stale_owner'
        return result
    analyzed_at = _tz.now()
    request_task = int(expected_task_id if expected_task_id is not None
                       else result.scan_task_id)
    evidence = (expected_evidence_version if expected_evidence_version is not None
                else result_ai_evidence_version(result, task_id=request_task))
    current = (ScanResultTask.objects.select_for_update()
               .filter(pk=result.pk).first())
    if current is None:
        result._ai_write_status = 'missing'
        return result
    current_task = int(current.scan_task_id)
    current_evidence = result_ai_evidence_version(current, task_id=current_task)
    same_task = current_task == request_task
    existing = ResultAiTriage.objects.filter(
        result=result, task_id=request_task).first()
    if same_task:
        if current_evidence != evidence:
            # 同任务旧请求发出后证据已变化：过期回复不覆盖已保存的新证据分诊/历史。
            result._ai_write_status = 'stale'
            return result
    elif existing is not None and existing.evidence_version != evidence:
        result._ai_write_status = 'stale'
        return result
    ResultAiTriage.objects.update_or_create(
        result=result, task_id=request_task,
        defaults={
            'ai_verdict': verdict, 'ai_confidence': confidence,
            'ai_reasoning': reasoning, 'ai_fix': fix,
            'ai_severity_adjust': severity_adjust, 'ai_analyzed_at': analyzed_at,
            'source_task_id': request_task, 'evidence_version': evidence,
            'inherited': False, 'needs_review': False,
        })
    if not same_task:
        # 跨任务迟到回复只写原任务历史，不覆盖当前任务展示。
        result._ai_write_status = 'history'
        return result
    result.ai_verdict = verdict
    result.ai_confidence = confidence
    result.ai_reasoning = reasoning
    result.ai_fix = fix
    result.ai_severity_adjust = severity_adjust
    result.ai_analyzed_at = analyzed_at
    result.ai_source_task_id = request_task
    result.ai_evidence_version = evidence
    result.ai_inherited = False
    result.ai_needs_review = False
    result.save(update_fields=[
        'ai_verdict', 'ai_confidence', 'ai_reasoning', 'ai_fix',
        'ai_severity_adjust', 'ai_analyzed_at', 'ai_source_task_id',
        'ai_evidence_version', 'ai_inherited', 'ai_needs_review'])
    result._ai_write_status = 'saved'
    return result


@transaction.atomic
def save_inherited_ai_verdict(target, source, *, inherited=True, needs_review=False):
    if not triage_write_allowed():
        target._ai_write_status = 'stale_owner'
        return target
    analyzed_at = source.ai_analyzed_at
    request_task = int(target.scan_task_id)
    evidence = result_ai_evidence_version(target, task_id=request_task)
    source_task = source.ai_source_task_id or int(source.scan_task_id)
    current = (ScanResultTask.objects.select_for_update()
               .filter(pk=target.pk).first())
    if current is None:
        target._ai_write_status = 'missing'
        return target
    current_task = int(current.scan_task_id)
    current_evidence = result_ai_evidence_version(current, task_id=current_task)
    same_task = current_task == request_task
    existing = ResultAiTriage.objects.filter(
        result=target, task_id=request_task).first()
    if same_task:
        if current_evidence != evidence:
            target._ai_write_status = 'stale'
            return target
    elif existing is not None and existing.evidence_version != evidence:
        target._ai_write_status = 'stale'
        return target
    ResultAiTriage.objects.update_or_create(
        result=target, task_id=request_task,
        defaults={
            'ai_verdict': source.ai_verdict,
            'ai_confidence': source.ai_confidence,
            'ai_reasoning': source.ai_reasoning,
            'ai_fix': source.ai_fix,
            'ai_severity_adjust': source.ai_severity_adjust,
            'ai_analyzed_at': analyzed_at,
            'source_task_id': source_task,
            'evidence_version': evidence,
            'inherited': inherited,
            'needs_review': needs_review,
        })
    if same_task:
        target.ai_verdict = source.ai_verdict
        target.ai_confidence = source.ai_confidence
        target.ai_reasoning = source.ai_reasoning
        target.ai_fix = source.ai_fix
        target.ai_severity_adjust = source.ai_severity_adjust
        target.ai_analyzed_at = analyzed_at
        target.ai_source_task_id = source_task
        target.ai_evidence_version = evidence
        target.ai_inherited = inherited
        target.ai_needs_review = needs_review
        target.save(update_fields=[
            'ai_verdict', 'ai_confidence', 'ai_reasoning', 'ai_fix',
            'ai_severity_adjust', 'ai_analyzed_at', 'ai_source_task_id',
            'ai_evidence_version', 'ai_inherited', 'ai_needs_review'])
        target._ai_write_status = 'saved'
    else:
        target._ai_write_status = 'history'
    return target


def _publish_simple_stages(task, stages):
    """无关联明细的新结果批量发布；遇到既有/非常规数据返回 None 走逐条路径。"""
    if connection.vendor != 'sqlite' or any(stage.batch.producer=='single' for stage in stages):
        return None
    parsed = []
    for stage in stages:
        params = json.loads(stage.params_json)
        if not isinstance(params, dict):
            return None
        params = dict(params)
        params.pop('scan_task_id', None)
        parsed.append((stage, params))
    project_id = task.project_id or get_and_check_scantask_project_id(task.pk)
    prepared = []
    limit = ScanResultTask._meta.get_field('result_type').max_length
    for stage, params in parsed:
        cvi_id = str(params.get('cvi_id', ''))
        language = params.get('language', '') or ''
        path = params.get('vulfile_path', '') or ''
        code = params.get('source_code', '') or ''
        result_type = params.get('result_type', '') or ''
        if len(result_type) > limit:
            return None
        if cvi_id.startswith('5'):
            base, sep, line = path.rpartition(':')
            if sep and line.isdigit():
                path = base
        vul_hash = result_identity(
            project_id, cvi_id, language, path, code, params.get('occurrence'))
        prepared.append((
            stage, params, cvi_id, language, path[:200], display_source(code),
            result_type, vul_hash))
    hashes = {item[7] for item in prepared}
    if hashes and ScanResultTask.objects.select_for_update().filter(
            scan_project_id=project_id, vul_hash__in=hashes).exists():
        return None
    groups = {}
    group_stage_map = {}
    for item in prepared:
        key = (item[7], item[2], item[3], item[4], item[5])
        if key not in groups:
            groups[key] = []
            group_stage_map[key] = []
        groups[key].append(item)
        group_stage_map[key].append(item[0])
    items_list = list(groups.values())
    group_stages = [group_stage_map[key] for key in groups]
    results = []
    pending_analyses = []
    for idx, items in enumerate(items_list):
        first = items[0]
        types = [item[6] for item in items]
        summary = MULTIPLE_ANALYSES if len(set(types)) > 1 else types[0]
        pending = any(bool(item[1].get('is_unconfirm')) for item in items)
        active_value = items[-1][1].get('is_active', True)
        is_active = True if active_value is None else bool(active_value)
        results.append(ScanResultTask(
            scan_project_id=project_id, scan_task_id=task.pk,
            cvi_id=first[2], language=first[3], vulfile_path=first[4],
            source_code=first[5], result_type=summary, vul_hash=first[7],
            is_unconfirm=pending, is_active=is_active))
        if len(items) > 1:
            pending_analyses.append((
                idx, [(types[0], bool(items[0][1].get('is_unconfirm')))]
                + [(types[i], bool(items[i][1].get('is_unconfirm')))
                   for i in range(1, len(items))]))
    ScanResultTask.objects.bulk_create(results, batch_size=50)
    analysis_rows = []
    for idx, rows in pending_analyses:
        result = results[idx]
        for analysis, is_unconfirm in rows:
            analysis_rows.append(ResultAnalysis(
                result_id=result.pk, task_id=task.pk,
                analysis=analysis, is_unconfirm=is_unconfirm))
    if analysis_rows:
        ResultAnalysis.objects.bulk_create(analysis_rows, batch_size=100)
    for idx, result in enumerate(results):
        for stage in group_stages[idx]:
            stage.published = True
            stage.published_result_id = result.pk
    TaskResultStage.objects.bulk_update(
        stages, ['published', 'published_result_id'], batch_size=100)
    return len(stages)


@transaction.atomic
def publish_task_results(scan_task_id, execution_attempt=None, *, supplement=False, published_groups=None):
    """把已成功任务暂存的结果与关联一次性发布；重复结算不会重复发布。"""
    task = ScanTask.objects.select_for_update().filter(pk=int(scan_task_id)).first()
    if task is None:
        return 0
    allowed, _decision = task_write_eligibility(task, 'publish')
    if not allowed:
        return 0
    explicit_attempt = execution_attempt is not None
    try:
        if not explicit_attempt:
            execution_attempt = (task.settled_execution_attempt
                                 or task.execution_attempt or '')
        else:
            if task.execution_attempt and task.execution_attempt != execution_attempt:
                return 0
            if (task.settled_execution_attempt
                    and task.settled_execution_attempt != execution_attempt):
                return 0
            previous = TaskResultStage.objects.filter(
                task_id=task.pk, published=True).exclude(execution_attempt=execution_attempt)
            if task.current_publication_id and TaskInputManifest.objects.filter(
                    task_id=task.pk, execution_attempt=execution_attempt, graph_plan__isnull=False).exists():
                # 仅允许已由同任务独立正式版本保留的历史执行。
                previous = previous.exclude(execution_attempt__in=TaskPublication.objects.filter(
                    task_id=task.pk).values('execution_attempt'))
            if previous.exists():
                return 0
        if explicit_attempt and not task.settled_execution_attempt:
            task.settled_execution_attempt = execution_attempt or ''
            ScanTask.objects.filter(pk=task.pk).update(
                settled_execution_attempt=task.settled_execution_attempt)
        stage_query = TaskResultStage.objects.select_for_update().filter(
            task_id=int(scan_task_id), published=False,
            execution_attempt=execution_attempt)
        from web.write_batches import pending
        if pending(task.pk, execution_attempt):
            raise RuntimeError('batch_pending')
        stages = list(stage_query.filter(batch__isnull=False).select_related('batch').order_by('sequence', 'id'))
        TaskWriteBatch.objects.filter(task_id=task.pk, execution_attempt=execution_attempt,
                                      state='READY').update(state='PUBLISHED')
    except OperationalError as exc:
        # 仅当 schema 确实未安装暂存表（极简旧库）时视为无暂存；已安装表的读取错误必须上抛。
        try:
            installed = TaskResultStage._meta.db_table in connection.introspection.table_names()
        except Exception:
            raise exc
        if not installed:
            return 0
        raise
    if not supplement:
        if apply_task_vendor_declarations(
                scan_task_id, execution_attempt=execution_attempt,
                expected_attempt=execution_attempt):
            ScanTask.objects.filter(pk=int(scan_task_id)).update(
                vendor_declarations='[]', vendor_declaration_attempt='')
        ScanTask.objects.filter(pk=int(scan_task_id)).update(
            vendor_snapshot_valid=True)
    if not stages:
        return 0
    chain_payloads = []
    for stage in stages:
        try:
            rows = json.loads(stage.chain_json or '[]')
        except (TypeError, ValueError) as exc:
            raise ValueError('invalid chain_json for stage %s' % stage.pk) from exc
        if not isinstance(rows, list) or any(not isinstance(node, dict) for node in rows):
            raise ValueError('invalid chain_json for stage %s' % stage.pk)
        chain_payloads.append(rows)
    if not any(chain_payloads):
        fast = _publish_simple_stages(task, stages)
        if fast is not None:
            return fast
    existing = (TaintChain.objects.filter(scan_task=int(scan_task_id)).order_by()
                .values('vul_result').annotate(last=Max('chain_index')))
    next_group = {row['vul_result']: row['last'] + 1 for row in existing}
    published = 0
    for stage, chain_rows in zip(stages, chain_payloads):
        params = json.loads(stage.params_json)
        if not isinstance(params, dict):
            params = {}
        params = dict(params)
        params.pop('scan_task_id', None)
        result = _apply_published_result(task, _ai_chain_rows=chain_rows, **params)
        if result is None:
            raise RuntimeError('result publication failed for task %s' % scan_task_id)
        if chain_rows:
            index = next_group.get(result.id, 0)
            written = TaintChain.objects.bulk_create([
                TaintChain(scan_task=int(scan_task_id), vul_result=result.id,
                           chain_index=index, step_order=step,
                           node_label=str(node.get('node_label') or ''),
                           node_name=str(node.get('node_name') or ''),
                           file_path=str(node.get('file_path') or ''),
                           lineno=int(node.get('lineno') or 0),
                           vid=node.get('vid'),
                           source_code=str(node.get('source_code') or ''))
                for step, node in enumerate(chain_rows)])
            if published_groups is not None:
                published_groups.append((stage, written))
            next_group[result.id] = index + 1
        stage.published = True
        stage.published_result_id = result.id
        stage.save(update_fields=['published', 'published_result_id'])
        published += 1
    return published


@transaction.atomic
def check_update_or_new_scanresult(scan_task_id, cvi_id, language, vulfile_path, source_code, result_type,
                                   is_unconfirm=None, is_active=True, occurrence=None,
                                   _ai_chain_rows=None, *, batch_key=None):
    from web.write_batches import write_batch
    if not scan_task_id:
        return None
    try:
        task = lock_task(scan_task_id)
    except ScanTask.DoesNotExist:
        return None
    allowed, decision = task_write_eligibility(task, 'stage')
    if not allowed:
        return None
    token = current_execution_attempt(scan_task_id)
    if token and token != task.execution_attempt:
        return None
    params = dict(cvi_id=cvi_id, language=language, vulfile_path=vulfile_path,
                  source_code=source_code, result_type=result_type,
                  is_unconfirm=is_unconfirm, is_active=is_active, occurrence=occurrence)
    stage, = write_batch(task.pk,'single',batch_key,1,lambda:[(params,_ai_chain_rows or [])])
    if decision=='running':
        return stage
    stage.refresh_from_db()
    result = ScanResultTask.objects.get(pk=stage.published_result_id)
    if result.scan_task_id != task.pk:
        history = ResultAnalysis.objects.filter(task_id=task.pk,result_id=result.pk)
        result.result_type = MULTIPLE_ANALYSES if history.exclude(analysis=result_type).exists() else result_type
    return result


def _apply_published_result(task, cvi_id, language, vulfile_path, source_code, result_type,
                            is_unconfirm=None, is_active=True, occurrence=None, _ai_chain_rows=None):
    scan_task_id = task.pk
    # 优化基础扫描结果
    if str(cvi_id).startswith('5'):
        base, sep, line = vulfile_path.rpartition(':')
        if sep and line.isdigit():
            vulfile_path = base

    # 如果漏洞hash存在，那么更新信息，如果hash不存在，那么新建漏洞
    scan_project_id = get_and_check_scantask_project_id(scan_task_id)
    vul_hash = result_identity(scan_project_id, cvi_id, language, vulfile_path, source_code, occurrence)
    source_code = display_source(source_code)
    vulfile_path = vulfile_path[:200]

    # 与身份查询一起检查是否有增量记录。普通单值及首次任务转移无需再查历史。
    receipts = ResultAnalysis.objects.filter(result_id=models.OuterRef('pk'))
    matches = ScanResultTask.objects.select_for_update().filter(
        scan_project_id=scan_project_id, cvi_id=cvi_id, language=language,
        vulfile_path=vulfile_path, source_code=source_code).annotate(
        old_saved=models.Exists(receipts.filter(task_id=models.OuterRef('scan_task_id'))),
        task_saved=models.Exists(receipts.filter(task_id=scan_task_id)))
    candidates = list(matches.filter(vul_hash=vul_hash)[:2])
    sr = candidates[0] if len(candidates) == 1 else None
    if len(candidates) > 1:
        # 同一历史身份存在多个主键，不能任选其一继承复核结论。
        vul_hash = md5(f'ambiguous:{scan_task_id}:{vul_hash}')
        sr = matches.filter(vul_hash=vul_hash, scan_task_id=scan_task_id).first()
    limit = ScanResultTask._meta.get_field('result_type').max_length
    # SQLite 的原主表允许保存全文，保留既有单值检索和展示。
    overflow = connection.vendor != 'sqlite' and len(result_type) > limit
    summary = result_type[:limit - 1] + '…' if overflow else result_type
    pending = bool(is_unconfirm)
    old_ai = None
    old_owner = None
    older_late = False
    if sr:
        old_owner = sr.scan_task_id
        older_late = False
        if old_owner and int(old_owner) != int(scan_task_id or 0):
            old_owner_task = ScanTask.objects.filter(
                pk=int(old_owner)).only(
                'created_at', 'finished_at', 'ordering_time_valid').first()
            relation = compare_task_source_time(task, old_owner_task)
            # 仅可比且来源时间更新的运行可接管当前版本；同刻/不可比保留
            # 现版本并把两方说明分别留证。
            older_late = relation != 'newer'
        old_ai = {
            field: getattr(sr, field) for field in (
                'ai_verdict', 'ai_confidence', 'ai_reasoning', 'ai_fix',
                'ai_severity_adjust', 'ai_analyzed_at', 'ai_source_task_id',
                'ai_evidence_version', 'ai_inherited', 'ai_needs_review')
        }
        if old_ai['ai_verdict']:
            if not old_ai['ai_evidence_version']:
                old_ai['ai_evidence_version'] = result_ai_evidence_version(
                    sr, old_owner)
            source_old = old_ai['ai_source_task_id'] or old_owner
            old_ai['ai_source_task_id'] = source_old
            if old_owner and not ResultAiTriage.objects.filter(
                    result=sr, task_id=int(old_owner)).exists():
                ResultAiTriage.objects.create(
                    result=sr, task_id=int(old_owner),
                    ai_verdict=old_ai['ai_verdict'],
                    ai_confidence=old_ai['ai_confidence'],
                    ai_reasoning=old_ai['ai_reasoning'],
                    ai_fix=old_ai['ai_fix'],
                    ai_severity_adjust=old_ai['ai_severity_adjust'],
                    ai_analyzed_at=old_ai['ai_analyzed_at'],
                    source_task_id=source_old,
                    evidence_version=old_ai['ai_evidence_version'],
                    inherited=bool(old_ai['ai_inherited']),
                    needs_review=bool(old_ai['ai_needs_review']))
        same_task = sr.scan_task_id == int(scan_task_id)
        history = ResultAnalysis.objects.filter(result=sr, task_id=scan_task_id)
        # 只需区分无记录、单值和多值，避免每次加载所有回执。
        prior = list(history.values_list('analysis', flat=True).distinct()[:2]) if sr.task_saved else []
        if not sr.old_saved:
            ResultAnalysis.objects.create(result=sr, task_id=sr.scan_task_id,
                                          analysis=sr.result_type, is_unconfirm=sr.is_unconfirm)
            if same_task:
                prior.append(sr.result_type)
        if any(value != result_type for value in prior):
            summary = MULTIPLE_ANALYSES
        if same_task:
            pending |= sr.is_unconfirm
        elif prior:
            pending |= history.filter(is_unconfirm=True).exists()

        if older_late:
            # 较旧任务迟到只保留任务当时的说明，不把项目主表退回旧版本。
            ResultAnalysis.objects.create(
                result=sr, task_id=scan_task_id, analysis=result_type,
                is_unconfirm=bool(is_unconfirm))
            sr.result_type = summary
            return sr
        sr.result_type = summary
        sr.scan_task_id = scan_task_id
        sr.is_active = is_active
        if sr.verification_status == 'stale':
            if old_owner and int(old_owner) != int(scan_task_id or 0):
                from web.verdict_ledger import record_event
                record_event(
                    sr.pk, 'stale', '', 'stale-reopen', actor='stale-reopen',
                    notes='stale 结果在新任务重新出现，自动重开待核', vul=sr)
                sr.verification_status = ''
                pending = True
            else:
                # 同一任务追加说明不是重新出现，保留 stale 不产生虚假重开。
                sr.is_unconfirm = True
        if not sr.verification_status:
            sr.is_unconfirm = pending
        # 保留项目人工标记，原子更新归属和摘要。
        ScanResultTask.objects.filter(pk=sr.pk).update(
            scan_task_id=sr.scan_task_id, result_type=summary, is_unconfirm=sr.is_unconfirm,
            is_active=sr.is_active, verification_status=sr.verification_status)
    else:
        sr = ScanResultTask.objects.create(
            scan_project_id=scan_project_id, scan_task_id=scan_task_id, cvi_id=cvi_id,
            language=language, vulfile_path=vulfile_path, source_code=source_code,
            vul_hash=vul_hash, result_type=summary, is_active=is_active, is_unconfirm=pending)
        prior = []

    if not older_late and (prior or overflow):
        ResultAnalysis.objects.create(result=sr, task_id=scan_task_id, analysis=result_type,
                                      is_unconfirm=bool(is_unconfirm))

    evidence_version = result_ai_evidence_version(
        sr, scan_task_id, analysis_text=result_type, occurrence=occurrence,
        chain_rows=_ai_chain_rows)
    sync_result_ai_provenance(sr, scan_task_id, evidence_version, old_ai, old_owner)
    return sr


class Rules(models.Model):
    rule_name = models.CharField(max_length=50)
    svid = models.CharField(max_length=10)
    language = models.CharField(max_length=20)
    author = models.CharField(max_length=20)
    description = models.TextField(null=True)
    level = models.IntegerField(default=5)
    status = models.BooleanField(default=True)
    match_mode = models.CharField(max_length=50)
    match = models.CharField(max_length=500)
    # for solidity
    match_name = models.CharField(max_length=100, default=None, null=True)
    black_list = models.CharField(max_length=100, default=None, null=True)
    # for chrome ext
    keyword = models.CharField(max_length=200, default=None, null=True)
    # for regex
    unmatch = models.CharField(max_length=200, default=None, null=True)
    vul_function = models.CharField(max_length=50, default=None, null=True)
    main_function = models.TextField()


# roundcube "Filter-Function" show [1000, 10001, 10002]
class FrameworkTamper(models.Model):
    name = models.CharField(max_length=50, unique=True, help_text='框架标识名，如 django, express')
    language = models.CharField(max_length=20, help_text='语言，如 python, javascript')
    framework_name = models.CharField(max_length=50, default='', help_text='显示名称，如 Django, Express')
    dependencies = models.JSONField(default=dict, blank=True, help_text='DEPENDENCIES dict')
    filter_functions = models.JSONField(default=dict, blank=True, help_text='FILTER_FUNCTIONS dict')
    extra_sinks = models.JSONField(default=list, blank=True, help_text='EXTRA_SINKS list')
    controlled_sources = models.JSONField(default=list, blank=True, help_text='CONTROLLED_SOURCES list')
    detect_code = models.TextField(default='', blank=True, help_text='detect() 函数源码')

    class Meta:
        db_table = 'framework_tamper'
        verbose_name = 'Framework Tamper'

    def __str__(self):
        return self.name


class NewEvilFunc(models.Model):
    svid = models.IntegerField()
    scan_task_id = models.IntegerField()
    project_id = models.IntegerField(default=0)
    func_name = models.CharField(max_length=200)
    origin_func_name = models.CharField(max_length=200, null=True)
    func_hash = models.CharField(max_length=32, default='')
    is_active = models.BooleanField(default=True)

    def save(self, *args, **kwargs):
        # 普通保存只保存当前记录：不自动改归属，也不删除其他任务/主键的历史出现。
        if self.func_hash == '':
            self.func_hash = md5("{},{},{},{}".format(
                self.project_id, self.svid, self.func_name,
                self.origin_func_name))
        super().save(*args, **kwargs)


def get_and_check_evil_func(task_id):
    """只读返回本任务原始函数行；展示归属由只读解析器计算。"""
    return NewEvilFunc.objects.filter(scan_task_id=task_id).order_by('id')


# 结果流模板表
def get_resultflow_table(table_name):
    # prefix = "_{}".format(datetime.today().strftime("%Y%m%d"))
    model_name = "ResultFlowTemplate_{}".format(table_name)

    if model_name in globals():
        return globals()[model_name]

    model_class = type(
        model_name,
        (models.Model,),
        {
            "__module__": __name__,
            "vul_id": models.IntegerField(),
            "node_type": models.CharField(max_length=50),
            "node_content": models.CharField(max_length=500),
            "node_path": models.CharField(max_length=300),
            "node_source": models.TextField(null=True),
            "node_lineno": models.CharField(max_length=20, null=True),
            "node_vid": models.IntegerField(null=True, blank=True),
            "is_exists": staticmethod(
                lambda: table_name in connection.introspection.table_names()
            ),
            "Meta": type("Meta", (), {"db_table": table_name}),
        },
    )
    globals()[model_name] = model_class
    return model_class


def get_resultflow_class(scanid):

    scanid = int(scanid)
    table_name = "ResultFlow_{:08d}".format(scanid)

    ResultflowObject = get_resultflow_table(table_name)

    if not ResultflowObject.is_exists():
        old_table_name = "ResultFlow_{:04d}".format(scanid)
        oldResultflowObject = get_resultflow_table(old_table_name)

        if oldResultflowObject.is_exists():
            return oldResultflowObject

        # 将resultflow在同一个project的储存在同一张表，检查project获取id
        st = ScanTask.objects.filter(id=scanid).first()
        projectid = st.project_id

        table_name = "ResultFlow_1{:08d}".format(projectid)
        ResultflowObject = get_resultflow_table(table_name)

        with connection.schema_editor() as schema_editor:

            try:
                schema_editor.create_model(ResultflowObject)

            except OperationalError:
                pass

    # 适配旧版本
    with connection.schema_editor() as schema_editor:
        try:
            node_source = models.TextField(null=True, db_column="node_source")
            node_source.set_attributes_from_name("node_source")
            schema_editor.add_field(ResultflowObject, node_source)
        except OperationalError:
            pass

        try:
            node_vid = models.IntegerField(null=True, blank=True, db_column="node_vid")
            node_vid.set_attributes_from_name("node_vid")
            schema_editor.add_field(ResultflowObject, node_vid)
        except OperationalError:
            pass

    return ResultflowObject


class ApiToken(models.Model):
    """用户 API Token，支持多 token 管理"""
    user = models.ForeignKey('auth.User', on_delete=models.CASCADE, related_name='api_tokens')
    name = models.CharField(max_length=100, default='', blank=True, help_text='Token 用途备注')
    token = models.CharField(max_length=64, unique=True, db_index=True)
    is_active = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)
    last_used_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        db_table = 'web_apitoken'
        verbose_name = 'API Token'
        verbose_name_plural = 'API Tokens'

    def __str__(self):
        return '{} - {}'.format(self.user.username, self.name or self.token[:12])


class ProjectAiReport(models.Model):
    """项目 AI 报告缓存（每项目一份，按漏洞指纹失效）"""
    project_id = models.IntegerField(db_index=True)
    report_json = models.TextField(default='')
    vuls_fingerprint = models.CharField(max_length=64, default='')
    created_at = models.DateTimeField(auto_now=True)


class VerdictEvent(models.Model):
    """判定事件账本（append-only）：经验的本体，永不删改。

    状态（verification_status 等）只是账本的投影；互斥结论以事件形式共存，
    任何判定史、口径演进、依据链都可从账本完整回放。
    """
    SOURCES = (
        ('human', '人工标记'),
        ('ai-adjudication', 'AI 改判采信'),
        ('precedent-adoption', '判例采纳'),
        ('undo', '撤销'),
        ('genesis', '建账回填'),
        ('bulk', '批量操作'),
    )
    vul_id = models.IntegerField(db_index=True)
    old_status = models.CharField(max_length=20, default='')
    new_status = models.CharField(max_length=20)
    source = models.CharField(max_length=30, choices=SOURCES)
    actor = models.CharField(max_length=80, default='')
    notes = models.TextField(blank=True, default='')
    origin_key = models.CharField(max_length=64, default='', blank=True, db_index=True)
    cvi_id = models.CharField(max_length=20, default='')
    scan_project_id = models.IntegerField(default=0)
    pattern_hash = models.CharField(max_length=64, default='', help_text='判定时的源码模式指纹')
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        db_table = 'verdict_event'
        ordering = ('-created_at',)
        indexes = [
            models.Index(fields=['cvi_id', 'pattern_hash'],
                         name='verdict_rule_pattern_idx'),
            models.Index(fields=['pattern_hash'], name='verdict_pattern_idx'),
        ]

    def __str__(self):
        return '#%d %s->%s (%s)' % (self.vul_id, self.old_status or '∅', self.new_status, self.source)


class DiscussionDoc(models.Model):
    """复盘讨论件（经验产出的显式文档，全量存 DB，不落 git/磁盘）"""
    DOC_TYPES = (('lessons', '判定经验教训'), ('engine', '引擎缺陷清单'), ('log', '裁决台账'))
    doc_type = models.CharField(max_length=20, choices=DOC_TYPES, db_index=True)
    title = models.CharField(max_length=200)
    content_md = models.TextField()
    data_baseline = models.CharField(max_length=200, default='', help_text='生成时的数据规模描述')
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = 'discussion_doc'
        ordering = ('-created_at',)

    def __str__(self):
        return '%s %s' % (self.get_doc_type_display(), self.created_at.strftime('%Y-%m-%d %H:%M'))


class AiTriageQueue(models.Model):
    """AI 分诊后台队列（每项目一行，幂等）"""
    project_id = models.IntegerField(db_index=True)
    status = models.CharField(max_length=10, default='pending')  # pending/running/done/error
    processed = models.IntegerField(default=0)
    error = models.TextField(default='', blank=True)
    job_key = models.CharField(max_length=64, default='', blank=True, db_index=True)
    task_id = models.IntegerField(null=True, blank=True, db_index=True)
    evidence_version = models.CharField(max_length=64, default='', blank=True)
    attempts = models.IntegerField(default=0)
    owner_token = models.CharField(max_length=64, default='', blank=True)
    lease_expires_at = models.DateTimeField(null=True, blank=True)
    next_retry_at = models.DateTimeField(null=True, blank=True)
    last_attempt_at = models.DateTimeField(null=True, blank=True)
    updated_at = models.DateTimeField(auto_now=True)


class ImportBatch(models.Model):
    """已完成归档导入的来源摘要与报告，用于重复导入同一包时幂等复用。"""
    archive_digest = models.CharField(max_length=64, db_index=True)
    old_project_hash = models.CharField(max_length=64, default='', blank=True)
    target_project_id = models.IntegerField(db_index=True)
    report_json = models.TextField(default='')
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        unique_together = (('archive_digest', 'target_project_id'),)


class ImportTaskMap(models.Model):
    """目标项目内稳定来源运行到本地任务的映射（仅合并模式使用）。"""
    id = models.AutoField(primary_key=True)
    project_id = models.IntegerField(db_index=True)
    source_run_key = models.CharField(max_length=80)
    task_id = models.IntegerField(db_index=True)
    old_project_id = models.IntegerField(null=True, blank=True)
    old_task_id = models.IntegerField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        unique_together = (('project_id', 'source_run_key'),)


class TaskVendorSnapshot(models.Model):
    """成功结算任务实际发布的组件声明证据，供历史任务接口独立读取。"""
    id = models.AutoField(primary_key=True)
    project_id = models.IntegerField(db_index=True)
    task_id = models.IntegerField(db_index=True)
    name = models.CharField(max_length=200)
    version = models.CharField(max_length=50, null=True)
    language = models.CharField(max_length=20)
    source = models.CharField(max_length=100, null=True, default=None)
    ext = models.CharField(max_length=100, null=True, default=None)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        unique_together = (('task_id', 'name', 'language', 'source'),)


class AiConfig(models.Model):
    """AI 分析配置（单行表）"""
    api_key = models.CharField(max_length=200, default='', blank=True)
    base_url = models.CharField(max_length=200, default='', blank=True)
    model = models.CharField(max_length=100, default='', blank=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = 'AI配置'

    def save(self, *args, **kwargs):
        self.id = 1
        super().save(*args, **kwargs)

class TaskInputManifest(models.Model):
    graph_plan = models.TextField(null=True)
    """逐次执行的不可变输入。历史任务不回填，发布指针由后续阶段负责。"""
    id = models.AutoField(primary_key=True)
    task_id = models.IntegerField()
    execution_attempt = models.CharField(max_length=64)
    manifest_id = models.CharField(max_length=64, unique=True)
    plan_digest = models.CharField(max_length=64)
    document = models.TextField()
    receipt = models.TextField(null=True)

    class Meta:
        unique_together = (('task_id', 'execution_attempt'),)


class TaskPublication(models.Model):
    """成功事务内登记的不可变版本及当次明细。"""
    publication_id = models.CharField(max_length=32, primary_key=True)
    task_id = models.IntegerField(db_index=True)
    execution_attempt = models.CharField(max_length=64)
    manifest_id = models.CharField(max_length=64)
    plan_digest = models.CharField(max_length=64)
    directory = models.TextField()
    index_digest = models.CharField(max_length=64)
    evidence = models.TextField()
    evidence_digest = models.CharField(max_length=64)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        unique_together = (('task_id', 'execution_attempt'),)


class PublicationMembers(models.Model):
    """发布时成员，独立于当前复核、交付和原始正文。"""
    publication_id = models.CharField(max_length=32, primary_key=True)
    task_id = models.IntegerField()
    project_id = models.IntegerField()
    evidence_digest = models.CharField(max_length=64)
    schema = models.IntegerField(default=1)
    members = models.JSONField()
    checksum = models.CharField(max_length=64)

    def signature(self):
        from tools.input_manifest import fingerprint
        return fingerprint('members', [self.schema, self.pk, self.task_id, self.project_id,
                                        self.evidence_digest, self.members])


class PublicationDelivery(models.Model):
    """交付结果独立于不可变的发布内容，目标被接管时保留首次完成事实。"""
    publication = models.OneToOneField(TaskPublication, primary_key=True, on_delete=models.PROTECT)
    target_key = models.CharField(max_length=1000, db_index=True)
    path = models.TextField()
    digest = models.CharField(max_length=64)
    status = models.CharField(max_length=20)
    delivered_at = models.DateTimeField(null=True)
    superseded = models.BooleanField(default=False)
