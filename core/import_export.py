# -*- coding: utf-8 -*-
"""
core.import_export
~~~~~~~~~~~~~~~~~~

项目级导入导出功能。以 Project 为主体，打包数据库记录 + workspace 图文件，
生成可移植的 tar.gz 归档，支持跨 KunLun-M 实例迁移。

CLI 用法:
    python kunlun.py export-project -p <project_id_or_name>
    python kunlun.py import-project -f <archive_path> [--force]

Console 用法:
    KunLun-M> export <project_id_or_name>
    KunLun-M> import <archive_path>
"""

import json
import hashlib
import os
import shutil
import sqlite3
import tarfile
import tempfile
import uuid
from datetime import datetime

from django.db import transaction
from django.db.models import Q
from django.db.models.fields import DateTimeField
from django.utils import timezone

from utils.log import logger

from web.index.models import (
    Project, ProjectVendors, ScanTask, ScanResultTask, ResultAnalysis,
    ResultAiTriage, NewEvilFunc, TaintChain, VerdictEvent, ImportBatch,
    ImportTaskMap, TaskVendorSnapshot, MULTIPLE_ANALYSES, md5,
    result_ai_evidence_version, task_run_time,
    resolve_tasks_project_ids_readonly, TaskResultStage, ArchivedResultReceipt,
    compare_task_source_time,
)
from core import archive_evidence
from core.graph.workspace import WORKSPACE_ROOT


EXPORT_VERSION = "2.2"
ARCHIVE_VALIDATION_VERSION = 3


# ---------------------------------------------------------------------------
# 辅助函数
# ---------------------------------------------------------------------------

def _model_to_dict(instance):
    """将 Django model 实例序列化为 dict，处理 datetime/None 等特殊类型。"""
    d = {}
    for f in instance._meta.fields:
        val = getattr(instance, f.attname, None)
        if val is None and not f.null:
            # 非 null 字段但值为 None（不应发生），跳过
            d[f.attname] = f.get_default()
        elif isinstance(f, DateTimeField) and val is not None:
            d[f.attname] = val.isoformat()
        else:
            d[f.attname] = val
    return d


def _dict_to_model_fields(data):
    """将序列化后的 dict 转换回 model 字段值（datetime 字符串 → datetime 对象）。"""
    result = {}
    for k, v in data.items():
        if isinstance(v, str) and v and k not in ('task_name', 'target_path',
                'parameter_config', 'error_message', 'source_type', 'source_archive',
                'source_dir', 'options_json', 'visit_token', 'cvi_id', 'language',
                'vulfile_path', 'source_code', 'result_type', 'vul_hash',
                'func_name', 'origin_func_name', 'func_hash', 'name', 'version',
                'project_origin', 'project_name', 'project_des', 'project_hash',
                'project_identity', 'identity_status',
                'hash', 'source', 'ext'):
            # 尝试解析为 datetime
            try:
                result[k] = datetime.fromisoformat(v)
            except (ValueError, TypeError):
                result[k] = v
        else:
            result[k] = v
    return result


def _resolve_project(project_id_or_name):
    """解析 project_id（数字）或 project_name 为 Project 对象。不存在则抛 ValueError。"""
    try:
        pid = int(project_id_or_name)
        project = Project.objects.filter(id=pid).first()
    except (ValueError, TypeError):
        matches = list(Project.objects.filter(project_name=project_id_or_name)
                       .order_by('id'))
        if len(matches) > 1:
            raise ValueError(
                "Project name '{}' is ambiguous (ids: {}). "
                "Specify a unique project id.".format(
                    project_id_or_name, ', '.join(str(p.id) for p in matches)))
        project = matches[0] if matches else None
        pid = project.id if project else None

    if not project:
        raise ValueError("Project '{}' not found".format(project_id_or_name))
    return project


def list_projects():
    """列出所有项目，返回 [(id, project_name), ...] 列表。"""
    return list(Project.objects.values_list('id', 'project_name').order_by('-id'))


def _file_digest(path):
    digest = hashlib.sha256()
    with open(path, 'rb') as stream:
        for chunk in iter(lambda: stream.read(8192), b''):
            digest.update(chunk)
    return digest.hexdigest()


def _mkdir_tracked(path, created_dirs):
    path = os.path.abspath(path)
    missing = []
    current = path
    while current and not os.path.exists(current):
        missing.append(current)
        parent = os.path.dirname(current)
        if parent == current:
            break
        current = parent
    os.makedirs(path, exist_ok=True)
    created_dirs.extend(reversed(missing))


def _cleanup_workspace(created_files, created_dirs):
    for filename in reversed(created_files):
        try:
            if os.path.exists(filename):
                os.remove(filename)
        except OSError:
            pass
    for directory in reversed(created_dirs):
        try:
            if os.path.isdir(directory):
                os.rmdir(directory)
        except OSError:
            pass


def _origin_task_key(fields, manifest):
    """稳定来源运行标识：新包直接使用，旧包按不可逆摘要保守回退。"""
    explicit = (fields.get('source_run_id') or '').strip()
    if explicit:
        return explicit if explicit.startswith(('run:', 'legacy:')) else 'run:' + explicit
    project_anchor = (manifest.get('project_hash')
                      or manifest.get('project_identity') or '')
    old_task_id = fields.get('id')
    created_at = fields.get('created_at')
    visit_token = fields.get('visit_token')
    if not (project_anchor and old_task_id is not None
            and created_at and visit_token):
        return None
    if isinstance(created_at, datetime):
        created_text = created_at.isoformat()
    else:
        created_text = str(created_at)
    raw = '|'.join([str(project_anchor), str(old_task_id),
                    created_text, str(visit_token)])
    return 'legacy:' + hashlib.sha256(raw.encode('utf8')).hexdigest()


def _normalized_source_run_key(value):
    text = (value or '').strip()
    if not text:
        return ''
    if text.startswith(('run:', 'legacy:')):
        return text
    return 'run:' + text


def _task_source_key_matches(task, origin_key):
    """映射目标必须有非空且与来源包一致的规范化来源键。"""
    if task is None or not origin_key:
        return False
    return _normalized_source_run_key(task.source_run_id) == origin_key


def _effective_source_task_state(task):
    archived = getattr(task, 'archived_state', None)
    if archived in (0, 1, 2, 3, -1):
        if archived in (2, 3) and task.is_finished == 0:
            return archived
        if archived in (0, 1, -1):
            return archived
    return task.is_finished


def _archive_source_state(fields):
    state = fields.get('is_finished')
    archived = fields.get('archived_state')
    if state == 0 and archived in (2, 3):
        return archived
    return state


def _legacy_package_shape(fields):
    """旧版中转包把来源未完成写成本地 0 + archived_state 2/3。"""
    return (fields.get('is_finished') == 0
            and fields.get('archived_state') in (2, 3))


def _legacy_batch_proof(batch, project_id, old_project_hash,
                        archive_digest, old_project_id=None):
    if batch is None:
        return False, None, '缺少旧批次证明'
    if batch.archive_digest != archive_digest:
        return False, None, '旧批次归档摘要不匹配'
    if batch.target_project_id != project_id:
        return False, None, '旧批次目标项目不匹配'
    if batch.old_project_hash != old_project_hash:
        return False, None, '旧批次来源项目摘要不匹配'
    try:
        cached = json.loads(batch.report_json or '')
    except (TypeError, ValueError):
        return False, None, '旧批次报告损坏'
    if not isinstance(cached, dict):
        return False, None, '旧批次报告格式无效'
    try:
        version = int(cached.get('validation_version', 0) or 0)
    except (TypeError, ValueError):
        version = 0
    if not (0 < version < ARCHIVE_VALIDATION_VERSION):
        return False, cached, '旧批次校验版本不是可核验的旧版报告'
    if cached.get('complete') is not True:
        return False, cached, '旧批次报告不是完整旧证明'
    if cached.get('new_project_id') not in (None, project_id):
        return False, cached, '旧批次报告目标项目不匹配'
    if (old_project_id is not None
            and cached.get('old_project_id') not in (None, old_project_id)):
        return False, cached, '旧批次报告来源项目不匹配'
    if (cached.get('archive_digest') is not None
            and cached.get('archive_digest') != archive_digest):
        return False, cached, '旧批次报告摘要不匹配'
    return True, cached, ''


def _legacy_target_is_temporary(task, package_fields=None):
    if task is None:
        return False, '目标本地任务不存在'
    if task.is_finished != 0:
        return False, '目标不是本地停用状态'
    if task.archived_state not in (0, None):
        return False, '目标来源状态不是旧版临时停用形态'
    if (task.execution_attempt or task.dispatch_attempt
            or task.claim_expires_at or task.pid is not None
            or task.started_at is not None
            or task.settled_execution_attempt
            or task.archived_pid is not None
            or task.archived_execution_attempt
            or task.archived_started_at is not None):
        return False, '目标存在真实本机执行或领取凭据'
    if (task.export_status or task.export_attempt
            or task.export_pending_path or task.export_delivered_at
            or task.export_target_key):
        return False, '目标存在交付或待交付证据'
    if ScanResultTask.objects.filter(scan_task_id=task.pk).exists():
        return False, '目标存在已发布业务结果'
    if TaskResultStage.objects.filter(task_id=task.pk).exists():
        return False, '目标存在暂存结算回执'
    if TaskVendorSnapshot.objects.filter(task_id=task.pk).exists():
        return False, '目标存在组件历史快照'
    if package_fields is not None:
        for key in ('task_name', 'target_path', 'parameter_config',
                    'source_type', 'source_archive', 'source_dir'):
            if (getattr(task, key, None) or '') != (
                    package_fields.get(key) or ''):
                return False, '目标任务元数据与原中转包不符'
        if (task.exit_code != package_fields.get('exit_code')
                or task.finished_at != package_fields.get('finished_at')
                or (task.error_message or '')
                != (package_fields.get('error_message') or '')):
            return False, '目标任务终态字段与原中转包不符'
    return True, ''


def _evaluate_legacy_correction(fields, old_sid, origin_key, project_id,
                                old_project_id, old_project_hash, mapping_found,
                                mapping, local_task, old_batch,
                                archive_digest):
    """共同旧中转纠正判定：只读预览与实际导入共用，不依据错误文案。"""
    source_state = _archive_source_state(fields)
    if not _legacy_package_shape(fields):
        return {'legacy_shape': False, 'action': 'not_legacy',
                'source_state': source_state,
                'allowed_dependencies': True}
    if (local_task is not None and local_task.is_finished == 0
            and local_task.archived_state == source_state
            and source_state in (2, 3)):
        # 已完成校正或新版已正确保存来源未完成，重复重放不再追加历史。
        if (mapping_found and mapping is not None
                and mapping.task_id == local_task.pk
                and local_task.project_id == project_id
                and _task_source_key_matches(local_task, origin_key)):
            return {'legacy_shape': True, 'action': 'already_provisional',
                    'source_state': source_state,
                    'local_task_id': local_task.pk,
                    'old_archived_state': local_task.archived_state,
                    'new_archived_state': source_state,
                    'allowed_dependencies': True,
                    'reason': '来源未完成形态已正确，无需重复校正'}
    reasons = []
    if not origin_key:
        reasons.append('缺少稳定来源键')
    if not mapping_found or mapping is None:
        reasons.append('缺少唯一来源运行映射')
        mapping_count = 0
    else:
        if origin_key:
            mapping_count = ImportTaskMap.objects.filter(
                project_id=project_id, source_run_key=origin_key).count()
            if mapping_count != 1:
                reasons.append('来源运行映射不唯一')
        if mapping.project_id != project_id:
            reasons.append('映射指向其他项目')
        if local_task is not None and mapping.task_id != local_task.pk:
            reasons.append('映射目标任务不匹配')
    if local_task is None:
        reasons.append('目标本地任务不存在')
    else:
        if local_task.project_id != project_id:
            reasons.append('目标本地任务属于其他项目')
        if not _task_source_key_matches(local_task, origin_key):
            reasons.append('目标任务来源运行键为空或与映射不一致')
        shape_ok, shape_reason = _legacy_target_is_temporary(
            local_task, fields)
        if not shape_ok:
            reasons.append(shape_reason)
    proof_ok, old_report, proof_reason = _legacy_batch_proof(
        old_batch, project_id, old_project_hash, archive_digest,
        old_project_id)
    if not proof_ok:
        reasons.append(proof_reason)
    if reasons:
        return {
            'legacy_shape': True,
            'action': 'legacy_refuse',
            'source_state': source_state,
            'old_task_id': old_sid,
            'local_task_id': (local_task.pk if local_task else None),
            'source_run_key': origin_key,
            'old_archived_state': (
                local_task.archived_state if local_task else None),
            'new_archived_state': source_state,
            'allowed_dependencies': False,
            'reason': '；'.join(dict.fromkeys(reasons)),
        }
    return {
        'legacy_shape': True,
        'action': 'legacy_correct',
        'source_state': source_state,
        'old_task_id': old_sid,
        'local_task_id': local_task.pk,
        'source_run_key': origin_key,
        'old_archived_state': local_task.archived_state,
        'new_archived_state': source_state,
        'allowed_dependencies': True,
        'old_report_version': old_report.get('validation_version'),
        'old_report_complete': old_report.get('complete'),
        'archive_digest': archive_digest,
        'reason': '原中转包来源未完成、旧批次证明与本地临时停用形态一致',
    }


def _append_snapshot_history(task, entry):
    history = task.snapshot_history or ''
    try:
        lines = json.loads(history) if history else []
    except (TypeError, ValueError):
        lines = [history] if history else []
    lines.append(entry)
    return json.dumps(lines, ensure_ascii=False)


def _terminal_update_values(fields, source_state):
    return {
        'is_finished': source_state,
        'archived_state': source_state,
        'archived_pid': fields.get('pid'),
        'archived_execution_attempt': (
            fields.get('execution_attempt') or ''),
        'archived_started_at': fields.get('started_at'),
        'finished_at': (fields.get('finished_at')
                        or timezone.now()),
        'exit_code': (fields.get('exit_code')
                      if source_state != 1 else
                      fields.get('exit_code', 0)),
        'error_message': fields.get('error_message'),
        'pid': None,
        'execution_attempt': '',
        'dispatch_attempt': '',
        'claim_expires_at': None,
        'started_at': None,
    }


def _decision_summary(decision, old_sid, origin_key):
    local_task = decision.get('local_task')
    old_local = (local_task.is_finished
                 if local_task is not None else None)
    old_archived = (local_task.archived_state
                    if local_task is not None else None)
    return {
        'old_task_id': old_sid,
        'task_id': local_task.pk if local_task is not None else None,
        'local_task_id': local_task.pk if local_task is not None else None,
        'source_run_key': origin_key,
        'old_local_state': old_local,
        'old_archived_state': old_archived,
        'old_value': ([old_local, old_archived]
                      if local_task is not None else None),
        'new_local_state': decision.get('new_local_state'),
        'new_archived_state': decision.get('new_archived_state'),
        'source_state': decision.get('source_state'),
        'action': decision.get('action'),
        'allowed_dependencies': bool(
            decision.get('allowed_dependencies', False)),
        'reason': decision.get('reason', ''),
    }


def resolve_task_import_decision(
        fields, old_sid, origin_key, manifest, project_id, old_project_id,
        old_project_hash, reuse_existing, force_merge_origin, old_batch,
        archive_digest):
    """统一的逐任务来源解析与决策；preview 与 import 必须共用本函数。"""
    source_state = _archive_source_state(fields)
    legacy_shape = _legacy_package_shape(fields)
    local_task = None
    mapping = None
    mapping_found = False
    direct_source_matches = False
    pending_mapping_adopt = False

    def _decision(action, **kwargs):
        local = kwargs.pop('local_task', local_task)
        old_local = local.is_finished if local is not None else None
        old_archived = local.archived_state if local is not None else None
        updates = kwargs.pop('updates', {})
        new_local = kwargs.pop(
            'new_local_state',
            updates.get('is_finished', old_local))
        new_archived = kwargs.pop(
            'new_archived_state',
            updates.get('archived_state', old_archived))
        if action == 'create':
            new_local = (source_state if source_state in (0, 1, -1)
                         else 0)
            new_archived = source_state
        result = {
            'action': action,
            'local_task': local,
            'mapping': kwargs.pop('mapping', mapping),
            'mapping_found': kwargs.pop(
                'mapping_found', mapping_found),
            'source_state': source_state,
            'updates': updates,
            'new_local_state': new_local,
            'new_archived_state': new_archived,
            'allowed_dependencies': True,
            'blocked': False,
            'warnings': [],
            'missing_evidence': [],
            'unfinished_entry': None,
            'legacy_correction': None,
            'create_mapping': pending_mapping_adopt,
            'reason': '',
        }
        result.update(kwargs)
        return result

    if not reuse_existing:
        warnings = []
        missing = []
        if (reuse_existing or force_merge_origin) and not origin_key:
            warnings.append(
                '任务 {} 缺少可验证的来源运行身份，已安全创建独立任务'.format(
                    old_sid))
            missing.append({
                'old_task_id': old_sid,
                'reason': '旧包缺少稳定来源运行标识，无法安全复用本地任务',
            })
        unfinished = None
        if source_state in (2, 3):
            unfinished = {
                'old_task_id': old_sid,
                'source_state': source_state,
                'reason': '归档中未完成的执行快照不可直接调度，需创建本机新任务',
            }
            warnings.append(
                '任务 {} 归档时为{}状态，已标记为历史未完成，需人工重跑'.format(
                    old_sid,
                    '运行中' if source_state == 2 else '排队中'))
        return _decision(
            'create', warnings=warnings, missing_evidence=missing,
            unfinished_entry=unfinished,
            create_mapping=bool(
                (reuse_existing or force_merge_origin)
                and old_sid is not None and origin_key),
            reason='新来源任务')

    if origin_key:
        mapping = ImportTaskMap.objects.filter(
            project_id=project_id, source_run_key=origin_key).first()
    if mapping is not None:
        mapped_task = ScanTask.objects.filter(
            pk=mapping.task_id, project_id=project_id).first()
        mapping_conflict_reason = ''
        if mapped_task is None:
            mapping_conflict_reason = '来源映射指向不存在或其他项目任务'
        elif origin_key and not _task_source_key_matches(
                mapped_task, origin_key):
            if not (mapped_task.source_run_id or '').strip():
                mapping_conflict_reason = '来源映射目标来源运行键为空'
            else:
                mapping_conflict_reason = '来源映射指向同项目另一运行或来源键不一致'
        if mapping_conflict_reason:
            return _decision(
                'mapping_conflict', local_task=mapped_task,
                allowed_dependencies=False, blocked=True,
                reason=mapping_conflict_reason,
                warnings=[
                    '任务来源映射{}，未修改本地任务或映射'.format(
                        mapping_conflict_reason)],
                missing_evidence=[{
                    'old_task_id': old_sid,
                    'new_task_id': (mapped_task.pk
                                    if mapped_task is not None else None),
                    'source_run_key': origin_key,
                    'reason': mapping_conflict_reason,
                }])
        local_task = mapped_task
        mapping_found = True
    elif old_sid is not None and reuse_existing:
        existing_task = ScanTask.objects.filter(
            pk=int(old_sid), project_id=project_id).first()
        identity_keys = (
            'task_name', 'target_path', 'parameter_config',
            'source_type', 'source_archive', 'source_dir',
            'created_at', 'visit_token')
        explicit_source = (fields.get('source_run_id') or '').strip()
        source_matches = bool(
            existing_task is not None and explicit_source
            and existing_task.source_run_id == explicit_source)
        if (existing_task is not None
                and (source_matches or all(
                    (getattr(existing_task, key, None) or '')
                    == (fields.get(key, None) or '')
                    for key in identity_keys))):
            local_task = existing_task
            direct_source_matches = source_matches

    if legacy_shape:
        if local_task is not None or old_batch is not None:
            legacy = _evaluate_legacy_correction(
                fields, old_sid, origin_key, project_id, old_project_id,
                old_project_hash, mapping_found,
                mapping if mapping_found else None, local_task,
                old_batch, archive_digest)
            action = legacy.get('action')
            if action == 'legacy_correct':
                entry = {
                    'type': 'legacy_source_state_correction',
                    'old_local_state': local_task.is_finished,
                    'old_archived_state': local_task.archived_state,
                    'new_archived_state': source_state,
                    'new_local_state': local_task.is_finished,
                    'source_run_key': origin_key,
                    'archive_digest': archive_digest,
                    'old_report_version': legacy.get(
                        'old_report_version'),
                    'reason': legacy.get('reason'),
                }
                updated_history = _append_snapshot_history(
                    local_task, entry)
                correction_info = dict(
                    entry, old_task_id=old_sid,
                    task_id=local_task.pk, source_state=source_state)
                return _decision(
                    'legacy_correct',
                    local_task=local_task,
                    updates={
                        'archived_state': source_state,
                        'snapshot_history': updated_history,
                    },
                    allowed_dependencies=True,
                    warnings=[
                        '任务 {} 的旧版临时停用记录已按原始中转包证据'
                        '校正为来源{}未完成，本机继续保持停用'.format(
                            old_sid, '运行中' if source_state == 2
                            else '排队中')],
                    unfinished_entry={
                        'old_task_id': old_sid,
                        'new_task_id': local_task.pk,
                        'source_state': source_state,
                        'reason': '旧版临时停用已校正为来源未完成，本机保持停用',
                    },
                    legacy_correction=correction_info,
                    reason=legacy.get('reason', ''))
            if action == 'legacy_refuse':
                return _decision(
                    'legacy_refuse', local_task=local_task,
                    allowed_dependencies=False, blocked=True,
                    reason=legacy.get('reason', ''),
                    missing_evidence=[{
                        'old_task_id': old_sid,
                        'new_task_id': (local_task.pk
                                        if local_task is not None else None),
                        'source_run_key': origin_key,
                        'reason': '旧中转来源校正缺证或不一致，保留本地状态：{}'.format(
                            legacy.get('reason')),
                    }])
            if action == 'already_provisional':
                return _decision(
                    'preserve_unfinished', local_task=local_task,
                    allowed_dependencies=True,
                    warnings=[
                        '任务 {} 归档仍为未完成快照，保留历史未完成状态'.format(
                            old_sid)],
                    reason=legacy.get('reason', ''))
        else:
            # 新项目或尚无历史证明的旧格式来源，按新来源创建未完成快照。
            pass

    if local_task is None:
        if reuse_existing and old_batch is not None:
            return _decision(
                'missing_mapping', allowed_dependencies=False,
                blocked=True,
                reason='缺少唯一来源运行映射与本地目标，未创建重复任务或映射',
                missing_evidence=[{
                    'old_task_id': old_sid,
                    'source_run_key': origin_key,
                    'reason': '旧归档已有批次但缺少唯一目标映射，需人工复核',
                }])
        warnings = []
        missing = []
        if (reuse_existing or force_merge_origin) and not origin_key:
            warnings.append(
                '任务 {} 缺少可验证的来源运行身份，已安全创建独立任务'.format(
                    old_sid))
            missing.append({
                'old_task_id': old_sid,
                'reason': '旧包缺少稳定来源运行标识，无法安全复用本地任务',
            })
        unfinished = None
        if source_state in (2, 3):
            unfinished = {
                'old_task_id': old_sid,
                'source_state': source_state,
                'reason': '归档中未完成的执行快照不可直接调度，需创建本机新任务',
            }
            warnings.append(
                '任务 {} 归档时为{}状态，已标记为历史未完成，需人工重跑'.format(
                    old_sid,
                    '运行中' if source_state == 2 else '排队中'))
        return _decision(
            'create', warnings=warnings, missing_evidence=missing,
            unfinished_entry=unfinished,
            create_mapping=bool(
                (reuse_existing or force_merge_origin)
                and old_sid is not None and origin_key),
            reason='新来源任务')

    if not mapping_found:
        if legacy_shape:
            return _decision(
                'legacy_refuse', local_task=local_task,
                allowed_dependencies=False, blocked=True,
                reason='缺少唯一来源运行映射',
                missing_evidence=[{
                    'old_task_id': old_sid,
                    'new_task_id': local_task.pk,
                    'source_run_key': origin_key,
                    'reason': '旧中转来源校正缺证或不一致，保留本地状态：缺少唯一来源运行映射',
                }])
        if old_batch is not None or not direct_source_matches:
            return _decision(
                'missing_mapping', local_task=local_task,
                allowed_dependencies=False, blocked=True,
                reason='缺少唯一来源运行映射，未修改本地任务和映射',
                missing_evidence=[{
                    'old_task_id': old_sid,
                    'new_task_id': local_task.pk,
                    'source_run_key': origin_key,
                    'reason': '缺少唯一来源运行映射，保留本地任务和映射',
                }])
        # 首次合并同项目、同项目编号且稳定来源运行标识完全一致的旧本地任务：
        # 这是既有归档第一次采用来源映射，补建映射但不改任务内容。
        pending_mapping_adopt = True
        mapping_found = True

    local_state = local_task.is_finished
    if source_state in (0, 1, -1):
        local_provisional = (
            local_state == 0
            and local_task.archived_state in (2, 3))
        if local_provisional:
            entry = {
                'old_state': local_state,
                'new_state': source_state,
                'reason': '未完成归档副本补齐为来源终态',
            }
            updates = _terminal_update_values(fields, source_state)
            updates['snapshot_history'] = _append_snapshot_history(
                local_task, entry)
            return _decision(
                'complete_terminal', local_task=local_task,
                updates=updates, allowed_dependencies=True,
                reason='来源终态补齐未完成副本')
        if local_state == 1 and source_state == 1:
            same_terminal = True
        else:
            same_terminal = (
                local_state == source_state
                and (local_task.exit_code or None)
                == (fields.get('exit_code') or None)
                and (local_task.error_message or '')
                == (fields.get('error_message') or ''))
        if same_terminal:
            return _decision(
                'same_terminal', local_task=local_task,
                allowed_dependencies=True,
                reason='相同来源终态重复导入')
        return _decision(
            'conflict', local_task=local_task,
            allowed_dependencies=False, blocked=True,
            reason='归档终态与本地终态冲突，保留本地状态',
            missing_evidence=[{
                'old_task_id': old_sid,
                'new_task_id': local_task.pk,
                'reason': '归档终态与本地终态冲突，保留本地状态',
            }])
    if source_state in (2, 3):
        if local_state == 0 and local_task.archived_state in (2, 3):
            return _decision(
                'preserve_unfinished', local_task=local_task,
                allowed_dependencies=True,
                warnings=[
                    '任务 {} 归档仍为未完成快照，保留历史未完成状态'.format(
                        old_sid)],
                reason='来源仍未完成，保留历史未完成状态')
        return _decision(
            'preserve_local', local_task=local_task,
            allowed_dependencies=True,
            reason='未完成旧包不覆盖本地终态')
    return _decision(
        'preserve_local', local_task=local_task,
        allowed_dependencies=True,
        reason='来源状态未知，保留本地状态')


def _compute_import_task_decisions(
        manifest, scantasks_data, project_id, old_project_id,
        old_project_hash, reuse_existing, force_merge_origin,
        old_batch, archive_digest):
    """只读重算全部任务决策；预览、缓存核验共用同一决策入口。"""
    plans = []
    legacy_corrections = []
    for st_data in scantasks_data:
        fields = _dict_to_model_fields(st_data)
        old_sid = fields.pop('id', None)
        if (not isinstance(st_data, dict)
                or 'ordering_time_valid' not in st_data):
            fields['ordering_time_valid'] = bool(
                isinstance(st_data, dict) and st_data.get('created_at'))
        origin_key = _origin_task_key(
            dict(fields, id=old_sid), manifest)
        decision = resolve_task_import_decision(
            fields, old_sid, origin_key, manifest, project_id,
            old_project_id, old_project_hash, reuse_existing,
            force_merge_origin, old_batch, archive_digest)
        summary = _decision_summary(decision, old_sid, origin_key)
        plans.append((decision, summary))
        if decision.get('legacy_correction'):
            legacy_corrections.append(
                dict(decision['legacy_correction']))
    return plans, legacy_corrections


def _indexed_parts(ws_dir):
    index_path = os.path.join(ws_dir, 'graphs.sqlite3')
    if not os.path.isfile(index_path):
        return None
    try:
        with sqlite3.connect(index_path) as conn:
            return [row[0] for row in conn.execute(
                'SELECT directory FROM parts ORDER BY rowid').fetchall()]
    except sqlite3.Error:
        return None


def _missing_indexed_graph_files(ws_dir):
    parts = _indexed_parts(ws_dir)
    if parts is None:
        return []
    missing = []
    for part in parts:
        part_dir = os.path.join(ws_dir, part)
        if not (os.path.isfile(os.path.join(part_dir, 'graph.pkz'))
                or os.path.isfile(os.path.join(part_dir, 'graph.graphmlz'))):
            missing.append('{}/graph.pkz'.format(part))
        if not os.path.isfile(os.path.join(part_dir, 'meta.json')):
            missing.append('{}/meta.json'.format(part))
    return missing


# ---------------------------------------------------------------------------
# 导出
# ---------------------------------------------------------------------------

def validate_package_scope(meta, sections):
    def rows(name):
        return sections.get(name+'.json') or []
    pid = meta['project_id']
    tasks = {r['id'] for r in rows('scantasks')}
    results = {r['id'] for r in rows('results')}
    pairs = set()
    def require(ok, section):
        if not ok:
            raise ValueError('归档引用越界 '+section)
    receipts = sections.get('receipts.json', [])
    require(isinstance(receipts, list), 'receipts')
    if 'receipt_count' in meta:
        require('receipts.json' in sections and type(meta['receipt_count']) is int
                and meta['receipt_count'] == len(receipts), 'receipts 数量')
    if receipts:
        for name, ids in [('scantasks', tasks), ('results', results)]:
            require(len(ids) == len(rows(name)) and all(type(x) is int and x > 0 for x in ids), name)
        seen = set()
        for row in receipts:
            require(isinstance(row, dict) and row.get('project_id', pid) == pid
                    and row.get('scan_project_id', pid) == pid, 'receipts 项目')
            pair = (row.get('task_id'), row.get('result_id'))
            require(all(type(x) is int for x in pair) and pair not in seen, 'receipts 重复或无效')
            seen.add(pair)
    if 'scan_ids' in meta:
        ids = meta['scan_ids']
        require(isinstance(ids,list) and all(type(x) is int for x in ids)
                and len(ids)==len(tasks)==len(rows('scantasks'))
                and set(ids)==tasks and meta.get('scan_count',len(ids))==len(ids),'清单任务')
    for r in rows('project'):
        require(r['id']==pid,'项目')
    for r in rows('scantasks'):
        require(r.get('project_id') in (pid,0,None),'任务')
    for r in rows('results'):
        archive_evidence.validate_identity(meta, r)
        require(r['scan_task_id'] in tasks and r.get('scan_project_id') in (pid,None,0)
                and (not r.get('ai_source_task_id') or r['ai_source_task_id'] in tasks),'结果')
        pairs.add((r['scan_task_id'],r['id']))
    for name,tk,rk in [('analyses','task_id','result_id'),('taint_chains','scan_task','vul_result'),
                       ('receipts','task_id','result_id')]:
        for r in rows(name):
            require(r[tk] in tasks and r[rk] in results,name)
            pairs.add((r[tk],r[rk]))
    for r in rows('ai_triages'):
        require((r['task_id'],r['result_id']) in pairs and
                (not r.get('source_task_id') or r['source_task_id'] in tasks),'自动分诊')
    for r in rows('verdict_events'):
        require(r['vul_id'] in results,'判定')
    for r in rows('newevilfuncs'):
        require(r['scan_task_id'] in tasks and r.get('project_id') in (pid,0,None),'函数')
    for r in rows('task_vendor_snapshots'):
        require(r['task_id'] in tasks and r.get('project_id',pid)==pid,'快照')
    for r in rows('vendors'):
        require(r.get('project_id',pid)==pid and (not r.get('published_task_id')
                or r['published_task_id'] in tasks),'组件')
    for r in meta.get('workspace_files') or []:
        require(int(r['scan_id']) in tasks,'工作区')


def _scope_evidence(meta):
    # 配对缺项由来源账合并，避免在归档范围和配对计划各计一次。
    return [dict(item) if isinstance(item, dict) else {'reason': str(item)}
            for item in meta.get('scope_issues') or []
            if not isinstance(item, dict) or item.get('section') != 'receipts']


def _identity_issues(meta, sections, conflicts=()):
    """即使旧包没有配对节，也要单独检查能否还原每条结果的身份。"""
    return {
        row['id']: {
            'result_id': row['id'],
            'reason': '无法复算原始结果身份（正文、源位置或出现位置缺证）',
            'old_vul_hash': row.get('vul_hash') or '',
        }
        for row in sections.get('results.json') or []
        if row['scan_task_id'] not in conflicts
        and not archive_evidence.exact_result(row, meta['project_id'])
    }


def _receipt_plan(meta, sections, summaries, project_id, *, maps=None, conflicts=()):
    """预览和缓存只读推演，导入时再用事务内实际编号核对。负编号代表尚待创建。"""
    receipts = sections.get('receipts.json', [])
    incoming = list(archive_evidence.inherited(meta))
    if not receipts:
        return [], archive_evidence.ledger(project_id, incoming, set(), apply=maps is not None)
    from collections import Counter
    tasks = {s['old_task_id']: s for s in summaries}
    blocked = set(conflicts) | {k for k, s in tasks.items() if not s['allowed_dependencies']}
    task_map = {k: s['local_task_id'] or -k for k, s in tasks.items()}
    results = {r['id']: r for r in sections['results.json']}
    keys = {k: archive_evidence.result_key(row, project_id)
            for k, row in results.items() if archive_evidence.exact_result(row, meta['project_id'])}
    key_counts = Counter(keys.values())
    origins = Counter(s['source_run_key'] for s in summaries if s['source_run_key'])
    matches = {}
    if project_id:
        local = ScanResultTask.objects.filter(scan_project_id=project_id, vul_hash__in=set(keys.values()))
        owners = ScanTask.objects.filter(project_id=project_id).values('pk')
        for key, rid, valid in local.annotate(
                valid_owner=Q(scan_task_id__in=owners)).values_list('vul_hash', 'id', 'valid_owner'):
            matches[key] = rid if valid and key not in matches else None
    result_map = {k: matches.get(key, -k) for k, key in keys.items()}
    if maps is not None:
        task_map, result_map = maps
    task_counts = Counter(task_map.values())
    result_counts = Counter(result_map.values())

    def valid_task(k):
        return (k not in blocked and k in task_map and task_counts[task_map[k]] == 1
                and origins[tasks[k]['source_run_key']] <= 1)

    pairs, verified = [], set()
    for row in receipts:
        tid, rid = row['task_id'], row['result_id']
        result = results[rid]
        key = keys.get(rid)
        detail = archive_evidence.issue(meta, tid, tasks[tid]['source_run_key'], rid, result, '')
        if not valid_task(tid) or not valid_task(result['scan_task_id']):
            reason = '任务映射缺失、冲突或不唯一'
        elif key is None:
            reason = '结果身份证据不足'
        elif (not result_map.get(rid) or result_counts[result_map[rid]] != 1
              or key_counts[key] != 1 or (project_id and matches.get(key) != result_map[rid]
                                         and result_map[rid] > 0)):
            reason = '结果映射缺失、越界或不唯一'
        else:
            pairs.append((task_map[tid], result_map[rid]))
            if detail['source_run_key']:
                verified.add(detail['issue_key'])
            continue
        detail['reason'] = reason
        incoming.append(detail)
    return pairs, archive_evidence.ledger(project_id, incoming, verified, apply=maps is not None)


def _receipts_current(meta, sections, summaries, pid):
    pairs, missing = _receipt_plan(meta, sections, summaries, pid)
    if missing:
        return False
    saved = ArchivedResultReceipt.objects.filter(project_id=pid).values_list('task_id', 'result_id')
    return not pairs or set(pairs).issubset(saved)


def vendor_scope_issues(sections):
    def identity(row):
        return row.get('name'), row.get('language'), (row.get('source') or '').strip()
    snapshots = {(s.get('task_id'),identity(s)) for s in sections.get('task_vendor_snapshots.json') or []}
    return [dict(vendor_id=v.get('id'),old_published_task_id=v['published_task_id'],reason='来源缺少对应快照')
            for v in sections.get('vendors.json') or []
            if v.get('published_task_id') and (v['published_task_id'],identity(v)) not in snapshots]


def validate_tar_scope(tar):
    names = tar.getnames()
    if len(names)!=len(set(names)):
        raise ValueError('重复成员')
    meta = json.load(tar.extractfile('manifest.json'))
    sections = {k[3:]:json.load(tar.extractfile(k)) for k in names
                if k.startswith('db/') and k.endswith('.json')}
    validate_package_scope(meta, sections)
    tasks = {str(r['id']) for r in sections.get('scantasks.json',[])}
    for entry in tar.getmembers():
        if entry.name.startswith('workspace/') and entry.isfile() and entry.name.split('/')[1] not in tasks:
            raise ValueError('归档引用越界 工作区成员')
    return meta, sections


def _add_workspace(tar,path,name,item):
    import hashlib
    digest = hashlib.sha256()
    with open(path,'rb') as source:
        class Reader:
            def read(self,n):
                block = source.read(n)
                digest.update(block)
                return block
        info = tarfile.TarInfo(name)
        info.size = os.fstat(source.fileno()).st_size
        tar.addfile(info,Reader())
        item.update(size=info.size,sha256=digest.hexdigest())


def _verify_archive(path,manifest,sections):
    import hashlib
    with tarfile.open(path,'r:gz') as tar:
        meta, data = validate_tar_scope(tar)
        from core.archive_graph import inspect_archive
        inspect_archive(tar, meta, data)
        names = {'manifest.json'} | {'db/'+k for k in sections}
        for section,key in [('scantasks','scan_count'), ('results','result_count'),
                ('analyses','analyses_count'), ('ai_triages','ai_triages_count'),
                ('verdict_events','verdict_events_count'), ('newevilfuncs','newevilfunc_count'),
                ('vendors','vendor_count'), ('task_vendor_snapshots','vendor_snapshot_count'),
                ('taint_chains','taint_chain_rows')]:
            rows = data.get(section+'.json', [] if section=='taint_chains' else None)
            if not isinstance(rows,list) or len(rows)!=meta[key]:
                raise ValueError('归档节计数错误 '+section)
        if meta!=manifest or data!=sections:
            raise ValueError('归档数据复读不一致')
        for item in meta['workspace_files']:
            name = 'workspace/{}/{}'.format(item['scan_id'],item['path'])
            names.add(name)
            digest = hashlib.sha256()
            with tar.extractfile(name) as stream:
                for block in iter(lambda:stream.read(65536),b''):
                    digest.update(block)
            if tar.getmember(name).size!=item['size'] or digest.hexdigest()!=item['sha256']:
                raise ValueError('归档工作区摘要错误')
        if names!=set(tar.getnames()):
            raise ValueError('归档成员不一致')


def _publish_archive(path,prefix):
    import uuid
    for _ in range(8):
        name = prefix+'-'+uuid.uuid4().hex+'.tar.gz'
        try:
            (os.rename if os.name=='nt' else os.link)(path,name)
            return name
        except FileExistsError:
            continue
    raise FileExistsError('归档名称冲突')


def export_project(project_id_or_name, output_dir=None):
    """
    导出项目为 tar.gz 归档文件。

    :param project_id_or_name: 项目 ID（数字）或项目名称
    :param output_dir: 输出目录，默认 BASE_DIR
    :return: 输出文件的绝对路径
    :raises: ValueError 项目不存在
    """
    project = _resolve_project(project_id_or_name)
    pid = project.id

    logger.info("[EXPORT] Exporting project '{}' (id={}) ...".format(project.project_name, pid))

    # 1-2. 在同一数据库快照内读取全部关系数据，再在事务外打包。
    with transaction.atomic():
        project = Project.objects.filter(pk=pid).first() or project
        pid = project.id
        scope_issues = []
        explicit_tasks = list(ScanTask.objects.filter(
            project_id=pid).order_by('id'))
        unassigned = list(ScanTask.objects.filter(
            project_id=0).order_by('id'))
        resolved_unassigned = resolve_tasks_project_ids_readonly(
            unassigned) if unassigned else {}
        historical_tasks = [
            task for task in unassigned
            if resolved_unassigned.get(task.pk) == pid]
        scantasks = sorted(explicit_tasks + historical_tasks,
                           key=lambda task: task.pk)
        scan_ids = [st.id for st in scantasks]
        from django.db.models import Q
        candidate_results = list(ScanResultTask.objects.filter(
            Q(scan_task_id__in=scan_ids) | Q(scan_project_id=pid)))
        results = []
        seen_result_ids = set()
        for result in candidate_results:
            if result.id in seen_result_ids:
                continue
            if result.scan_task_id not in scan_ids:
                scope_issues.append({
                    'result_id': result.id,
                    'reason': '结果宿主任务不在导出项目唯一归属范围内',
                })
                continue
            if (result.scan_project_id not in (pid, 0, None)):
                scope_issues.append({
                    'result_id': result.id,
                    'reason': '结果项目编号与宿主任务归属冲突',
                })
                continue
            seen_result_ids.add(result.id)
            results.append(result)
        result_ids = [r.id for r in results]
        analyses = list(ResultAnalysis.objects.filter(
            Q(result_id__in=result_ids)|Q(task_id__in=scan_ids)).order_by('id'))
        ai_triages = list(ResultAiTriage.objects.filter(
            Q(result_id__in=result_ids)|Q(task_id__in=scan_ids)|Q(source_task_id__in=scan_ids)).order_by('id'))
        def keep(rows, test, label):
            valid = []
            for x in rows:
                if test(x):
                    valid.append(x)
                else:
                    scope_issues.append(dict(section=label,id=x.pk,reason='归属或引用冲突'))
            return valid
        result_rows = [_model_to_dict(r) for r in results]
        receipts = archive_evidence.export_receipts(project, scantasks, result_rows, scope_issues)
        pairs = {(r.scan_task_id,r.id) for r in results}
        pairs.update((r['task_id'],r['result_id']) for r in receipts)
        analyses = keep(analyses,lambda x:x.task_id in scan_ids and x.result_id in seen_result_ids,'analyses')
        pairs.update((a.task_id,a.result_id) for a in analyses)
        taint_chains = keep(list(TaintChain.objects.filter(
            Q(scan_task__in=scan_ids)|Q(vul_result__in=result_ids)).order_by(
            'vul_result','chain_index','step_order')),lambda x:x.scan_task in scan_ids
            and x.vul_result in seen_result_ids,'taint_chains')
        pairs.update((x.scan_task,x.vul_result) for x in taint_chains)
        recorded_ai = {(t.result_id, int(t.task_id)) for t in ai_triages}
        ai_triages = keep(ai_triages, lambda x:(x.task_id,x.result_id) in pairs and
                          (not x.source_task_id or x.source_task_id in scan_ids),'ai_triages')
        valid_ai = {(x.result_id,x.task_id) for x in ai_triages}
        for r, serialized in zip(results, result_rows):
            if ((r.ai_source_task_id and r.ai_source_task_id not in scan_ids) or
                    (r.id,r.scan_task_id) in recorded_ai-valid_ai):
                scope_issues.append(dict(section='results',id=r.pk,reason='自动判定来源冲突'))
                for field in r._meta.fields:
                    if field.name.startswith('ai_'):
                        serialized[field.name] = field.get_default()
                continue
            if r.ai_verdict and (r.id, int(r.scan_task_id)) not in recorded_ai:
                ai_triages.append({
                    'id': None,
                    'result_id': r.id,
                    'task_id': int(r.scan_task_id),
                    'ai_verdict': r.ai_verdict,
                    'ai_confidence': r.ai_confidence,
                    'ai_reasoning': r.ai_reasoning,
                    'ai_fix': r.ai_fix,
                    'ai_severity_adjust': r.ai_severity_adjust,
                    'ai_analyzed_at': (r.ai_analyzed_at.isoformat()
                                       if r.ai_analyzed_at else None),
                    'source_task_id': r.ai_source_task_id or int(r.scan_task_id),
                    'evidence_version': (r.ai_evidence_version or
                                         result_ai_evidence_version(r, r.scan_task_id)),
                    'inherited': bool(r.ai_inherited),
                    'needs_review': bool(r.ai_needs_review),
                })
        newevilfuncs = list(NewEvilFunc.objects.filter(
            Q(project_id=pid) | Q(scan_task_id__in=scan_ids)))
        vendors = list(ProjectVendors.objects.filter(project_id=pid))
        vendor_snapshots = list(TaskVendorSnapshot.objects.filter(
            task_id__in=scan_ids).order_by('id'))
        newevilfuncs = keep(newevilfuncs,lambda x:x.scan_task_id in scan_ids and
                            x.project_id in (pid,None,0),'newevilfuncs')
        vendors = keep(vendors,lambda x:not x.published_task_id or x.published_task_id in scan_ids,'vendors')
        vendor_snapshots = keep(vendor_snapshots,lambda x:x.project_id==pid,'task_vendor_snapshots')
        verdict_events = list(VerdictEvent.objects.filter(
            vul_id__in=result_ids).order_by('created_at', 'id'))

    # 3. Workspace 图文件（递归包含分片与索引，并按索引检查缺件）
    workspace_files = []
    missing_graph_files = []
    graph_scan_dirs = 0
    graph_files_to_copy = []
    from web.graph_publication import current, index, checksum, snapshot
    from core.graph.graph_io import AstGraphIO
    from core.archive_graph import history, source_map, restored_plan, states, check_origins
    from web.index.models import ArchivedGraphGap
    gaps = {}
    for item in ArchivedGraphGap.objects.filter(project_id=pid, repaired_by='').order_by('pk'):
        gaps.setdefault(str(item.task_id), []).append(json.loads(item.origin))
    versions = {}
    sources = {}
    for st in scantasks:
        sid = st.pk
        ws_dir = os.path.join(WORKSPACE_ROOT, str(sid))
        if str(sid) in gaps:
            check_origins(sid, gaps[str(sid)])
            if st.current_publication_id or st.execution_attempt or history(st):
                raise ValueError(f'归档任务 {sid} 仍有未结缺口，不能无损导出')
            missing_graph_files.extend(sorted({f'workspace/{sid}/{leaf}' for gap in gaps[str(sid)]
                                               for leaf in gap['missing']}))
            continue
        if st.current_publication_id:
            version = current(sid, st.current_publication_id)
            plan = index(version)
            data = versions[str(sid)] = snapshot(version)
            sources[str(sid)] = source_map(data, sid, pid, {str(d['id']):d['id'] for d in data['details']})
            if not plan.get('graph'):
                continue
            ws_dir = version.directory
            io = AstGraphIO(ws_dir)
            if (checksum(io.graph_path) != plan['graph'] or checksum(io.meta_path) != plan['meta']
                    or os.path.exists(io.index_path)):
                raise ValueError('当前图损坏')
        elif st.execution_attempt:
            continue
        elif (saved := history(st)):
            data = versions[str(sid)] = saved['snapshot']
            sources[str(sid)] = source_map(data, sid, pid, saved['results'])
            if all(v == 'not_required' for v in states(data).values()):
                continue
            restored_plan(ws_dir, data, saved['files'])
        if not os.path.isdir(ws_dir):
            continue
        files_here = []
        for dirpath, _dirnames, filenames in os.walk(ws_dir):
            for fname in sorted(filenames):
                fpath = os.path.join(dirpath, fname)
                rel = os.path.relpath(fpath, ws_dir).replace(os.sep, '/')
                item = {
                    'scan_id': str(sid),
                    'path': rel,
                    'size': os.path.getsize(fpath),
                    'sha256': None,
                }
                workspace_files.append(item)
                files_here.append((rel, fpath))
                graph_files_to_copy.append((str(sid), rel, fpath))
        if files_here:
            graph_scan_dirs += 1
        for missing in _missing_indexed_graph_files(ws_dir):
            missing_graph_files.append('workspace/{}/{}'.format(sid, missing))

    # 4. 构造 manifest
    now = datetime.utcnow()
    actual_snapshot_counts = {}
    for snapshot in vendor_snapshots:
        actual_snapshot_counts[snapshot.task_id] = (
            actual_snapshot_counts.get(snapshot.task_id, 0) + 1)
    vendor_snapshot_counts = {}
    for st in scantasks:
        if st.vendor_snapshot_valid is True:
            expected = (st.vendor_snapshot_expected
                        if st.vendor_snapshot_expected is not None
                        else actual_snapshot_counts.get(st.id, 0))
            vendor_snapshot_counts[str(st.id)] = expected
        elif st.vendor_snapshot_expected is not None:
            vendor_snapshot_counts[str(st.id)] = st.vendor_snapshot_expected
    manifest = {
        "version": EXPORT_VERSION,
        "exported_at": now.isoformat(),
        "project_id": pid,
        "project_name": project.project_name,
        "project_hash": project.project_hash,
        "project_des": project.project_des or "",
        "project_origin": project.project_origin or "",
        "project_identity": project.project_identity,
        "identity_status": project.identity_status,
        "scan_ids": scan_ids,
        "scan_count": len(scantasks),
        "receipt_count": len(receipts),
        "result_count": len(results),
        "analyses_count": len(analyses),
        "ai_triages_count": len(ai_triages),
        "newevilfunc_count": len(newevilfuncs),
        "vendor_count": len(vendors),
        "vendor_snapshot_count": len(vendor_snapshots),
        "vendor_snapshot_counts": vendor_snapshot_counts,
        "taint_chain_rows": len(taint_chains),
        "verdict_events_count": len(verdict_events),
        "graph_files": len(workspace_files),
        "graph_scan_dirs": graph_scan_dirs,
        "workspace_files": workspace_files,
        "graph_gaps": gaps,
        "publication_sources": sources,
        "publication_count": len(sources),
        "missing_graph_files": missing_graph_files,
        "audit_history_included": True,
        "scope_issues": scope_issues,
        "complete": not missing_graph_files and not scope_issues,
    }

    logger.info("[EXPORT]   scans={}, results={}, analyses={}, ai_triages={}, newevilfuncs={}, vendors={}, "
                "taint_chains={}, verdict_events={}, graph_files={}, graph_missing={}".format(
                    manifest["scan_count"], manifest["result_count"],
                    manifest["analyses_count"], manifest["ai_triages_count"],
                    manifest["newevilfunc_count"], manifest["vendor_count"],
                    manifest["taint_chain_rows"], manifest["verdict_events_count"],
                    manifest["graph_files"], len(missing_graph_files)))

    # 5. 序列化 DB 数据；来源状态与本地可执行状态分开。
    scantask_dicts = []
    for st in scantasks:
        item = _model_to_dict(st)
        item.pop('current_publication_id', None)
        item['is_finished'] = _effective_source_task_state(st)
        scantask_dicts.append(item)
    db_data = {
        "project.json": [_model_to_dict(project)],
        "receipts.json": receipts,
        "publications.json": versions,
        "scantasks.json": scantask_dicts,
        "results.json": result_rows,
        "analyses.json": [_model_to_dict(a) for a in analyses],
        "ai_triages.json": [
            t if isinstance(t, dict) else _model_to_dict(t) for t in ai_triages],
        "verdict_events.json": [_model_to_dict(e) for e in verdict_events],
        "newevilfuncs.json": [_model_to_dict(n) for n in newevilfuncs],
        "vendors.json": [_model_to_dict(v) for v in vendors],
        "task_vendor_snapshots.json": [
            _model_to_dict(s) for s in vendor_snapshots],
    }

    if taint_chains:
        db_data["taint_chains.json"] = [_model_to_dict(tc) for tc in taint_chains]

    validate_package_scope(manifest,db_data)
    # 6. 打包
    if output_dir is None:
        from Kunlun_M.settings import BASE_DIR
        output_dir = BASE_DIR

    ts = now.strftime("%Y%m%d_%H%M%S")
    safe_name = "".join(c if c.isalnum() or c in ('_', '-') else '_' for c in project.project_name)
    prefix = os.path.join(output_dir,"kunlun-export-{}-{}".format(safe_name,ts))
    with tempfile.NamedTemporaryFile(dir=output_dir,suffix='.pending',delete=False) as output:
        with tarfile.open(fileobj=output,mode='w:gz') as tar:
            for (sid,rel,fpath), item in zip(graph_files_to_copy,workspace_files):
                _add_workspace(tar,fpath,"workspace/{}/{}".format(sid,rel),item)
            _add_to_tar(tar, manifest, "manifest.json")
            for fname,data in db_data.items():
                _add_to_tar(tar,data,"db/"+fname)
        output.flush()
        os.fsync(output.fileno())
    _verify_archive(output.name,manifest,db_data)
    archive_path = _publish_archive(output.name,prefix)
    size_mb = os.path.getsize(archive_path) / 1024.0 / 1024.0
    logger.info("[EXPORT] Done. Archive: {} ({:.2f} MB)".format(archive_path, size_mb))
    return os.path.abspath(archive_path)


def _add_to_tar(tar, data, arcname):
    """将 Python 对象序列化为 JSON 并添加到 tar 包中。"""
    import io
    content = json.dumps(data, ensure_ascii=False, indent=2).encode('utf-8')
    info = tarfile.TarInfo(name=arcname)
    info.size = len(content)
    tar.addfile(info, io.BytesIO(content))


# ---------------------------------------------------------------------------
# 导入
# ---------------------------------------------------------------------------

def import_project(archive_path, force=False):
    """
    从 tar.gz 归档导入项目到当前 KunLun-M 实例。

    :param archive_path: 归档文件路径
    :param force: 是否覆盖同名 project（基于 project_hash）
    :return: 导入报告 dict
    :raises: ValueError 归档不存在或格式错误
    """
    if not os.path.isfile(archive_path):
        raise ValueError("Archive not found: {}".format(archive_path))
    archive_digest = _file_digest(archive_path)

    logger.info("[IMPORT] Importing from {} ...".format(archive_path))

    # 1. 解压到临时目录
    tmpdir = tempfile.mkdtemp(prefix="kunlun-import-")
    import_atomic = None
    created_workspace_files = []
    created_workspace_dirs = []
    missing_by_scan = set()
    try:
        with tarfile.open(archive_path, mode="r:gz") as tar:
            manifest, sections = validate_tar_scope(tar)
            from core.archive_graph import inspect_archive, restored_plan
            archive_missing = inspect_archive(tar, manifest, sections)
            receipts = sections.get('receipts.json', [])
            tar.extractall(tmpdir)

        # 预览和写入只使用已通过引用校验的同一份归档数据。
        if manifest.get("version") != EXPORT_VERSION:
            logger.warning("[IMPORT] Archive version {} != current {}".
                           format(manifest.get("version"), EXPORT_VERSION))

        old_project_id = manifest["project_id"]
        old_project_name = manifest["project_name"]
        old_project_hash = manifest["project_hash"]

        project_data = sections.get("project.json")
        scantasks_data = sections.get("scantasks.json") or []
        results_data = sections.get("results.json") or []
        newevilfuncs_data = sections.get("newevilfuncs.json") or []
        vendors_data = sections.get("vendors.json") or []
        taint_chains_data = sections.get("taint_chains.json") or []
        vendor_snapshots_data = sections.get("task_vendor_snapshots.json") or []
        analyses_data = sections.get("analyses.json")
        missing_sections = []
        if analyses_data is None:
            analyses_data = []
            missing_sections.append("analyses")
        ai_triages_data = sections.get("ai_triages.json")
        ai_triages_present = ai_triages_data is not None
        if ai_triages_data is None:
            ai_triages_data = []
        verdict_events_data = sections.get("verdict_events.json")
        audit_history_included = verdict_events_data is not None
        if verdict_events_data is None:
            verdict_events_data = []
            missing_sections.append("verdict_events")
        if ("results.json" not in sections
                and manifest.get("result_count") not in (None, 0)):
            missing_sections.append("results")
        if ("taint_chains.json" not in sections
                and manifest.get("taint_chain_rows") not in (None, 0)):
            missing_sections.append("taint_chains")
        if ("vendors.json" not in sections
                and manifest.get("vendor_count") not in (None, 0)):
            missing_sections.append("vendors")
        if ("newevilfuncs.json" not in sections
                and manifest.get("newevilfunc_count") not in (None, 0)):
            missing_sections.append("newevilfuncs")
        if ("task_vendor_snapshots.json" not in sections
                and manifest.get("vendor_snapshot_count") not in (None, 0)):
            missing_sections.append("task_vendor_snapshots")
        missing_files = archive_missing
        missing_by_scan.update(p.split("/")[1] for p in missing_files if p.startswith("workspace/"))
        warnings = []
        graph_unreadable = []
        missing_evidence = _scope_evidence(manifest)
        legacy_corrections = []
        isolated_results = []
        verdict_events_imported = 0
        missing_history_refs = 0
        unfinished_tasks = []
        vendors_processed = 0
        vendor_snapshots_processed = 0
        vendor_snapshots_imported = 0


        if not project_data or not scantasks_data:
            raise ValueError("Invalid archive: missing project or scantasks data")

        project_record = project_data[0] if isinstance(project_data, list) else project_data

        # 4. 处理 Project
        existing = Project.objects.filter(project_hash=old_project_hash).first()
        old_batch = None
        old_batch_report = None
        cached_candidate = None
        if force and existing:
            old_batch = ImportBatch.objects.filter(
                archive_digest=archive_digest,
                target_project_id=existing.id).first()
            if old_batch:
                try:
                    old_batch_report = json.loads(
                        old_batch.report_json or '')
                except (TypeError, ValueError):
                    old_batch_report = None
                if isinstance(old_batch_report, dict):
                    try:
                        cached_version = int(
                            old_batch_report.get('validation_version', 0) or 0)
                    except (TypeError, ValueError):
                        cached_version = 0
                    if (cached_version == ARCHIVE_VALIDATION_VERSION
                            and old_batch_report.get('complete') is True
                            and old_batch_report.get('archive_digest')
                            == archive_digest
                            and old_batch.old_project_hash == old_project_hash):
                        cached_candidate = old_batch_report
        if (cached_candidate is not None and existing and not archive_missing and not sections.get('publications.json')
                and not _identity_issues(manifest, sections)
                and not archive_evidence.ArchivedReceiptIssue.objects.filter(project_id=existing.id).exists()):
            # 缓存保存的是历史事实；命中前用同一只读决策器核验当前状态、
            # 归属和映射。只有全部任务均为当前相同终态才原报告只读返回。
            cached_plans, _ = _compute_import_task_decisions(
                manifest, scantasks_data, existing.id, old_project_id,
                old_project_hash, True, bool(force), old_batch,
                archive_digest)
            if (cached_plans
                    and all(decision.get('action') == 'same_terminal'
                            for decision, _summary in cached_plans)
                    and (not receipts or (
                        cached_candidate.get('receipts_imported') == len(receipts)
                        and _receipts_current(manifest, sections,
                                              [s for _, s in cached_plans], existing.id)))):
                current_report = dict(cached_candidate)
                current_report['task_decisions'] = [
                    summary for _decision, summary in cached_plans]
                current_report['legacy_corrections'] = []
                return current_report
        import_atomic = transaction.atomic()
        import_atomic.__enter__()
        if force and existing and (sections.get('publications.json') or manifest.get('publication_sources')
                                   or manifest.get('graph_gaps') or archive_missing):
            from core.archive_graph import check_import_sources
            existing = Project.objects.select_for_update().get(pk=existing.pk)
            source_plans, _ = _compute_import_task_decisions(
                manifest, scantasks_data, existing.pk, old_project_id, old_project_hash,
                True, True, old_batch, archive_digest)
            check_import_sources(manifest, sections, source_plans, archive_missing)
        if existing:
            if not force and manifest.get("version") != EXPORT_VERSION:
                raise ValueError(
                    "Project '{}' (hash={}) already exists (id={}). "
                    "Use --force to overwrite.".format(
                        existing.project_name, old_project_hash, existing.id))
            if force:
                # 复用已有 project
                new_project_id = existing.id
                existing.project_des = project_record.get("project_des", "") or existing.project_des
                existing.project_origin = project_record.get("project_origin", "") or existing.project_origin
                if project_record.get("project_identity"):
                    existing.project_identity = project_record.get("project_identity")
                if project_record.get("identity_status"):
                    existing.identity_status = project_record.get("identity_status")
                existing.save()
                logger.info("[IMPORT]   Reusing existing project id={} '{}'".format(
                    new_project_id, existing.project_name))
            else:
                # 新格式往返导入同一库时保留原项目，另建项目编号。
                copy_hash = md5(old_project_hash + ':' + uuid.uuid4().hex)
                new_project = Project(
                    project_name=old_project_name,
                    project_des=project_record.get("project_des", ""),
                    project_origin=project_record.get("project_origin", ""),
                    project_hash=copy_hash,
                    project_identity=project_record.get("project_identity"),
                    identity_status=project_record.get("identity_status") or 'needs_review')
                new_project.save()
                new_project_id = new_project.id
                logger.info("[IMPORT]   Created copied project id={} '{}'".format(
                    new_project_id, old_project_name))
        else:
            new_project = Project(
                project_name=old_project_name,
                project_des=project_record.get("project_des", ""),
                project_origin=project_record.get("project_origin", ""),
                project_hash=old_project_hash,
                project_identity=project_record.get("project_identity"),
                identity_status=project_record.get("identity_status") or (
                    'verified' if project_record.get("project_identity") else 'needs_review'),
            )
            new_project.save()
            new_project_id = new_project.id
            logger.info("[IMPORT]   Created new project id={} '{}'".format(
                new_project_id, old_project_name))

        # 5. 事务：导入所有数据
        with transaction.atomic():
            scan_id_map = {}   # old_scan_id → new_scan_id
            result_id_map = {} # old_result_id → new_result_id
            reuse_existing = bool(
                force and existing
                and old_project_hash == existing.project_hash)
            force_merge_origin = bool(force or (not existing and (sections.get("publications.json") or manifest.get("publication_sources") or manifest.get("graph_gaps"))))
            reused_result_old_ids = set()
            reused_conflict_old_ids = set()
            reused_skip_verdict_old_ids = set()
            reused_adopt_verdicts = {}
            conflict_task_old_ids = set()
            task_decisions = []

            # 5a. 导入 scantasks
            for st_data in scantasks_data:
                fields = _dict_to_model_fields(st_data)
                fields.pop('current_publication_id', None)
                old_sid = fields.pop('id', None)
                if not isinstance(st_data, dict) or 'ordering_time_valid' not in st_data:
                    fields['ordering_time_valid'] = bool(
                        isinstance(st_data, dict) and st_data.get('created_at'))
                origin_key = _origin_task_key(
                    dict(fields, id=old_sid), manifest)
                decision = resolve_task_import_decision(
                    fields, old_sid, origin_key, manifest, new_project_id,
                    old_project_id, old_project_hash, reuse_existing,
                    force_merge_origin, old_batch, archive_digest)
                task_decisions.append(
                    _decision_summary(decision, old_sid, origin_key))
                action = decision['action']
                reused_task = decision['local_task']
                if action == 'legacy_correct':
                    update_values = decision['updates']
                    updated_correction = ScanTask.objects.filter(
                        pk=reused_task.pk, is_finished=0,
                        archived_state=reused_task.archived_state,
                        execution_attempt='', dispatch_attempt='',
                        claim_expires_at__isnull=True, pid__isnull=True,
                        started_at__isnull=True,
                        settled_execution_attempt='',
                        export_status__in=('', None),
                        export_pending_path='').update(**update_values)
                    if not updated_correction:
                        conflict_task_old_ids.add(int(old_sid))
                        missing_evidence.append({
                            'old_task_id': old_sid,
                            'new_task_id': reused_task.pk,
                            'source_run_key': origin_key,
                            'reason': '导入事务内复核目标前置条件已变化，保留本地状态',
                        })
                        task_decisions[-1]['action'] = 'legacy_refuse'
                        task_decisions[-1]['reason'] = (
                            '导入事务内复核目标前置条件已变化，保留本地状态')
                        if old_sid is not None:
                            scan_id_map[int(old_sid)] = reused_task.id
                        continue
                    warnings.extend(decision['warnings'])
                    missing_evidence.extend(decision['missing_evidence'])
                    for key, value in update_values.items():
                        setattr(reused_task, key, value)
                    if decision.get('legacy_correction'):
                        legacy_corrections.append(
                            decision['legacy_correction'])
                    if decision.get('unfinished_entry'):
                        unfinished_tasks.append(decision['unfinished_entry'])
                    if old_sid is not None:
                        scan_id_map[int(old_sid)] = reused_task.id
                    continue
                warnings.extend(decision['warnings'])
                missing_evidence.extend(decision['missing_evidence'])
                if decision['blocked']:
                    if old_sid is not None:
                        conflict_task_old_ids.add(int(old_sid))
                    if reused_task is not None and old_sid is not None:
                        scan_id_map[int(old_sid)] = reused_task.id
                    continue
                if reused_task is not None:
                    update_values = decision['updates']
                    if update_values:
                        ScanTask.objects.filter(
                            pk=reused_task.pk).update(**update_values)
                        for key, value in update_values.items():
                            setattr(reused_task, key, value)
                    if old_sid is not None:
                        scan_id_map[int(old_sid)] = reused_task.id
                    if decision.get('create_mapping') and origin_key:
                        ImportTaskMap.objects.update_or_create(
                            project_id=new_project_id,
                            source_run_key=origin_key,
                            defaults={
                                'task_id': reused_task.id,
                                'old_project_id': old_project_id,
                                'old_task_id': old_sid,
                            })
                    continue
                # 创建新来源任务
                fields['project_id'] = new_project_id
                fields['visit_token'] = str(uuid.uuid4())
                fields['source_run_id'] = (
                    origin_key if ((reuse_existing or force_merge_origin) and origin_key)
                    else uuid.uuid4().hex)
                source_state = decision['source_state']
                fields['vendor_snapshot_valid'] = None
                fields['vendor_snapshot_expected'] = None
                fields['archived_state'] = source_state
                fields['archived_pid'] = fields.get('pid')
                fields['archived_execution_attempt'] = (
                    fields.get('execution_attempt') or '')
                fields['archived_started_at'] = fields.get('started_at')
                fields['pid'] = None
                fields['execution_attempt'] = ''
                fields['settled_execution_attempt'] = ''
                fields['dispatch_attempt'] = ''
                fields['claim_expires_at'] = None
                fields['started_at'] = None
                fields['export_status'] = ''
                fields['export_path'] = ''
                fields['export_pending_path'] = ''
                fields['export_digest'] = ''
                fields['export_error'] = ''
                fields['export_attempt'] = ''
                fields['export_delivered_at'] = None
                fields['vendor_declarations'] = '[]'
                if source_state in (2, 3):
                    fields['is_finished'] = 0
                    fields['exit_code'] = -1
                    fields['finished_at'] = timezone.now()
                    fields['error_message'] = (
                        '归档历史任务原状态为{}，已标记为未完成，需在本机人工重跑'.format(
                            '运行中' if source_state == 2 else '排队中'))
                # 移除 id（自增），保留其他字段
                new_st = ScanTask.objects.create(**fields)
                if old_sid is not None:
                    scan_id_map[int(old_sid)] = new_st.id
                if (decision.get('create_mapping')
                        and old_sid is not None and origin_key):
                    ImportTaskMap.objects.update_or_create(
                        project_id=new_project_id,
                        source_run_key=origin_key,
                        defaults={
                            'task_id': new_st.id,
                            'old_project_id': old_project_id,
                            'old_task_id': old_sid,
                        })
                if decision.get('unfinished_entry'):
                    entry = dict(decision['unfinished_entry'])
                    entry['new_task_id'] = new_st.id
                    unfinished_tasks.append(entry)

            logger.info("[IMPORT]   Imported {} scan tasks".format(len(scantasks_data)))
            conflict_task_new_ids = {
                scan_id_map[old_tid] for old_tid in conflict_task_old_ids
                if old_tid in scan_id_map}

            repairable = set()
            if reuse_existing:
                archive_evidence.reuse_proofs(manifest, sections, new_project_id)
                if archive_evidence.ArchivedResultIdentity.objects.filter(project_id=new_project_id).exists():
                    planned, _ = _receipt_plan(
                        manifest, sections, task_decisions, new_project_id, conflicts=conflict_task_old_ids)
                    # 负编号表示预期新增。仅在源、目标均能唯一映射时复核隔离行。
                    repairable = {-rid for _, rid in planned if rid < 0}
            identity_issues = _identity_issues(manifest, sections, conflict_task_old_ids)
            missing_evidence.extend(identity_issues.values())
            # 5b. 导入 results
            result_fields = {f.name for f in ScanResultTask._meta.fields}
            results_imported = 0
            imported_results = {}
            analyses_backfilled = 0
            explicit_analysis_pairs = set()
            for a_data in analyses_data:
                af = _dict_to_model_fields(a_data)
                arid = af.get('result_id', af.get('result'))
                atid = af.get('task_id', 0) or 0
                if arid is not None:
                    explicit_analysis_pairs.add((int(arid), int(atid)))
            for r_data in results_data:
                if any(r_data.get(k) for k in (
                        'ai_verdict', 'ai_source_task_id', 'ai_evidence_version',
                        'ai_inherited', 'ai_needs_review')):
                    if not ai_triages_present:
                        if 'ai_triages' not in missing_sections:
                            missing_sections.append('ai_triages')
                    break
            archive_event_old_ids = set()
            archive_undo_old_ids = set()
            for e_data in verdict_events_data:
                if isinstance(e_data, dict) and e_data.get('vul_id') is not None:
                    try:
                        event_vid = int(e_data.get('vul_id'))
                        archive_event_old_ids.add(event_vid)
                        if (e_data.get('source') == 'undo'
                                or (not (e_data.get('new_status') or '')
                                    and (e_data.get('old_status') or ''))):
                            archive_undo_old_ids.add(event_vid)
                    except (TypeError, ValueError):
                        pass
            for r_data in results_data:
                fields = _dict_to_model_fields(r_data)
                old_rid = fields.pop('id', None)
                old_scan_id = fields.pop('scan_task_id', None)
                if (old_scan_id is not None
                        and int(old_scan_id) in conflict_task_old_ids):
                    continue
                if (fields.get('scan_project_id') not in (None, 0, old_project_id)):
                    missing_evidence.append({
                        'old_result_id': old_rid,
                        'old_project_id': old_project_id,
                        'result_project_id': fields.get('scan_project_id'),
                        'reason': '归档结果明确属于其他项目，未改挂到当前项目',
                    })
                    continue
                exact_identity = old_rid not in identity_issues
                if not exact_identity:
                    new_hash = archive_evidence.isolated_key(new_project_id, archive_evidence.origin(manifest, r_data))
                else:
                    new_hash = archive_evidence.result_key(fields, new_project_id)
                if reuse_existing and old_rid is not None:
                    if exact_identity and old_rid in repairable:
                        archive_evidence.restore_isolated(
                            manifest, r_data, new_project_id, scan_id_map.get(old_scan_id), new_hash)
                    matches = list(ScanResultTask.objects.filter(
                        scan_project_id=new_project_id, vul_hash=new_hash)[:2])
                    if len(matches) > 1:
                        warnings.append(
                            '结果 {} 在目标项目存在多个同身份记录，保守跳过'.format(old_rid))
                        missing_evidence.append({
                            'old_result_id': old_rid,
                            'reason': '目标项目已有重复身份，无法确定合并对象',
                        })
                        continue
                    if len(matches) == 1:
                        existing_result = matches[0]
                        archive_status = fields.get('verification_status') or ''
                        local_status = existing_result.verification_status or ''
                        old_rid_int = int(old_rid)
                        local_has_events = VerdictEvent.objects.filter(
                            vul_id=existing_result.id).exists()
                        archive_explicit_undo = (
                            not archive_status
                            and old_rid_int in archive_undo_old_ids)
                        if archive_explicit_undo:
                            reused_skip_verdict_old_ids.add(old_rid_int)
                            missing_evidence.append({
                                'result_id': existing_result.id,
                                'reason': '归档来源已显式撤销，不并入本地有效判定事件流',
                            })
                        elif (local_status and archive_status
                                and local_status != archive_status):
                            reused_conflict_old_ids.add(int(old_rid))
                            warnings.append(
                                '结果 {} 归档人工判定 {} 与本地 {} 冲突，保留本地判断'.format(
                                    old_rid, archive_status, local_status))
                            missing_evidence.append({
                                'result_id': existing_result.id,
                                'reason': '归档人工判定与本地冲突，保留原判断',
                            })
                        elif local_status and archive_status:
                            reused_skip_verdict_old_ids.add(int(old_rid))
                        elif (not local_status and archive_status
                              and old_rid_int in archive_event_old_ids
                              and audit_history_included):
                            if local_has_events:
                                reused_conflict_old_ids.add(int(old_rid))
                                warnings.append(
                                    '结果 {} 本地已有判定历史或显式撤销，保留本地判定'.format(
                                        old_rid))
                                missing_evidence.append({
                                    'result_id': existing_result.id,
                                    'reason': '本地已有判定历史或显式撤销，保留原判定',
                                })
                            else:
                                reused_adopt_verdicts[int(old_rid)] = {
                                    'verification_status': archive_status,
                                    'verification_notes': fields.get(
                                        'verification_notes', '') or '',
                                    'verified_by': fields.get('verified_by', '') or '',
                                    'verified_at': fields.get('verified_at'),
                                    'is_unconfirm': bool(fields.get('is_unconfirm')),
                                }
                        elif (not local_status and archive_status
                              and old_rid_int not in archive_event_old_ids):
                            reused_conflict_old_ids.add(int(old_rid))
                            missing_evidence.append({
                                'result_id': existing_result.id,
                                'reason': '归档判定缺少可回放历史证据，保留本地判定',
                            })
                        elif (local_status and not archive_status
                              and old_rid_int in archive_event_old_ids):
                            reused_conflict_old_ids.add(int(old_rid))
                            missing_evidence.append({
                                'result_id': existing_result.id,
                                'reason': '归档判定历史与本地当前判定冲突，保留本地判定',
                            })
                        if not exact_identity:
                            isolated_results.append(dict(old_result_id=old_rid, new_result_id=existing_result.pk,
                                                         reason='identity_unresolved'))
                        result_id_map[int(old_rid)] = existing_result.id
                        imported_results[int(old_rid)] = existing_result
                        reused_result_old_ids.add(int(old_rid))
                        results_imported += 1
                        mapped_scan = scan_id_map.get(
                            int(old_scan_id) if old_scan_id else 0, 0)
                        source_analysis = fields.get('result_type') or ''
                        source_unconfirm = bool(fields.get('is_unconfirm'))
                        if (mapped_scan
                                and int(existing_result.scan_task_id or 0)
                                != int(mapped_scan)):
                            incoming_task = ScanTask.objects.filter(
                                pk=int(mapped_scan)).only(
                                'created_at', 'finished_at',
                                'ordering_time_valid').first()
                            owner_task = ScanTask.objects.filter(
                                pk=int(existing_result.scan_task_id)).only(
                                'created_at', 'finished_at',
                                'ordering_time_valid').first()
                            relation = compare_task_source_time(
                                incoming_task, owner_task)
                            if relation == 'newer':
                                if not ResultAnalysis.objects.filter(
                                        result=existing_result,
                                        task_id=existing_result.scan_task_id
                                        ).exists():
                                    ResultAnalysis.objects.create(
                                        result=existing_result,
                                        task_id=existing_result.scan_task_id,
                                        analysis=existing_result.result_type,
                                        is_unconfirm=existing_result.is_unconfirm)
                                new_type = (
                                    source_analysis
                                    if (source_analysis
                                        and source_analysis != MULTIPLE_ANALYSES)
                                    else existing_result.result_type)
                                ScanResultTask.objects.filter(
                                    pk=existing_result.pk).update(
                                    scan_task_id=int(mapped_scan),
                                    result_type=new_type,
                                    is_active=fields.get('is_active', True))
                                existing_result.scan_task_id = int(mapped_scan)
                                existing_result.result_type = new_type
                                existing_result.is_active = fields.get(
                                    'is_active', True)
                            elif relation in ('same', 'unknown'):
                                warnings.append(
                                    '结果 {} 与当前归属任务来源时间同刻或不可比，'
                                    '保留当前归属并保留双方说明'.format(old_rid))
                        pair = (int(old_rid),
                                int(old_scan_id) if old_scan_id else 0)
                        explicit_here = pair in explicit_analysis_pairs or any(
                            rid == pair[0] and tid == 0
                            for rid, tid in explicit_analysis_pairs)
                        if mapped_scan and not explicit_here:
                            if (exact_identity and source_analysis
                                    and source_analysis != MULTIPLE_ANALYSES):
                                exists = ResultAnalysis.objects.filter(
                                    result_id=existing_result.id,
                                    task_id=mapped_scan,
                                    analysis=source_analysis,
                                    is_unconfirm=source_unconfirm).exists()
                                if not exists:
                                    ResultAnalysis.objects.create(
                                        result_id=existing_result.id,
                                        task_id=mapped_scan,
                                        analysis=source_analysis,
                                        is_unconfirm=source_unconfirm)
                                    analyses_backfilled += 1
                            else:
                                missing_evidence.append({
                                    'result_id': existing_result.id,
                                    'task_id': mapped_scan,
                                    'reason': '源任务单值说明缺少明细行且身份不足，未补造',
                                })
                        elif not mapped_scan and not explicit_here:
                            missing_evidence.append({
                                'result_id': existing_result.id,
                                'task_id': mapped_scan,
                                'reason': '缺少对应任务映射，源任务说明未补造',
                            })
                        continue
                # 映射到新的 ID
                fields['scan_project_id'] = new_project_id
                mapped_scan = scan_id_map.get(int(old_scan_id) if old_scan_id else 0, 0)
                if not mapped_scan:
                    if old_scan_id is not None:
                        try:
                            old_scan_nonzero = int(old_scan_id) != 0
                        except (TypeError, ValueError):
                            old_scan_nonzero = True
                        if old_scan_nonzero:
                            missing_evidence.append({
                                'old_result_id': old_rid,
                                'old_task_id': old_scan_id,
                                'reason': '结果引用来源任务缺少本地映射，已跳过',
                            })
                            warnings.append(
                                'result {} 缺少对应任务 {}'.format(old_rid, old_scan_id))
                            continue
                    warnings.append('result {} 缺少对应任务 {}'.format(old_rid, old_scan_id))
                fields['scan_task_id'] = mapped_scan
                fields['vul_hash'] = new_hash
                fields['ai_evidence_version'] = ''
                old_source = fields.get('ai_source_task_id')
                if old_source:
                    fields['ai_source_task_id'] = scan_id_map.get(int(old_source))
                create_fields = {k: v for k, v in fields.items() if k in result_fields}
                new_r = ScanResultTask(**create_fields)
                new_r.save()
                if old_rid is not None:
                    result_id_map[int(old_rid)] = new_r.id
                    imported_results[int(old_rid)] = new_r
                    if not exact_identity:
                        isolated_results.append({
                            'old_result_id': old_rid,
                            'new_result_id': new_r.id,
                            'reason': 'identity_unresolved',
                        })
                results_imported += 1

            logger.info("[IMPORT]   Imported {} results".format(results_imported))

            if ScanTask.objects.filter(pk__in=list(scan_id_map.values())).exclude(
                    project_id=new_project_id).exists() or ScanResultTask.objects.filter(
                    pk__in=list(result_id_map.values())).exclude(scan_project_id=new_project_id).exists():
                raise ValueError('本地归档映射项目冲突')
            archive_evidence.store_identities(manifest, results_data, result_id_map, new_project_id)
            receipt_pairs, receipt_issues = _receipt_plan(
                manifest, sections, task_decisions, new_project_id,
                maps=(scan_id_map, result_id_map), conflicts=conflict_task_old_ids)
            missing_evidence.extend(receipt_issues)
            for task_id, result_id in receipt_pairs:
                ArchivedResultReceipt.objects.get_or_create(
                    project_id=new_project_id, task_id=task_id, result_id=result_id)

            # 5b2. 导入并列说明与逐条待确认状态
            analyses_imported = 0
            mapped_analyses = []
            archive_counts = {}
            seen_analysis_ids = set()
            for a_data in analyses_data:
                fields = _dict_to_model_fields(a_data)
                old_aid = fields.pop('id', None)
                old_rid = fields.pop('result_id', None)
                old_tid = fields.pop('task_id', None)
                if old_rid is None:
                    old_rid = fields.pop('result', None)
                if old_aid is not None:
                    try:
                        old_aid_key = int(old_aid)
                    except (TypeError, ValueError):
                        old_aid_key = None
                    if old_aid_key is not None:
                        if old_aid_key in seen_analysis_ids:
                            missing_evidence.append({
                                'analysis_id': old_aid_key,
                                'reason': '归档说明分节出现重复主键，已跳过重复行',
                            })
                            continue
                        seen_analysis_ids.add(old_aid_key)
                if old_tid is not None:
                    try:
                        if int(old_tid) in conflict_task_old_ids:
                            continue
                    except (TypeError, ValueError):
                        pass
                new_rid = result_id_map.get(int(old_rid) if old_rid else 0)
                new_tid = scan_id_map.get(int(old_tid) if old_tid else 0, 0)
                if not new_rid:
                    warnings.append('analysis {} 缺少对应结果 {}'.format(old_aid, old_rid))
                    continue
                old_tid_nonzero = False
                if old_tid is not None:
                    try:
                        old_tid_nonzero = int(old_tid) != 0
                    except (TypeError, ValueError):
                        old_tid_nonzero = True
                if old_tid_nonzero and not new_tid:
                    missing_evidence.append({
                        'analysis_id': old_aid,
                        'old_task_id': old_tid,
                        'reason': '说明引用来源任务缺少本地映射，已跳过',
                    })
                    continue
                key = (new_rid, new_tid, fields.get('analysis', ''),
                       bool(fields.get('is_unconfirm', False)))
                archive_counts[key] = archive_counts.get(key, 0) + 1
                mapped_analyses.append(key)
            existing_analysis_counts = {
                key: ResultAnalysis.objects.filter(
                    result_id=key[0], task_id=key[1],
                    analysis=key[2], is_unconfirm=key[3]).count()
                for key in archive_counts
            }
            remaining_to_add = {
                key: max(0, total - existing_analysis_counts.get(key, 0))
                for key, total in archive_counts.items()
            }
            for key in mapped_analyses:
                if remaining_to_add.get(key, 0) <= 0:
                    analyses_imported += 1
                    continue
                ResultAnalysis.objects.create(
                    result_id=key[0], task_id=key[1],
                    analysis=key[2], is_unconfirm=key[3])
                remaining_to_add[key] -= 1
                analyses_imported += 1

            logger.info("[IMPORT]   Imported {} result analyses".format(analyses_imported))

            # 5b3. 导入逐任务自动分诊记录，映射结果、任务和来源任务编号。
            ai_triages_imported = 0
            for t_data in ai_triages_data:
                fields = _dict_to_model_fields(t_data)
                old_tid = fields.pop('id', None)
                old_rid = fields.pop('result_id', None)
                if old_rid is None:
                    old_rid = fields.pop('result', None)
                old_task = fields.pop('task_id', None)
                old_source = fields.pop('source_task_id', None)
                new_rid = result_id_map.get(int(old_rid) if old_rid else 0)
                new_task = scan_id_map.get(int(old_task) if old_task else 0)
                if not new_rid or not new_task:
                    warnings.append('ai_triage {} 缺少对应结果/任务 {}:{}'.format(
                        old_tid, old_rid, old_task))
                    continue
                if old_task is not None:
                    try:
                        if int(old_task) in conflict_task_old_ids:
                            continue
                    except (TypeError, ValueError):
                        pass
                if (old_rid is not None and int(old_rid) in reused_result_old_ids
                        and ResultAiTriage.objects.filter(
                            result_id=new_rid, task_id=new_task).exists()):
                    ai_triages_imported += 1
                    continue
                new_source = None
                if old_source:
                    new_source = scan_id_map.get(int(old_source))
                    if new_source is None:
                        missing_evidence.append({
                            'ai_triage_id': old_tid,
                            'reason': '自动分诊来源任务 {} 不在归档任务范围内'.format(old_source),
                        })
                ResultAiTriage.objects.create(
                    result_id=new_rid, task_id=new_task,
                    ai_verdict=fields.get('ai_verdict', ''),
                    ai_confidence=fields.get('ai_confidence', ''),
                    ai_reasoning=fields.get('ai_reasoning', ''),
                    ai_fix=fields.get('ai_fix', ''),
                    ai_severity_adjust=fields.get('ai_severity_adjust', ''),
                    ai_analyzed_at=fields.get('ai_analyzed_at'),
                    source_task_id=new_source, evidence_version='',
                    inherited=bool(fields.get('inherited')),
                    needs_review=bool(fields.get('needs_review')))
                ai_triages_imported += 1

            # 5b4. 项目编号变化后重算证据版本并同步当前归属任务的主表分诊字段。
            for new_r in imported_results.values():
                owner = int(new_r.scan_task_id)
                if not ai_triages_present and (
                        new_r.ai_verdict or new_r.ai_source_task_id
                        or new_r.ai_inherited or new_r.ai_needs_review):
                    evidence = result_ai_evidence_version(new_r, task_id=owner)
                    source = new_r.ai_source_task_id
                    ResultAiTriage.objects.update_or_create(
                        result=new_r, task_id=owner,
                        defaults={
                            'ai_verdict': new_r.ai_verdict,
                            'ai_confidence': new_r.ai_confidence,
                            'ai_reasoning': new_r.ai_reasoning,
                            'ai_fix': new_r.ai_fix,
                            'ai_severity_adjust': new_r.ai_severity_adjust,
                            'ai_analyzed_at': new_r.ai_analyzed_at,
                            'source_task_id': source,
                            'evidence_version': evidence,
                            'inherited': bool(new_r.ai_inherited),
                            'needs_review': bool(new_r.ai_needs_review),
                        })
                elif ai_triages_present:
                    record = ResultAiTriage.objects.filter(
                        result=new_r, task_id=owner).first()
                    if record is None:
                        # 当前归属任务没有逐任务记录：标缺证，不伪造判断。
                        if new_r.ai_verdict:
                            missing_evidence.append({
                                'result_id': new_r.id,
                                'task_id': owner,
                                'reason': '主表自动结论缺少逐任务分诊记录',
                            })
                    else:
                        ScanResultTask.objects.filter(pk=new_r.id).update(
                            ai_verdict=record.ai_verdict,
                            ai_confidence=record.ai_confidence,
                            ai_reasoning=record.ai_reasoning,
                            ai_fix=record.ai_fix,
                            ai_severity_adjust=record.ai_severity_adjust,
                            ai_analyzed_at=record.ai_analyzed_at,
                            ai_source_task_id=record.source_task_id,
                            ai_inherited=record.inherited,
                            ai_needs_review=record.needs_review)
            for record in ResultAiTriage.objects.filter(
                    result_id__in=[r.id for r in imported_results.values()]):
                new_result = ScanResultTask.objects.get(pk=record.result_id)
                record.evidence_version = result_ai_evidence_version(
                    new_result, task_id=record.task_id)
                record.save(update_fields=['evidence_version'])
            for new_r in imported_results.values():
                owner = int(new_r.scan_task_id)
                record = ResultAiTriage.objects.filter(
                    result=new_r, task_id=owner).first()
                evidence = (record.evidence_version if record is not None else
                            result_ai_evidence_version(new_r, task_id=owner))
                update_fields = {'ai_evidence_version': evidence}
                if record is not None:
                    update_fields.update({
                        'ai_verdict': record.ai_verdict,
                        'ai_confidence': record.ai_confidence,
                        'ai_reasoning': record.ai_reasoning,
                        'ai_fix': record.ai_fix,
                        'ai_severity_adjust': record.ai_severity_adjust,
                        'ai_analyzed_at': record.ai_analyzed_at,
                        'ai_source_task_id': record.source_task_id,
                        'ai_inherited': record.inherited,
                        'ai_needs_review': record.needs_review,
                    })
                ScanResultTask.objects.filter(pk=new_r.id).update(**update_fields)

            # 5b5. 导入人工审计事件并映射结果编号；旧包缺失时不补造。
            for e_data in verdict_events_data:
                fields = _dict_to_model_fields(e_data)
                old_eid = fields.pop('id', None)
                old_vid = fields.pop('vul_id', None)
                if (old_vid is not None
                        and (int(old_vid) in reused_conflict_old_ids
                             or int(old_vid) in reused_skip_verdict_old_ids)):
                    verdict_events_imported += 1
                    continue
                new_vid = result_id_map.get(int(old_vid) if old_vid else 0)
                if (old_vid is not None and int(old_vid) in reused_result_old_ids
                        and fields.get('origin_key') and VerdictEvent.objects.filter(
                            vul_id=new_vid, origin_key=fields.get('origin_key'),
                            new_status=fields.get('new_status'),
                            actor=fields.get('actor')).exists()):
                    verdict_events_imported += 1
                    continue
                if not new_vid:
                    missing_history_refs += 1
                    warnings.append('verdict_event {} 缺少对应结果 {}'.format(
                        old_eid, old_vid))
                    continue
                created_at = fields.get('created_at')
                event = VerdictEvent.objects.create(
                    vul_id=new_vid,
                    old_status=fields.get('old_status', '') or '',
                    new_status=fields.get('new_status', '') or '',
                    source=fields.get('source', '') or 'human',
                    actor=fields.get('actor', '') or '',
                    notes=fields.get('notes', '') or '',
                    cvi_id=fields.get('cvi_id', '') or '',
                    scan_project_id=new_project_id,
                    pattern_hash=fields.get('pattern_hash', '') or '',
                    origin_key=fields.get('origin_key', '') or '')
                if created_at:
                    VerdictEvent.objects.filter(pk=event.pk).update(
                        created_at=created_at)
                verdict_events_imported += 1

            if reused_adopt_verdicts:
                from web.verdict_ledger import fold_status
                for old_rid, info in reused_adopt_verdicts.items():
                    new_vid = result_id_map.get(int(old_rid))
                    if not new_vid:
                        continue
                    replay = fold_status(new_vid)
                    if replay != info['verification_status']:
                        missing_evidence.append({
                            'result_id': new_vid,
                            'reason': '归档判定事件回放与归档主表不一致',
                        })
                    target_status = replay
                    ScanResultTask.objects.filter(pk=new_vid).update(
                        verification_status=target_status or '',
                        verification_notes=info['verification_notes'],
                        verified_by=info['verified_by'],
                        verified_at=info['verified_at'],
                        is_unconfirm=info['is_unconfirm'])

            # 5c. 导入 newevilfuncs
            for nef_data in newevilfuncs_data:
                fields = _dict_to_model_fields(nef_data)
                old_nid = fields.pop('id', None)
                old_scan_id = fields.pop('scan_task_id', None)
                if old_scan_id is not None:
                    try:
                        if int(old_scan_id) in conflict_task_old_ids:
                            continue
                    except (TypeError, ValueError):
                        pass
                fields['project_id'] = new_project_id
                mapped_scan_id = scan_id_map.get(
                    int(old_scan_id) if old_scan_id else 0, 0)
                if old_scan_id is not None:
                    try:
                        nef_task_nonzero = int(old_scan_id) != 0
                    except (TypeError, ValueError):
                        nef_task_nonzero = True
                    if nef_task_nonzero and not mapped_scan_id:
                        missing_evidence.append({
                            'newevilfunc_id': old_nid,
                            'old_task_id': old_scan_id,
                            'reason': '新增恶意函数引用来源任务缺少本地映射，已跳过',
                        })
                        continue
                fields['scan_task_id'] = mapped_scan_id
                fields['func_hash'] = ''  # 让 save() 重新计算
                try:
                    NewEvilFunc.objects.create(**fields)
                except Exception as e:
                    logger.debug("[IMPORT] Skip newevilfunc: {}".format(e))

            logger.info("[IMPORT]   Imported {} newevilfuncs".format(len(newevilfuncs_data)))

            raw_snapshot_counts = {}
            seen_snapshot_ids = set()
            seen_snapshot_identities = set()
            raw_snapshot_rows = {}
            raw_snapshot_dup_tasks = set()
            for s_data in vendor_snapshots_data:
                if isinstance(s_data, dict) and s_data.get('task_id') is not None:
                    try:
                        old_tid = int(s_data.get('task_id'))
                    except (TypeError, ValueError):
                        continue
                    if old_tid in conflict_task_old_ids:
                        continue
                    raw_snapshot_counts[old_tid] = (
                        raw_snapshot_counts.get(old_tid, 0) + 1)
                    raw_snapshot_rows.setdefault(old_tid, []).append(s_data)
                    old_snapshot_id = s_data.get('id')
                    if old_snapshot_id is not None:
                        try:
                            old_snapshot_id = int(old_snapshot_id)
                        except (TypeError, ValueError):
                            old_snapshot_id = None
                    if old_snapshot_id is not None:
                        if old_snapshot_id in seen_snapshot_ids:
                            raw_snapshot_dup_tasks.add(old_tid)
                            missing_evidence.append({
                                'vendor_snapshot_id': old_snapshot_id,
                                'old_task_id': old_tid,
                                'reason': '历史组件快照重复主键，未冒认为不同明细',
                            })
                        seen_snapshot_ids.add(old_snapshot_id)
                    identity = (
                        old_tid, s_data.get('name'),
                        s_data.get('language') or '',
                        (s_data.get('source') or '').strip())
                    if identity in seen_snapshot_identities:
                        missing_evidence.append({
                            'old_task_id': old_tid,
                            'name': s_data.get('name'),
                            'reason': '历史组件快照唯一身份重复，未冒认为不同明细',
                        })
                    seen_snapshot_identities.add(identity)
            snapshot_manifest_counts = manifest.get("vendor_snapshot_counts")
            expected_snapshot_tasks = {}
            if isinstance(snapshot_manifest_counts, dict):
                for key, count in snapshot_manifest_counts.items():
                    try:
                        expected_snapshot_tasks[int(key)] = int(count)
                    except (TypeError, ValueError):
                        continue
            protected_snapshot_old_ids = set()
            for old_tid, local_task_id in scan_id_map.items():
                local_task = ScanTask.objects.filter(pk=local_task_id).first()
                if (local_task is None
                        or local_task.vendor_snapshot_valid is not True
                        or old_tid in conflict_task_old_ids):
                    continue
                existing_rows = list(TaskVendorSnapshot.objects.filter(
                    task_id=local_task_id).values(
                    'name', 'version', 'language', 'source', 'ext'))
                existing_set = sorted(
                    (item['name'], item['version'] or '',
                     item['language'] or '', item['source'] or '',
                     item['ext'] or '') for item in existing_rows)
                incoming_rows = raw_snapshot_rows.get(old_tid, [])
                incoming_set = sorted(
                    (item.get('name'), item.get('version') or '',
                     item.get('language') or '',
                     (item.get('source') or '').strip(),
                     item.get('ext') or '') for item in incoming_rows)
                expected_for_task = expected_snapshot_tasks.get(
                    old_tid, len(existing_rows))
                unique_incoming = {
                    (item.get('name'), item.get('language') or '',
                     (item.get('source') or '').strip())
                    for item in incoming_rows}
                complete = (
                    len(incoming_rows) == expected_for_task
                    and len(unique_incoming) == expected_for_task
                    and old_tid not in raw_snapshot_dup_tasks)
                if not complete or incoming_set != existing_set:
                    protected_snapshot_old_ids.add(old_tid)
                    missing_evidence.append({
                        'old_task_id': old_tid,
                        'new_task_id': local_task_id,
                        'expected': expected_for_task,
                        'actual': len(incoming_rows),
                        'reason': '不完整或冲突的历史组件快照未改写既有完整历史',
                    })
            imported_snapshot_tasks = set()
            for s_data in vendor_snapshots_data:
                fields = _dict_to_model_fields(s_data)
                old_id = fields.pop('id', None)
                old_task_id = fields.pop('task_id', None)
                fields.pop('project_id', None)
                created_at = fields.pop('created_at', None)
                vendor_snapshots_processed += 1
                if old_task_id is not None:
                    try:
                        if int(old_task_id) in protected_snapshot_old_ids:
                            continue
                    except (TypeError, ValueError):
                        pass
                if old_task_id is not None:
                    try:
                        if int(old_task_id) in conflict_task_old_ids:
                            continue
                    except (TypeError, ValueError):
                        pass
                mapped_task = scan_id_map.get(
                    int(old_task_id) if old_task_id else 0, 0)
                if not mapped_task:
                    missing_evidence.append({
                        'vendor_snapshot_id': old_id,
                        'old_task_id': old_task_id,
                        'reason': '历史组件快照缺少本地任务映射',
                    })
                    continue
                source_value = (fields.get('source') or '').strip() or None
                from web.index.models import find_vendor
                snapshot = find_vendor(new_project_id,fields['name'],fields['language'],source_value,mapped_task)
                if snapshot:
                    if (snapshot.version,snapshot.ext)!=(fields.get('version'),fields.get('ext')):
                        raise ValueError('同任务组件快照冲突')
                    continue
                snapshot = TaskVendorSnapshot.objects.create(
                    task_id=mapped_task, project_id=new_project_id,
                    name=fields['name'], language=fields['language'], source=source_value,
                    version=fields.get('version'),ext=fields.get('ext'))
                if created_at:
                    TaskVendorSnapshot.objects.filter(pk=snapshot.pk).update(
                        created_at=created_at)
                vendor_snapshots_imported += 1
                imported_snapshot_tasks.add(mapped_task)

            # 5d. 导入 vendors
            seen_vendor_ids = set()
            for v_data in vendors_data:
                vendors_processed += 1
                fields = _dict_to_model_fields(v_data)
                old_vid = fields.pop('id', None)
                if old_vid is not None:
                    try:
                        old_vid_key = int(old_vid)
                    except (TypeError, ValueError):
                        old_vid_key = None
                    if old_vid_key is not None:
                        if old_vid_key in seen_vendor_ids:
                            missing_evidence.append({
                                'vendor_id': old_vid_key,
                                'reason': '归档组件分节出现重复主键，未冒认为不同记录',
                            })
                            continue
                        seen_vendor_ids.add(old_vid_key)
                old_published = fields.pop('published_task_id', 0) or 0
                fields['project_id'] = new_project_id
                fields['hash'] = ''  # 让 save() 重新计算
                mapped_published = 0
                if old_published:
                    try:
                        old_published_int = int(old_published)
                    except (TypeError, ValueError):
                        old_published_int = 0
                    if old_published_int:
                        mapped_task = scan_id_map.get(old_published_int)
                        if mapped_task:
                            mapped_published = int(mapped_task)
                            if mapped_task in conflict_task_new_ids:
                                missing_evidence.append({
                                    'vendor': fields.get('name'),
                                    'new_task_id': mapped_task,
                                    'reason': '组件发布来源任务处于终态冲突，未修改本地组件',
                                })
                                continue
                        else:
                            missing_evidence.append({
                                'vendor': fields.get('name'),
                                'old_published_task_id': old_published_int,
                                'reason': '归档组件发布任务缺少本地映射，未冒认同号任务',
                            })
                fields['published_task_id'] = mapped_published
                incoming_run_at = None
                if mapped_published:
                    incoming_run_at = task_run_time(ScanTask.objects.filter(
                        pk=mapped_published).first())
                fields['published_run_at'] = incoming_run_at
                from web.index.models import find_vendor
                fields['source'] = (fields.get('source') or '').strip() or None
                existing_vendor = find_vendor(new_project_id,fields['name'],fields['language'],fields['source'])
                if mapped_published:
                    from web.index.models import project_vendor_from_snapshot
                    snap = find_vendor(new_project_id,fields['name'],fields['language'],fields['source'],mapped_published)
                    if snap:
                        project_vendor_from_snapshot(snap)
                        continue
                    missing_evidence.append({'vendor_id':old_vid,'old_published_task_id':old_published,'reason':'来源缺少对应快照'})
                if not existing_vendor:
                    fields.update(published_task_id=0,published_run_at=None)
                    ProjectVendors.objects.create(**fields)

            logger.info("[IMPORT]   Imported {} vendors".format(len(vendors_data)))

            if isinstance(snapshot_manifest_counts, dict):
                for old_tid, expected_count in expected_snapshot_tasks.items():
                    if old_tid in conflict_task_old_ids:
                        continue
                    if old_tid in protected_snapshot_old_ids:
                        continue
                    mapped_task = scan_id_map.get(old_tid)
                    raw_count = raw_snapshot_counts.get(old_tid, 0)
                    if not mapped_task:
                        missing_evidence.append({
                            'old_task_id': old_tid,
                            'reason': '历史组件快照清单任务缺少本地映射',
                        })
                        continue
                    ScanTask.objects.filter(pk=mapped_task).update(
                        vendor_snapshot_expected=expected_count)
                    if raw_count != expected_count:
                        missing_evidence.append({
                            'old_task_id': old_tid,
                            'new_task_id': mapped_task,
                            'expected': expected_count,
                            'actual': raw_count,
                            'reason': '历史组件快照数量与清单不一致',
                        })
                        continue
                    local_snapshot_count = TaskVendorSnapshot.objects.filter(
                        task_id=mapped_task).count()
                    if local_snapshot_count != expected_count:
                        missing_evidence.append({
                            'old_task_id': old_tid,
                            'new_task_id': mapped_task,
                            'expected': expected_count,
                            'actual': local_snapshot_count,
                            'reason': '历史组件快照本地唯一身份数量与清单不一致',
                        })
                        continue
                    ScanTask.objects.filter(pk=mapped_task).update(
                        vendor_snapshot_valid=True)
                for old_tid, raw_count in raw_snapshot_counts.items():
                    if old_tid in conflict_task_old_ids:
                        continue
                    if old_tid in protected_snapshot_old_ids:
                        continue
                    if old_tid in expected_snapshot_tasks:
                        continue
                    if raw_count:
                        missing_evidence.append({
                            'old_task_id': old_tid,
                            'reason': '历史组件快照清单未声明该任务',
                        })
            elif imported_snapshot_tasks:
                non_conflict_tasks = [
                    pk for pk in imported_snapshot_tasks
                    if pk not in conflict_task_new_ids]
                ScanTask.objects.filter(
                    pk__in=non_conflict_tasks).update(
                    vendor_snapshot_valid=True)

        # 事务结束，以下 TaintChain 和 workspace 操作不在 Django 事务中

        # 5e. 导入 TaintChain
        tc_rows_imported = 0
        tc_rows_processed = 0
        missing_chain_refs = 0
        if taint_chains_data:
            step_counter = {}
            seen_chain_ids = set()
            for tc_data in taint_chains_data:
                fields = _dict_to_model_fields(tc_data)
                old_tc_id = fields.pop('id', None)
                old_scan_task = fields.pop('scan_task', None)
                old_vul_result = fields.pop('vul_result', None)
                tc_rows_processed += 1
                if old_scan_task is not None:
                    try:
                        if int(old_scan_task) in conflict_task_old_ids:
                            continue
                    except (TypeError, ValueError):
                        pass
                if old_tc_id is not None:
                    try:
                        old_tc_key = int(old_tc_id)
                    except (TypeError, ValueError):
                        old_tc_key = None
                    if old_tc_key is not None:
                        if old_tc_key in seen_chain_ids:
                            missing_evidence.append({
                                'taint_chain_id': old_tc_key,
                                'reason': '归档关联分节出现重复主键，未冒认为不同记录',
                            })
                            continue
                        seen_chain_ids.add(old_tc_key)
                # 映射到新 ID
                new_scan_task = scan_id_map.get(int(old_scan_task) if old_scan_task else 0, 0)
                new_vul_result = result_id_map.get(int(old_vul_result) if old_vul_result else 0, 0)
                if old_scan_task is not None:
                    try:
                        old_task_nonzero = int(old_scan_task) != 0
                    except (TypeError, ValueError):
                        old_task_nonzero = True
                    if old_task_nonzero and not new_scan_task:
                        missing_chain_refs += 1
                        missing_evidence.append({
                            'taint_chain_id': old_tc_id,
                            'old_task_id': old_scan_task,
                            'reason': '关联引用来源任务缺少本地映射，已跳过',
                        })
                        continue
                if not new_vul_result:
                    missing_chain_refs += 1
                    continue
                if (old_vul_result is not None
                        and int(old_vul_result) in reused_result_old_ids
                        and TaintChain.objects.filter(
                            scan_task=new_scan_task, vul_result=new_vul_result,
                            chain_index=fields.get('chain_index', 0),
                            step_order=fields.get('step_order', 0),
                            node_label=fields.get('node_label', ''),
                            node_name=fields.get('node_name', ''),
                            file_path=fields.get('file_path', ''),
                            lineno=fields.get('lineno', 0),
                            source_code=fields.get('source_code', '')).exists()):
                    continue
                key = new_vul_result
                step = step_counter.get(key, 0)
                TaintChain(
                    scan_task=new_scan_task,
                    vul_result=new_vul_result,
                    chain_index=fields.get('chain_index', 0),
                    step_order=fields.get('step_order', step),
                    node_label=fields.get('node_label', ''),
                    node_name=fields.get('node_name', ''),
                    file_path=fields.get('file_path', ''),
                    lineno=fields.get('lineno', 0),
                    vid=fields.get('vid'),
                    source_code=fields.get('source_code', ''),
                ).save()
                step_counter[key] = step + 1
                tc_rows_imported += 1

            logger.info("[IMPORT]   Imported {} TaintChain rows".format(tc_rows_imported))

        # 5f. 复制 workspace 图文件
        graphs_copied = 0
        copied_workspace = set()
        workspace_manifest = manifest.get("workspace_files")
        from web.graph_publication import current, snapshot, verified_graph
        untouched = set(conflict_task_old_ids)
        untouched.update(int(s) for s in missing_by_scan if s.isdecimal()
                         and f'workspace/{s}/db/publications.json' in archive_missing)
        for sid, data in sections.get('publications.json', {}).items():
            old = int(sid)
            if old in untouched:
                continue
            if sid in missing_by_scan:
                untouched.add(old)
                graph_unreadable.append(sid)
                continue
            existing_version = current(scan_id_map[old])
            if existing_version:
                if existing_version.pk != data['publication_id'] or snapshot(existing_version) != data:
                    raise ValueError('已有发布与导入来源冲突')
                verified_graph(existing_version)
                untouched.add(old)
        for old_sid in scan_id_map:
            try:
                old_sid_int = int(old_sid)
            except (TypeError, ValueError):
                old_sid_int = None
            if old_sid_int in untouched:
                continue
            new_sid = scan_id_map[old_sid]
            src_dir = os.path.join(tmpdir, "workspace", str(old_sid))
            dst_dir = os.path.join(WORKSPACE_ROOT, str(new_sid))
            if f'workspace/{old_sid}/db/publications.json' in archive_missing:
                continue
            if os.path.isdir(src_dir):
                _mkdir_tracked(dst_dir, created_workspace_dirs)
                for dirpath, _dirnames, filenames in os.walk(src_dir):
                    for f in sorted(filenames):
                        src_f = os.path.join(dirpath, f)
                        rel = os.path.relpath(src_f, src_dir).replace(os.sep, '/')
                        dst_f = os.path.join(dst_dir, *rel.split('/'))
                        _mkdir_tracked(os.path.dirname(dst_f), created_workspace_dirs)
                        if not os.path.exists(dst_f):
                            created_workspace_files.append(dst_f)
                            shutil.copy2(src_f, dst_f)
                            graphs_copied += 1
                            copied_workspace.add((str(old_sid), rel))
                            logger.debug("[IMPORT]   workspace/{}/{} -> workspace/{}/{}".format(
                                old_sid, rel, new_sid, rel))

        if isinstance(workspace_manifest, list):
            for item in workspace_manifest:
                old_sid = str(item.get('scan_id'))
                rel = item.get('path')
                try:
                    old_sid_key = int(old_sid)
                except (TypeError, ValueError):
                    old_sid_key = old_sid
                if old_sid_key in untouched:
                    continue
                if old_sid_key not in scan_id_map or not rel:
                    missing_files.append('workspace/{}/{}'.format(old_sid, rel))
                    missing_by_scan.add(str(old_sid))
                    continue
                new_sid = scan_id_map[old_sid_key]
                dst_f = os.path.join(WORKSPACE_ROOT, str(new_sid), *rel.split('/'))
                src_f = os.path.join(tmpdir, "workspace", str(old_sid), *rel.split('/'))
                source_matches_manifest = False
                if os.path.isfile(src_f):
                    source_ok = True
                    if item.get('size') is not None and os.path.getsize(src_f) != int(item['size']):
                        source_ok = False
                    elif item.get('sha256') and _file_digest(src_f) != item['sha256']:
                        source_ok = False
                    source_matches_manifest = source_ok
                if not os.path.isfile(dst_f):
                    missing_files.append('workspace/{}/{}'.format(old_sid, rel))
                    missing_by_scan.add(str(old_sid))
                    continue
                if item.get('size') is not None and os.path.getsize(dst_f) != int(item['size']):
                    if source_matches_manifest:
                        raise RuntimeError(
                            'workspace copy size mismatch: workspace/{}/{}'.format(
                                old_sid, rel))
                    missing_files.append('workspace/{}/{} (size mismatch)'.format(old_sid, rel))
                    missing_by_scan.add(str(old_sid))
                elif item.get('sha256') and _file_digest(dst_f) != item['sha256']:
                    if source_matches_manifest:
                        raise RuntimeError(
                            'workspace copy digest mismatch: workspace/{}/{}'.format(
                                old_sid, rel))
                    missing_files.append('workspace/{}/{} (digest mismatch)'.format(old_sid, rel))
                    missing_by_scan.add(str(old_sid))

        # 校验每份已恢复图的可读性及索引完整性。
        from core.graph.graph_io import AstGraphIO
        graph_readable = {}
        for old_sid, new_sid in scan_id_map.items():
            if old_sid in untouched:
                continue
            dst_dir = os.path.join(WORKSPACE_ROOT, str(new_sid))
            index_path = os.path.join(dst_dir, 'graphs.sqlite3')
            expected_here = isinstance(workspace_manifest, list) and any(
                str(item.get('scan_id')) == str(old_sid) for item in workspace_manifest)
            if not (os.path.isfile(index_path) or expected_here):
                continue
            version = sections.get('publications.json', {}).get(str(old_sid))
            try:
                if str(old_sid) in missing_by_scan:
                    loaded = None
                elif version:
                    loaded = restored_plan(dst_dir, version, [
                        item for item in workspace_manifest if str(item['scan_id']) == str(old_sid)])
                else:
                    loaded = AstGraphIO(dst_dir).load() if os.path.isfile(index_path) else None
            except Exception:
                if str(old_sid) not in missing_by_scan:
                    raise
                loaded = None
            graph_readable[str(new_sid)] = loaded is not None
            if loaded is None:
                source_declared_missing = any(
                    str(entry).startswith(f'workspace/{old_sid}/')
                    for entry in (manifest.get('missing_graph_files') or []))
                if (expected_here and str(old_sid) not in missing_by_scan
                        and not source_declared_missing):
                    raise RuntimeError(
                        'graph validation failed for task {}'.format(old_sid))
                graph_unreadable.append(str(old_sid))
                for missing in _missing_indexed_graph_files(dst_dir):
                    missing_files.append('workspace/{}/{}'.format(old_sid, missing))

        logger.info("[IMPORT]   Copied {} workspace files".format(graphs_copied))
        from core.archive_graph import record
        record(manifest, sections, scan_id_map, result_id_map, new_project_id,
               untouched | {int(i) for i in missing_by_scan if i.isdecimal()}, archive_digest)
        from core.archive_graph import retain_gaps
        retain_gaps(manifest, sections, scan_id_map, new_project_id, archive_missing,
                    archive_digest, conflict_task_old_ids)
        # 报告构造、最终有效批次凭据与可见数据在同一事务内提交。
        base_counts_match = (
            results_imported == len(results_data)
            and analyses_imported == len(analyses_data)
            and ai_triages_imported == len(ai_triages_data)
            and len(scan_id_map) == len(scantasks_data)
            and (manifest.get("scan_count") is None
                 or int(manifest.get("scan_count", 0)) == len(scantasks_data))
            and (manifest.get("result_count") is None
                 or int(manifest.get("result_count", 0)) == results_imported)
            and (manifest.get("analyses_count") is None
                 or int(manifest.get("analyses_count", 0)) == analyses_imported)
            and (manifest.get("ai_triages_count") is None
                 or int(manifest.get("ai_triages_count", 0)) == ai_triages_imported)
            and (manifest.get("newevilfunc_count") is None
                 or int(manifest.get("newevilfunc_count", 0)) == len(newevilfuncs_data))
            and (manifest.get("vendor_count") is None
                 or int(manifest.get("vendor_count", 0))
                 == len(vendors_data) == vendors_processed)
            and (manifest.get("taint_chain_rows") is None
                 or int(manifest.get("taint_chain_rows", 0))
                 == len(taint_chains_data) == tc_rows_processed)
            and (manifest.get("vendor_snapshot_count") is None
                 or int(manifest.get("vendor_snapshot_count", 0))
                 == len(vendor_snapshots_data) == vendor_snapshots_processed)
        )
        events_counts_match = (
            verdict_events_imported == len(verdict_events_data)
            and (manifest.get("verdict_events_count") is None
                 or int(manifest.get("verdict_events_count", 0)) == verdict_events_imported)
        )
        counts_match = base_counts_match and events_counts_match
        snapshot_issues = [s for s in missing_sections if s != 'verdict_events']
        snapshot_complete = not (
            missing_files or graph_unreadable or snapshot_issues
            or missing_chain_refs or missing_evidence or warnings
            or not base_counts_match)
        history_complete = bool(
            not archive_missing and audit_history_included and events_counts_match
            and missing_history_refs == 0 and not receipt_issues and not identity_issues)
        complete = snapshot_complete and history_complete
        if not counts_match:
            warnings.append('导入条数与归档清单不一致')
        report = {
            "project_name": old_project_name,
            "old_project_id": old_project_id,
            "new_project_id": new_project_id,
            "scans_imported": len(scantasks_data),
            "results_expected": len(results_data),
            "results_imported": results_imported if 'results_imported' in dir() else 0,
        "analyses_expected": len(analyses_data),
        "analyses_imported": analyses_imported if 'analyses_imported' in dir() else 0,
        "analyses_backfilled": analyses_backfilled if 'analyses_backfilled' in dir() else 0,
            "ai_triages_expected": len(ai_triages_data),
            "ai_triages_imported": ai_triages_imported if 'ai_triages_imported' in dir() else 0,
            "newevilfuncs_imported": len(newevilfuncs_data),
            "vendors_imported": len(vendors_data),
            "taint_chain_rows_imported": tc_rows_imported if 'tc_rows_imported' in dir() else 0,
            "verdict_events_expected": len(verdict_events_data),
            "verdict_events_imported": verdict_events_imported,
            "missing_history_refs": missing_history_refs,
            "audit_history_included": audit_history_included,
            "history_complete": history_complete,
            "receipts_expected": len(receipt_pairs) + len(receipt_issues),
            "receipts_complete": not receipt_issues,
            "receipts_imported": len(receipt_pairs),
            "receipts_missing": len(receipt_issues),
            "snapshot_complete": snapshot_complete,
            "missing_chain_refs": missing_chain_refs if 'missing_chain_refs' in dir() else 0,
            "graph_files_copied": graphs_copied if 'graphs_copied' in dir() else 0,
            "graph_readable": graph_readable if 'graph_readable' in dir() else {},
            "graph_unreadable": graph_unreadable if 'graph_unreadable' in dir() else [],
            "missing_files": missing_files if 'missing_files' in dir() else [],
            "missing_sections": missing_sections if 'missing_sections' in dir() else [],
            "missing_evidence": missing_evidence if 'missing_evidence' in dir() else [],
            "unfinished_tasks": unfinished_tasks if 'unfinished_tasks' in dir() else [],
            "isolated_results": isolated_results if 'isolated_results' in dir() else [],
            "warnings": warnings if 'warnings' in dir() else [],
            "complete": complete,
            "incomplete": not complete,
            "archive_digest": archive_digest,
            "legacy_corrections": legacy_corrections,
            "task_decisions": task_decisions,
            "validation_version": ARCHIVE_VALIDATION_VERSION,
        }

        ImportBatch.objects.update_or_create(
            archive_digest=archive_digest, target_project_id=new_project_id,
            defaults={'old_project_hash': old_project_hash,
                      'report_json': json.dumps(report, ensure_ascii=False, default=str)})
        if import_atomic is not None:
            import_atomic.__exit__(None, None, None)
            import_atomic = None

    except BaseException as exc:
        if import_atomic is not None:
            try:
                import_atomic.__exit__(type(exc), exc, exc.__traceback__)
            except Exception:
                pass
            import_atomic = None
        _cleanup_workspace(created_workspace_files, created_workspace_dirs)
        raise

    finally:
        # 清理临时目录
        shutil.rmtree(tmpdir, ignore_errors=True)

    logger.info("[IMPORT] Done. Summary: {}".format(
        json.dumps(report, ensure_ascii=False)))
    return report


def preview_import_project(archive_path, force=False):
    """只读预览归档导入决定；与 import_project 共用同一任务解析/决策函数。"""
    if not os.path.isfile(archive_path):
        raise ValueError("Archive not found: {}".format(archive_path))
    archive_digest = _file_digest(archive_path)
    with tarfile.open(archive_path, mode="r:gz") as tar:
        manifest, sections = validate_tar_scope(tar)
        from core.archive_graph import inspect_archive
        archive_missing = inspect_archive(tar, manifest, sections)
        scantasks_data = sections.get('scantasks.json',[])
    old_project_id = manifest.get('project_id')
    old_project_hash = manifest.get('project_hash')
    existing = Project.objects.filter(
        project_hash=old_project_hash).first()
    old_batch = None
    if force and existing:
        old_batch = ImportBatch.objects.filter(
            archive_digest=archive_digest,
            target_project_id=existing.id).first()
    reuse_existing = bool(
        force and existing
        and old_project_hash == existing.project_hash)
    force_merge_origin = bool(force or (not existing and (sections.get("publications.json") or manifest.get("publication_sources") or manifest.get("graph_gaps"))))
    project_id = existing.id if existing else 0
    plans, legacy_corrections = _compute_import_task_decisions(
        manifest, scantasks_data, project_id, old_project_id,
        old_project_hash, reuse_existing, force_merge_origin,
        old_batch, archive_digest)
    tasks = [summary for _decision, summary in plans]
    if reuse_existing:
        from core.archive_graph import check_import_sources
        check_import_sources(manifest, sections, plans, archive_missing)
        archive_evidence.reuse_proofs(manifest, sections, project_id)
    blocked = {s['old_task_id'] for decision, s in plans if decision['blocked']}
    identity_issues = _identity_issues(manifest, sections, blocked)
    pairs, issues = _receipt_plan(manifest, sections, tasks, project_id if reuse_existing else 0)
    return {
        'preview': True,
        'missing_graph_files': archive_missing,
        'receipts_expected': len(pairs) + len(issues),
        'receipts_missing': len(issues),
        'receipts_complete': not issues,
        **({'complete': False, 'incomplete': True, 'snapshot_complete': False, 'history_complete': False}
           if issues or identity_issues or archive_missing else {}),
        'scope_issues': manifest.get('scope_issues',[]),
        'missing_evidence': (_scope_evidence(manifest) + vendor_scope_issues(sections)
                             + list(identity_issues.values()) + issues),
        'business_writes': 0,
        'archive_digest': archive_digest,
        'project_id': existing.id if existing else None,
        'tasks': tasks,
        'decisions': tasks,
        'task_decisions': tasks,
        'legacy_corrections': legacy_corrections,
    }

preview_import = preview_import_project
preview_legacy_correction = preview_import_project
preview_legacy_import = preview_import_project
