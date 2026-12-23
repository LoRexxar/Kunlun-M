"""任务状态、人工复核与规则等级的共享业务口径。"""
from django.db.models import Q

from Kunlun_M.const import VENDOR_VUL_LEVEL, VUL_LEVEL


TASK_STATES = {
    -1: 'failed', 0: 'failed', 1: 'success',
    2: 'running', 3: 'queued', 4: 'draft',
}
TASK_STATE_LABELS = {
    'success': '成功', 'running': '运行中', 'queued': '队列中',
    'draft': '草稿', 'failed': '失败', 'unknown': '未知',
}
STATUS_FILTER_ALIASES = {
    'all': None, '': None,
    'success': ('success',), '1': ('success',),
    'running': ('running',), '2': ('running',),
    'queued': ('queued',), 'pending': ('queued',), '3': ('queued',),
    'failed': ('failed',), 'fail': ('failed',), '0': ('failed',),
    '-1': ('failed',),
    'draft': ('draft',), '4': ('draft',),
}

UNCONFIRMED_STATUSES = ('', 'pending', 'unknown')
FINAL_VERDICT_STATUSES = ('tp', 'fp')

LEVEL_LABELS = {
    'low': '低危', 'medium': '中危', 'high': '高危',
    'critical': '严重', 'info': '信息', 'unknown': '未知',
}
LEVEL_ORDER = ('严重', '高危', '中危', '低危', '信息', '未知')
VALID_LEVEL_KEYS = ('low', 'medium', 'high', 'critical')
LEVEL_FILTER_ALIASES = {
    'critical': 'critical', '严重': 'critical',
    'high': 'high', '高危': 'high',
    'medium': 'medium', '中危': 'medium',
    'low': 'low', '低危': 'low',
    'unknown': 'unknown', '未知': 'unknown',
}


def task_status_key(state):
    return TASK_STATES.get(state, 'unknown')


def task_status_label(state):
    return TASK_STATE_LABELS[task_status_key(state)]


def task_status_counts(queryset):
    """兼容原有统计键：failed 合并 -1/0，pending 表示队列中，草稿单列。"""
    return {
        'success': queryset.filter(is_finished=1).count(),
        'running': queryset.filter(is_finished=2).count(),
        'failed': queryset.filter(is_finished__in=[0, -1]).count(),
        'pending': queryset.filter(is_finished=3).count(),
        'draft': queryset.filter(is_finished=4).count(),
    }


def filter_task_status(queryset, raw_value):
    value = (raw_value or '').strip().lower()
    if value not in STATUS_FILTER_ALIASES:
        return queryset
    groups = STATUS_FILTER_ALIASES[value]
    if not groups:
        return queryset
    if groups == ('failed',):
        return queryset.filter(is_finished__in=[0, -1])
    state_map = {
        'success': [1], 'running': [2], 'queued': [3], 'draft': [4],
    }
    states = []
    for group in groups:
        states.extend(state_map.get(group, []))
    return queryset.filter(is_finished__in=states)


def unconfirmed_q(field='verification_status'):
    return (Q(**{field + '__in': UNCONFIRMED_STATUSES})
            | Q(**{field + '__isnull': True}))


def is_unconfirmed_status(status):
    return (status or '') in UNCONFIRMED_STATUSES


def rule_level_key(level):
    try:
        index = int(level)
    except (TypeError, ValueError):
        return 'unknown'
    if index < 0 or index >= len(VUL_LEVEL):
        return 'unknown'
    key = VUL_LEVEL[index]
    return key if key in VALID_LEVEL_KEYS else 'unknown'


def vendor_level_key(severity):
    try:
        index = int(severity)
    except (TypeError, ValueError):
        return 'unknown'
    if index < 0 or index >= len(VENDOR_VUL_LEVEL):
        return 'unknown'
    key = VENDOR_VUL_LEVEL[index]
    return key if key in VALID_LEVEL_KEYS else 'unknown'


def resolve_result_level_key(cvi_id, rule_level=None, vendor_severity=None):
    """普通规则按 VUL_LEVEL，9999 组件按合法尾部编号的 VENDOR_VUL_LEVEL。"""
    if str(cvi_id or '') == '9999':
        if vendor_severity is None:
            return 'unknown'
        return vendor_level_key(vendor_severity)
    return rule_level_key(rule_level)


def vendor_vul_id_from_path(vulfile_path):
    raw = (vulfile_path or '').split(':')[-1]
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return None
    return value if value > 0 else None


def level_display(key):
    return key if key in VALID_LEVEL_KEYS else '未知'


def normalize_level_filter(value):
    return LEVEL_FILTER_ALIASES.get((value or '').strip().lower())


def level_label_from_key(key):
    return LEVEL_LABELS.get(key, '未知')


def rule_level_name(level):
    return level_label_from_key(rule_level_key(level))


def level_distribution(levels):
    distribution = {name: 0 for name in LEVEL_ORDER}
    for level in levels:
        if isinstance(level, str) and level in VALID_LEVEL_KEYS + ('unknown',):
            name = level_label_from_key(level)
        else:
            name = rule_level_name(level)
        distribution[name] = distribution.get(name, 0) + 1
    return distribution
